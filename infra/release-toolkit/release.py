#!/usr/bin/env python3
"""CCVV Release Toolkit: prepare, approve/sign, verify and stage immutable releases."""
import argparse, hashlib, json, os, re, subprocess, sys, tempfile, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'updater'))
from agent import verify, parse, require, Reject, VERSION, IMAGE, IDENT, MAX, atomic
import trust

CHANNELS={'stable','beta','nightly'}
RELEASE_STAGES={'alpha','beta','stable'}
HEX=re.compile(r'[0-9a-f]{64}\Z')
KEY=re.compile(r'[A-Za-z0-9_-]{1,64}\Z')
KINDS={'core','worker','runtime'}

def sha(data):return hashlib.sha256(data).hexdigest()
def read(p,limit=MAX):
    with Path(p).open('rb') as f: b=f.read(limit+1)
    require(len(b)<=limit,'FILE_TOO_LARGE');return b

def load(p,limit=MAX):return parse(read(p,limit))
def encode(obj):return (json.dumps(obj,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
def write_new(p,data):
    with Path(p).open('xb') as f:f.write(data)

def policy(p):
    c=load(p);require(isinstance(c,dict) and set(c)=={'keyId','channel','repositories'},'POLICY_FIELDS')
    require(isinstance(c['keyId'],str) and KEY.fullmatch(c['keyId']) and c['channel'] in CHANNELS,'POLICY_CHANNEL_KEY')
    r=c['repositories'];require(isinstance(r,dict) and 'core' in r and set(r)<=KINDS,'POLICY_REPOS')
    for values in r.values():
        require(isinstance(values,list) and values and all(isinstance(v,str) and IMAGE.fullmatch(v+'@sha256:'+'a'*64) and '.invalid/' not in v and '/replace-owner/' not in v for v in values),'POLICY_REPOSITORY')
    return c

def seq(n):return type(n) is int and 0<=n<=2**31-1

def check_manifest(m,c,source,highest,now):
    # Strict unsigned preflight mirrors the agent; signed output is also tested by actual verifier.
    require(isinstance(m,dict) and set(m)=={'format','product','version','sequence','fromSequence','channel','issuedAt','expiresAt','components','migrations','notes','rollbackCompatible'},'MANIFEST_FIELDS')
    require(type(m['format']) is int and m['format']==1 and m['product']=='ccvv-ailab' and m['channel']==c['channel'],'RELEASE_INCOMPATIBLE')
    require(isinstance(m['version'],str) and len(m['version'])<=64 and VERSION.fullmatch(m['version']),'VERSION_INVALID')
    require(seq(source) and seq(highest) and source<=highest and seq(m['sequence']) and seq(m['fromSequence']) and m['fromSequence']==source and m['sequence']>highest,'RELEASE_SEQUENCE')
    require(type(m['issuedAt']) is int and type(m['expiresAt']) is int and m['issuedAt']<=now+60 and now<m['expiresAt']<=m['issuedAt']+30*86400,'RELEASE_EXPIRED')
    require(m['rollbackCompatible'] is True,'ROLLBACK_COMPATIBILITY_REQUIRED')
    refs=m['components'];require(isinstance(refs,dict) and 'core' in refs and set(refs)<=KINDS,'COMPONENTS_INVALID')
    for kind,ref in refs.items():require(isinstance(ref,str) and IMAGE.fullmatch(ref) and not ref.endswith('0'*64) and ref.split('@')[0] in c['repositories'].get(kind,[]),'IMAGE_NOT_APPROVED')
    require('runtime' not in refs or 'worker' in refs,'RUNTIME_REQUIRES_COMPATIBLE_WORKER')
    require(isinstance(m['notes'],str) and len(m['notes'])<=8000,'NOTES_INVALID')
    ops=m['migrations'];require(isinstance(ops,list) and len(ops)<=20,'MIGRATIONS_INVALID');ids=set()
    for op in ops:
        require(isinstance(op,dict) and set(op)=={'id','table','column','type'} and all(isinstance(v,str) for v in op.values()),'MIGRATION_INVALID')
        require(IDENT.fullmatch(op['id']) and op['id'] not in ids and op['table'] in ['np_catalog','np_catalog_audit'] and IDENT.fullmatch(op['column']) and op['type'] in ['text','bigint','boolean','jsonb','timestamptz'],'MIGRATION_UNSAFE');ids.add(op['id'])
    return m

def candidate(path):
    p=Path(path);b=read(p);m=parse(b)
    require(isinstance(m,dict) and set(m)=={'format','version','sourceCommit','run','components','evidence'} and m['format']==1,'CANDIDATE_FIELDS')
    require(isinstance(m['version'],str) and VERSION.fullmatch(m['version']) and len(m['version'])<=64 and isinstance(m['sourceCommit'],str) and re.fullmatch('[a-f0-9]{40}',m['sourceCommit']),'CANDIDATE_IDENTITY')
    require(isinstance(m['run'],str) and 0<len(m['run'])<=200,'CANDIDATE_RUN')
    refs=m['components'];require(isinstance(refs,dict) and 'core' in refs and set(refs)<=KINDS and ('runtime' not in refs or 'worker' in refs),'CANDIDATE_COMPONENTS')
    for v in refs.values():require(isinstance(v,str) and IMAGE.fullmatch(v) and not v.endswith('0'*64),'CANDIDATE_IMAGE')
    expected={'ci-tests.log','license-report.json','sbom.spdx.json','THIRD_PARTY_NOTICES.txt'}|{k+'.spdx.json' for k in refs}|{k+'.image.json' for k in refs}
    e=m['evidence'];require(isinstance(e,dict) and set(e)==expected,'CANDIDATE_EVIDENCE')
    for name,h in e.items():
        f=p.parent/name;require(not f.is_symlink() and f.is_file() and isinstance(h,str) and HEX.fullmatch(h),'EVIDENCE_MISSING');raw=read(f,64*1024*1024);require(bool(raw) and sha(raw)==h,'EVIDENCE_HASH')
    report=load(p.parent/'license-report.json',64*1024*1024);require(report.get('status')=='PASS' and report.get('blockedCount')==0,'LICENSE_GATE')
    for k,v in refs.items():
        im=load(p.parent/(k+'.image.json'));require(im=={'ref':v,'platform':'linux/amd64','manifestType':im.get('manifestType')} and im['manifestType'] in ['application/vnd.oci.image.manifest.v1+json','application/vnd.docker.distribution.manifest.v2+json'],'IMAGE_PLATFORM')
        sb=load(p.parent/(k+'.spdx.json'),64*1024*1024);require(isinstance(sb.get('spdxVersion'),str) and isinstance(sb.get('packages'),list) and sb['packages'],'SBOM_EMPTY')
    return m,sha(b)

def prepare(a):
    c=policy(a.policy);b,_=candidate(a.candidate);now=int(time.time());require(1<=a.days<=30,'EXPIRY_DAYS')
    require(a.rollback_compatible,'ROLLBACK_COMPATIBILITY_ATTESTATION_REQUIRED')
    m={'format':1,'product':'ccvv-ailab','version':b['version'],'sequence':a.sequence,'fromSequence':a.source,'channel':c['channel'],'issuedAt':now,'expiresAt':now+a.days*86400,'components':b['components'],'migrations':load(a.migrations) if a.migrations else [],'notes':read(a.notes,32768).decode('utf-8'),'rollbackCompatible':True}
    check_manifest(m,c,a.source,a.highest,now);write_new(a.output,encode(m));print('UNSIGNED candidate; review exact hashes before signing:',sha(encode(m)))

def review_template(a):
    c=policy(a.policy);raw=read(a.manifest,160*1024);m=parse(raw);b,bh=candidate(a.candidate)
    check_manifest(m,c,a.source,a.highest,int(time.time()));require(m['version']==b['version'] and m['components']==b['components'],'CANDIDATE_MISMATCH')
    checks={'stagingUpgrade','rollbackCompatibility','performance','pwa','security','imageLicenses','backupRestore'}
    if m['migrations']:checks.add('databaseMigration')
    if 'runtime' in m['components']:checks.add('runtimeCompatibility')
    obj={'reviewer':'','approvalSource':'','candidateSha256':bh,'manifestSha256':sha(raw),'reportSha256':sha(read(a.report,64*1024*1024)),'checks':{k:'NOT_RUN' for k in sorted(checks)},'waivers':{},'releaseStage':''}
    write_new(a.output,encode(obj));print('Review template only; actual human reviewer must fill evidence and results.')

def approval(a,m,bh,raw):
    r=load(a.approval)
    legacy={'reviewer','candidateSha256','manifestSha256','reportSha256','checks'}
    current=legacy|{'approvalSource','waivers','releaseStage'}
    require(isinstance(r,dict) and set(r) in (legacy,current),'APPROVAL_FIELDS')
    require(isinstance(r['reviewer'],str) and r['reviewer'].strip() and r['candidateSha256']==bh and r['manifestSha256']==sha(raw) and r['reportSha256']==sha(read(a.report,64*1024*1024)),'APPROVAL_BINDING')
    checks={'stagingUpgrade','rollbackCompatibility','performance','pwa','security','imageLicenses','backupRestore'}
    if m['migrations']:checks.add('databaseMigration')
    if 'runtime' in m['components']:checks.add('runtimeCompatibility')
    require(isinstance(r['checks'],dict) and set(r['checks'])==checks,'APPROVAL_GATE')
    require(r['checks'].get('rollbackCompatibility')=='PASS','ROLLBACK_COMPATIBILITY_ATTESTATION_REQUIRED')
    if set(r)==legacy:
        require(all(v=='PASS' for v in r['checks'].values()),'APPROVAL_GATE')
        return
    require(r['releaseStage'] in RELEASE_STAGES,'RELEASE_STAGE_INVALID')
    require(isinstance(r['approvalSource'],str) and re.fullmatch(r'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/[0-9]+',r['approvalSource']),'APPROVAL_SOURCE')
    require(isinstance(r['waivers'],dict),'APPROVAL_WAIVERS')
    waived={k for k,v in r['checks'].items() if v=='WAIVED'}
    require(all(v in ('PASS','WAIVED') for v in r['checks'].values()) and set(r['waivers'])==waived,'APPROVAL_GATE')
    for key,reason in r['waivers'].items():
        require(isinstance(reason,str) and len(reason.strip())>=20,'WAIVER_REASON_REQUIRED')
    require(not waived or r['releaseStage']=='alpha','WAIVER_STAGE_BLOCKED')

def key_private(path):
    """Reject a signing key that is reachable by principals other than the operator.

    POSIX uses mode bits. Windows has no POSIX modes (chmod is a no-op there), so the
    NTFS ACL is inspected instead and the check fails closed when it cannot be read.
    """
    path=Path(path)
    if not (path.is_file() and not path.is_symlink()): return False
    if os.name!='nt': return not path.stat().st_mode&0o077
    try:
        # icacls writes the localized console code page, so decode leniently.
        out=subprocess.run(['icacls',str(path)],capture_output=True,timeout=30).stdout.decode('utf-8','replace')
    except (OSError,subprocess.SubprocessError): return False
    principals=re.findall(r'([A-Za-z0-9_. -]+\\[A-Za-z0-9_. -]+?):\(',out)
    if not principals: return False
    allowed={'system','administrators','administrator','管理员','系統管理員'}
    user=(os.environ.get('USERNAME') or '').lower()
    for principal in principals:
        account=principal.split('\\')[-1].strip().lower()
        if account not in allowed and account!=user: return False
    return True

def sign(a):
    c=policy(a.policy);raw=read(a.manifest,160*1024);m=parse(raw);b,bh=candidate(a.candidate);now=int(time.time())
    check_manifest(m,c,a.source,a.highest,now);require(m['version']==b['version'] and m['components']==b['components'],'CANDIDATE_MISMATCH');approval(a,m,bh,raw)
    # Key is never copied to output, CI or public repository.
    key=Path(a.private_key);require(key_private(key),'PRIVATE_KEY_PERMISSIONS')
    pub=Path(a.public_key);der=subprocess.run(['openssl','pkey','-pubin','-in',str(pub),'-outform','DER'],check=True,capture_output=True).stdout
    require(len(der)==44 and der.startswith(bytes.fromhex('302a300506032b6570032100')),'ED25519_REQUIRED')
    with tempfile.TemporaryDirectory() as d:
        p=Path(d);(p/'manifest').write_bytes(raw);out=p/'envelope.json'
        subprocess.run([sys.executable,str(Path(__file__).resolve().parents[1]/'updater'/'release-sign.py'),str(p/'manifest'),str(key),str(out),'--key-id',c['keyId']],check=True)
        signed=read(out);actual,_=verify(parse(signed),pub,c,{'sequence':a.source,'highest':a.highest},now=now);require(actual==m,'ROUNDTRIP_MISMATCH');write_new(a.output,signed)
    print('SIGNED and verified by Update Engine; not yet published')

def checked(path,c,pub,source,highest,now=None):
    data=read(path);m,h=verify(parse(data),pub,c,{'sequence':source,'highest':highest},now=now);return m,h,data

def historical(path,c,pub):
    import base64
    data=read(path);e=parse(data);raw=base64.b64decode(e['payload'],validate=True);m=parse(raw)
    with trust.historical_key(data,c,pub) as (historical_policy,historical_pub):
        actual,digest=verify(e,historical_pub,historical_policy,{'sequence':m['fromSequence'],'highest':m['fromSequence']},now=m['issuedAt'])
        return actual,digest,data

def identity(m):return {k:v for k,v in m.items() if k not in {'issuedAt','expiresAt'}}

def stage(a):
    c=policy(a.policy);pub=Path(a.public_key);m,h,data=checked(a.envelope,c,pub,a.source,a.highest);root=Path(a.site).resolve();require(root.is_dir() and (root/'.ccvv-release-site').is_file(),'SITE_MARKER_REQUIRED')
    trust.active_release(c,pub,m)
    ch=c['channel'];archive=root/'releases'/ch;route=root/ch/f"from-{m['fromSequence']}.json";legacy=root/f'{ch}.json'
    for p in (root/'.ccvv-release-site',root/'releases',archive,route.parent,route,legacy,archive/str(m['sequence'])):
        require(not p.is_symlink(),'SITE_SYMLINK_REJECTED')
    # Validate immutable archive history; never regress a source pointer or overwrite an existing sequence with different content.
    past=[]; archive_hashes=set()
    for p in archive.glob('*/*.json'):
        require(not p.is_symlink() and not p.parent.is_symlink(),'SITE_SYMLINK_REJECTED');old,oh,old_bytes=historical(p,c,pub);require(p.parent.name==str(old['sequence']) and p.name==oh+'.json','ARCHIVE_IDENTITY');past.append(old);archive_hashes.add(trust.sha(old_bytes))
    registry=trust.registry(c,pub)
    if registry is not None:require(set(registry['retired']['envelopeSha256'])<=archive_hashes,'TRUST_PINNED_ARCHIVE_MISSING')
    maximum=max((x['sequence'] for x in past),default=0);same=[x for x in past if x['sequence']==m['sequence']]
    def same_release(x):
        if identity(x)==identity(m):return True
        return bool(getattr(a,'ota_multi_source',False)) and set(x['components'])=={'core'} and not x['migrations'] and x==dict(m,fromSequence=x['fromSequence'])
    require(all(same_release(x) for x in same),'SEQUENCE_COLLISION')
    require(m['sequence']>maximum or bool(same),'ARCHIVE_SEQUENCE_REGRESSION')
    if route.exists():
        old,_,_=historical(route,c,pub);require(old['fromSequence']==m['fromSequence'] and (m['sequence']>old['sequence'] or (identity(m)==identity(old) and m['expiresAt']>old['expiresAt'])),'SOURCE_POINTER_REGRESSION')
    target=archive/str(m['sequence'])/(h+'.json');require(not target.exists(),'ALREADY_ARCHIVED')
    replace_legacy=True
    if legacy.exists():
        old,_,_=historical(legacy,c,pub);replace_legacy=m['sequence']>old['sequence'] or (identity(m)==identity(old) and m['expiresAt']>old['expiresAt'])
    # Local staging only. Git commit is the publication transaction; inspect diff and push via owner-approved PR.
    for p in (archive,route.parent,target.parent):p.mkdir(parents=True,exist_ok=True)
    write_new(target,data);atomic(route,data,0o644)
    if replace_legacy:atomic(legacy,data,0o644)
    # Channel history index is derived from signature-verified immutable archives.
    history=[]
    for item in sorted(archive.glob('*/*.json'),reverse=True):
        require(not item.is_symlink() and not item.parent.is_symlink(),'SITE_SYMLINK_REJECTED')
        old,old_hash,_=historical(item,c,pub)
        history.append({'channel':ch,'version':old['version'],'sequence':old['sequence'],'fromSequence':old['fromSequence'],'issuedAt':old['issuedAt'],'expiresAt':old['expiresAt'],'keyId':load(item)['keyId'],'payloadSha256':old_hash,'path':str(item.relative_to(root)).replace('\\\\','/')})
    atomic(root/'releases'/f'{ch}-index.json',(json.dumps({'format':1,'product':'ccvv-ailab','channel':ch,'generatedAt':int(time.time()),'releases':history},ensure_ascii=False,indent=2)+'\n').encode(),0o644)
    print('Staged public files:',target.relative_to(root),route.relative_to(root),f'{ch}.json' if replace_legacy else '(legacy pointer unchanged)')

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    for name in ['prepare','review-template','sign','verify','stage']:
        s=sub.add_parser(name);s.add_argument('--policy',required=True);s.add_argument('--source',type=int,required=True);s.add_argument('--highest',type=int,required=True)
        if name in ['prepare','sign','review-template']:s.add_argument('--candidate',required=True);s.add_argument('--output',required=True)
        if name=='prepare':
            s.add_argument('--sequence',type=int,required=True);s.add_argument('--days',type=int,default=14);s.add_argument('--notes',required=True);s.add_argument('--migrations');s.add_argument('--rollback-compatible',action='store_true');s.set_defaults(func=prepare)
        elif name=='review-template':
            s.add_argument('--manifest',required=True);s.add_argument('--report',required=True);s.set_defaults(func=review_template)
        else:
            s.add_argument('--public-key',required=True)
            if name=='sign':
                for key in ['manifest','private-key','approval','report']:s.add_argument('--'+key,required=True)
                s.set_defaults(func=sign)
            else:
                s.add_argument('--envelope',required=True)
                if name=='stage':s.add_argument('--site',required=True);s.set_defaults(func=stage)
                else:s.set_defaults(func=lambda a:print(json.dumps(checked(a.envelope,policy(a.policy),a.public_key,a.source,a.highest)[0],ensure_ascii=False,indent=2)))
    a=p.parse_args()
    try:
        require(seq(a.source) and seq(a.highest) and a.source<=a.highest,'STATE_INVALID');a.func(a)
    except (Reject,ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError) as e:print('RELEASE BLOCKED:',str(e),file=sys.stderr);return 1
    return 0
if __name__=='__main__':raise SystemExit(main())
