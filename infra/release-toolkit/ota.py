#!/usr/bin/env python3
"""OTA orchestration: use the existing format-1 signature and verified history."""
import argparse, base64, hashlib, json, os, re, subprocess, sys, tempfile, time
from pathlib import Path
from types import SimpleNamespace
import release as rt
import trust

REQUEST = Path('release/ota-request.json')
KEYS = {'version','channel','stage','worker','notes','rollbackCompatible','waivers','catchupCompatibility'}
MANUAL_GATES = {'stagingUpgrade','performance','pwa','security','imageLicenses','backupRestore'}
FINAL_GATES = MANUAL_GATES | {'rollbackCompatibility'}
FINAL_REVIEW_FIELDS = {'format','sourceCommit','candidateSha256','reviewer','reviewedAt','expiresAt','checks'}
def request(path=REQUEST, package=Path('package.json')):
    return validate_request(rt.load(path),rt.load(package)['version'])

def validate_request(r,version):
    rt.require(isinstance(r,dict) and set(r)==KEYS,'OTA_REQUEST_FIELDS')
    rt.require(isinstance(r['version'],str) and len(r['version'])<=64 and rt.VERSION.fullmatch(r['version']),'OTA_VERSION')
    rt.require(r['version']==version,'OTA_PACKAGE_VERSION_MISMATCH')
    rt.require(r['channel'] in rt.CHANNELS and r['stage'] in ('alpha','stable'),'OTA_STAGE_UNSUPPORTED')
    rt.require((r['stage']=='alpha' and re.fullmatch(r'\d+\.\d+\.\d+-alpha\.\d+',r['version'])) or (r['stage']=='stable' and r['channel']=='stable' and re.fullmatch(r'\d+\.\d+\.\d+',r['version'])),'OTA_STAGE_VERSION_MISMATCH')
    rt.require(type(r['worker']) is bool and r['rollbackCompatible'] is True,'OTA_COMPATIBILITY_ATTESTATION_REQUIRED')
    rt.require(isinstance(r['notes'],str) and 8<=len(r['notes'].strip())<=8000,'OTA_NOTES')
    if r['stage']=='alpha':
        rt.require(isinstance(r['waivers'],dict) and set(r['waivers'])==MANUAL_GATES and all(isinstance(v,str) and 20<=len(v.strip())<=1000 and not v.startswith('EXAMPLE ONLY') for v in r['waivers'].values()),'OTA_EXPLICIT_WAIVERS_REQUIRED')
    else:
        rt.require(r['waivers']=={} and r['catchupCompatibility'] is None,'OTA_FINAL_NO_WAIVERS_OR_CATCHUP')
    reason=r['catchupCompatibility']
    rt.require(reason is None or (isinstance(reason,str) and 20<=len(reason.strip())<=1000 and not reason.startswith('EXAMPLE ONLY')),'OTA_CATCHUP_ATTESTATION_INVALID')
    return r

def validate_final_review(review,candidate_sha,source_commit,now=None):
    # Evidence hashes bind the owner's reviewed private reports to the exact candidate.
    # They are attestations, not an automated assertion that a report's conclusions are true.
    now=int(time.time()) if now is None else now
    rt.require(isinstance(review,dict) and set(review)==FINAL_REVIEW_FIELDS and type(review['format']) is int and review['format']==1,'OTA_FINAL_REVIEW_REQUIRED')
    rt.require(review['candidateSha256']==candidate_sha and isinstance(candidate_sha,str) and re.fullmatch(r'[a-f0-9]{64}',candidate_sha) and review['sourceCommit']==source_commit and isinstance(source_commit,str) and re.fullmatch(r'[a-f0-9]{40}',source_commit),'OTA_FINAL_REVIEW_BINDING')
    rt.require(isinstance(review['reviewer'],str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',review['reviewer']),'OTA_FINAL_REVIEWER')
    issued,expires=review['reviewedAt'],review['expiresAt']
    rt.require(type(issued) is int and type(expires) is int and issued<=now<expires and 0<expires-issued<=7*86400,'OTA_FINAL_REVIEW_EXPIRED')
    checks=review['checks']
    rt.require(isinstance(checks,dict) and set(checks)==FINAL_GATES,'OTA_FINAL_REVIEW_GATE_SET')
    for item in checks.values():
        rt.require(isinstance(item,dict) and set(item)=={'status','evidenceSha256'} and item['status']=='PASS' and isinstance(item['evidenceSha256'],str) and re.fullmatch(r'[a-f0-9]{64}',item['evidenceSha256']) and item['evidenceSha256']!='0'*64,'OTA_FINAL_REVIEW_GATE_FAILED')
    return review

def make_policy(channel,key_id):
    return {'keyId':key_id,'channel':channel,'repositories':{k:['ghcr.io/xavier9802/ccvv-ailab-'+k] for k in ('core','worker','runtime')}}

def read_history(root,policy,pub):
    ch=policy['channel']; archive=root/'releases'/ch; latest=root/(ch+'.json')
    rt.require((root/'.ccvv-release-site').is_file(),'SITE_MARKER_REQUIRED')
    paths=list(archive.glob('*/*.json'))
    pointers=list((root/ch).glob('from-*.json'))
    rt.require(latest.is_file(),'OTA_CHANNEL_BOOTSTRAP_REQUIRED')
    maximum=0; seen=set(); manifests=[]; archive_hashes=set()
    for p in paths+pointers+[latest]:
        rt.require(not p.is_symlink() and not p.parent.is_symlink(),'SITE_SYMLINK_REJECTED')
        m,d,raw=rt.historical(p,policy,pub)
        if p in paths:
            archive_hashes.add(trust.sha(raw))
            rt.require(p.parent.name==str(m['sequence']) and p.name==d+'.json','ARCHIVE_IDENTITY')
        if p in pointers:
            rt.require(p.name==f"from-{m['fromSequence']}.json",'SOURCE_POINTER_IDENTITY')
        maximum=max(maximum,m['sequence']); seen.add(m['version']); manifests.append(m)
    current,_,_=rt.historical(latest,policy,pub)
    registry=trust.registry(policy,pub)
    if registry is not None:
        rt.require(set(registry['retired']['envelopeSha256'])<=archive_hashes,'TRUST_PINNED_ARCHIVE_MISSING')
        rt.require(maximum>=registry['baseline']['sequence'],'TRUST_HISTORY_REGRESSION')
        if maximum==registry['baseline']['sequence']:
            rt.require(trust.sha(latest.read_bytes())==registry['baseline']['envelopeSha256'],'TRUST_BASELINE_CHANGED')
    rt.require(current['sequence']==maximum,'OTA_LATEST_NOT_HIGHEST')
    return maximum,current,seen,manifests

def verified_history(root,policy,pub,version):
    maximum,current,seen,_=read_history(root,policy,pub)
    rt.require(version not in seen,'OTA_VERSION_ALREADY_EXISTS')
    # A final version advances beyond all alpha versions of the same base.
    def release_version(v):
        match=re.fullmatch(r'(\d+)\.(\d+)\.(\d+)(?:-alpha\.(\d+))?',v)
        rt.require(match is not None,'OTA_VERSION_ORDER_UNSUPPORTED')
        base=tuple(map(int,match.groups()[:3])); alpha=match.group(4)
        return (*base,1 if alpha is None else 0,0 if alpha is None else int(alpha))
    rt.require(release_version(version)>release_version(current['version']),'OTA_VERSION_NOT_ADVANCING')
    rt.require(maximum<2**31-1,'OTA_SEQUENCE_EXHAUSTED')
    return maximum

def compatible_sources(root,policy,pub,version):
    """Use only verified Core-only, migration-free historical transitions."""
    highest=verified_history(root,policy,pub,version)
    _,_,_,history=read_history(root,policy,pub)
    sources={highest}
    edges={(m['fromSequence'],m['sequence']) for m in history
           if set(m['components'])=={'core'} and not m['migrations'] and m['rollbackCompatible'] is True}
    changed=True
    while changed:
        before=len(sources)
        sources.update(a for a,b in edges if b in sources)
        changed=len(sources)!=before
    # Bound each release to the latest plus 15 verified predecessor routes.
    registry=trust.registry(policy,pub)
    if registry is not None:sources={n for n in sources if n>=registry['baseline']['sequence']}
    return [highest]+sorted(sources-{highest},reverse=True)[:15]

def trusted_public(path):
    expected=os.environ.get('RELEASE_PUBLIC_KEY_SHA256','')
    rt.require(re.fullmatch(r'[a-f0-9]{64}',expected) and hashlib.sha256(path.read_bytes()).hexdigest()==expected,'TRUSTED_PUBLIC_KEY_FINGERPRINT_MISMATCH')

def sign_bundle(root,out,candidate_path,r,final_review=None):
    key_id=os.environ['RELEASE_KEY_ID']; policy=make_policy(r['channel'],key_id)
    rt.require(re.fullmatch(r'[A-Za-z0-9_-]{1,64}',key_id),'OTA_KEY_ID')
    c,candidate_sha=rt.candidate(candidate_path)
    validate_request(r,c['version'])
    if r['stage']=='stable':validate_final_review(final_review,candidate_sha,c['sourceCommit'])
    else:rt.require(final_review is None,'OTA_FINAL_REVIEW_UNEXPECTED')
    rt.require(c['version']==r['version'] and c['sourceCommit']==os.environ['GITHUB_SHA'] and c['run']==os.environ['GITHUB_RUN_ID']+'-'+os.environ['GITHUB_RUN_ATTEMPT'],'OTA_CANDIDATE_PROVENANCE')
    rt.require(set(c['components'])==({'core','worker'} if r['worker'] else {'core'}),'OTA_COMPONENT_MISMATCH')
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    # The key is injected exclusively into this signing step, never the build/publish job.
    pem=os.environ.pop('OTA_ED25519_PRIVATE_KEY','')
    rt.require(bool(pem) and len(pem)<8192,'OTA_SIGNING_KEY_NOT_CONFIGURED')
    with tempfile.TemporaryDirectory(prefix='ota-key-') as tmp:
        key=Path(tmp)/'private.pem'; pub=out/'release-public.pem'
        fd=os.open(key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f:f.write(pem.rstrip()+'\n')
        del pem
        subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        trusted_public(pub)
        sources=compatible_sources(root,policy,pub,r['version'])
        source=sources[0]
        if r['worker'] or not r['catchupCompatibility']:sources=sources[:1]
        args=dict(policy=out/'policy.json',candidate=candidate_path,source=source,highest=source)
        args['policy'].write_bytes(rt.encode(policy))
        notes=out/'notes.md';notes.write_text(r['notes'],encoding='utf-8')
        manifest=out/'manifest.json'
        rt.prepare(SimpleNamespace(**args,sequence=source+1,days=30,notes=notes,migrations=None,rollback_compatible=True,output=manifest))
        report=out/'report.json'
        report.write_bytes(rt.encode({'commit':c['sourceCommit'],'run':c['run'],'request':r,'automatedEvidence':c['evidence'],'rollbackCompatibility':'reviewed evidence' if final_review else 'publisher attestation; not a real rollback drill',**({'finalReview':final_review} if final_review else {})}))
        approval=out/'approval.json'
        rt.review_template(SimpleNamespace(**args,manifest=manifest,report=report,output=approval))
        a=rt.load(approval);a.update(reviewer=os.environ.get('OTA_APPROVAL_REVIEWER','Reviewed OTA request on protected main'),approvalSource=os.environ.get('OTA_APPROVAL_SOURCE','https://github.com/xavier9802/ccvv-ailab/actions/runs/'+os.environ['GITHUB_RUN_ID']),releaseStage=r['stage'],waivers=r['waivers'])
        if final_review:a['reviewer']=final_review['reviewer'];a['checks']={k:'PASS' for k in a['checks']}
        else:a['checks']={k:'PASS' if k=='rollbackCompatibility' else 'WAIVED' for k in a['checks']}
        approval.write_bytes(rt.encode(a))
        rt.sign(SimpleNamespace(**args,manifest=manifest,report=report,approval=approval,private_key=key,public_key=pub,output=out/'signed.json'))
        primary=rt.load(manifest)
        for n in sources[1:]:
            route=out/f'from-{n}.json'
            route_manifest=out/f'manifest-{n}.json'
            route_approval=out/f'approval-{n}.json'
            route_manifest.write_bytes(rt.encode(dict(primary,fromSequence=n)))
            alternate=dict(args,source=n)
            rt.review_template(SimpleNamespace(**alternate,manifest=route_manifest,report=report,output=route_approval))
            review=rt.load(route_approval)
            review.update(reviewer=a['reviewer'],approvalSource=a['approvalSource'],releaseStage=a['releaseStage'],waivers=a['waivers'],checks=a['checks'])
            route_approval.write_bytes(rt.encode(review))
            rt.sign(SimpleNamespace(**alternate,manifest=route_manifest,report=report,approval=route_approval,private_key=key,public_key=pub,output=route))
    (out/'base.txt').write_text(subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()+'\n')

def stage_bundle(root,bundle,r):
    pub=bundle/'release-public.pem';trusted_public(pub)
    policy=make_policy(r['channel'],os.environ['RELEASE_KEY_ID'])
    rt.require(rt.load(bundle/'policy.json')==policy,'OTA_POLICY_MISMATCH')
    expected=(bundle/'base.txt').read_text().strip()
    actual=subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()
    rt.require(re.fullmatch(r'[a-f0-9]{40}',expected) and expected==actual,'RELEASE_BASE_MOVED')
    sources=compatible_sources(root,policy,pub,r['version'])
    if r['worker'] or not r['catchupCompatibility']:sources=sources[:1]
    source=sources[0]
    rt.require({p.name for p in bundle.glob('from-*.json')}=={f'from-{n}.json' for n in sources[1:]},'OTA_ROUTE_SET_MISMATCH')
    envelope=bundle/'signed.json'
    m,d,_=rt.checked(envelope,policy,pub,source,source)
    rt.require(m['sequence']==source+1 and m['version']==r['version'] and m['notes']==r['notes'] and not m['migrations'] and set(m['components'])==({'core','worker'} if r['worker'] else {'core'}),'OTA_SIGNED_REQUEST_MISMATCH')
    routes=[(source,envelope,m,d)]
    for n in sources[1:]:
        path=bundle/f'from-{n}.json'
        alt,h,_=rt.checked(path,policy,pub,n,source)
        rt.require(alt==dict(m,fromSequence=n),'OTA_ROUTE_CONTENT_MISMATCH')
        routes.append((n,path,alt,h))
    paths=[r['channel']+'.json',f"releases/{r['channel']}-index.json"]
    for n,path,alt,h in routes:
        rt.stage(SimpleNamespace(policy=bundle/'policy.json',public_key=pub,envelope=path,source=n,highest=source,site=root,ota_multi_source=True))
        paths.extend([f"{r['channel']}/from-{n}.json",f"releases/{r['channel']}/{m['sequence']}/{h}.json"])
    rt.require((root/(r['channel']+'.json')).read_bytes()==envelope.read_bytes(),'OTA_PRIMARY_POINTER_MISMATCH')
    return {'source':source,'sources':sources,'sequence':m['sequence'],'base':actual,'paths':paths,'channel':r['channel']}

def main():
    p=argparse.ArgumentParser();p.add_argument('op',choices=['request','sign','stage']);p.add_argument('--site',type=Path,default=Path('release-site'));p.add_argument('--bundle',type=Path,default=Path('ota-bundle'));p.add_argument('--candidate',type=Path,default=Path('release-output/candidate/candidate.json'));p.add_argument('--final-review',type=Path);a=p.parse_args()
    r=request()
    if a.op=='request':
        with open(os.environ['GITHUB_OUTPUT'],'a') as f:
            for k in ('version','channel','worker'):f.write(f"{k}={str(r[k]).lower()}\n")
    elif a.op=='sign':sign_bundle(a.site,a.bundle,a.candidate,r,rt.load(a.final_review) if a.final_review else None)
    else:
        result=stage_bundle(a.site,a.bundle,r)
        Path('ota-publish.json').write_bytes(rt.encode(result))
        with open(os.environ['GITHUB_ENV'],'a') as f:
            for key,val in [('RELEASE_BASE_SHA',result['base']),('RELEASE_SOURCE_SEQUENCE',result['source']),('RELEASE_CHANNEL',result['channel'])]:f.write(f'{key}={val}\n')

if __name__=='__main__':
    try:main()
    except (rt.Reject,ValueError,KeyError,OSError,subprocess.CalledProcessError) as e:
        # Do not print subprocess commands, environment or secret contents.
        print('OTA rejected: '+str(e) if isinstance(e,rt.Reject) else 'OTA execution failed: '+type(e).__name__,file=sys.stderr);sys.exit(1)
