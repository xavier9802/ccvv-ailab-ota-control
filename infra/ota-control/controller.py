#!/usr/bin/env python3
"""Trusted controller. Never execute code from the private source artifact."""
import argparse, hashlib, json, os, re, stat, subprocess, sys, tempfile, time, urllib.request, urllib.error, zipfile
from pathlib import Path
from urllib.parse import urlsplit
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'release-toolkit'))
import ota, release as rt, trust
from agent import require, Reject

SOURCE='xavier9802/ccvv-ailab'
CONTROL='xavier9802/ccvv-ailab-ota-control'
FEED='https://xavier9802.github.io/ccvv-ailab-releases'
HEX=re.compile(r'[0-9a-f]{64}\Z')
SHA=re.compile(r'[0-9a-f]{40}\Z')
LIMIT=160*1024*1024
SBOM_LIMIT=64*1024*1024  # same bound as archive entries and release.candidate()
FIELDS={'format','sourceCommit','runId','runAttempt','artifactId','artifactSha256','candidateSha256','components','expectedFeedSequence','expectedFeedSha256','request'}
def read_auth(path):
    a=rt.load(path)
    require(isinstance(a,dict) and set(a) in (FIELDS,FIELDS|{'finalReview'},FIELDS|{'finalReview','autoRelease'}) and type(a['format']) is int and a['format']==1,'CONTROL_AUTH_FIELDS')
    if 'autoRelease' in a:require(a['autoRelease'] is True,'CONTROL_AUTO_RELEASE_FLAG')
    require(isinstance(a['sourceCommit'],str) and SHA.fullmatch(a['sourceCommit']),'CONTROL_SOURCE_COMMIT')
    for k in ('runId','runAttempt','artifactId'):
        require(type(a[k]) is int and 0<a[k]<2**53,'CONTROL_RUN_ID')
    for k in ('artifactSha256','candidateSha256','expectedFeedSha256'):
        require(isinstance(a[k],str) and HEX.fullmatch(a[k]),'CONTROL_DIGEST')
    require(type(a['expectedFeedSequence']) is int and 4<=a['expectedFeedSequence']<2**31-1,'CONTROL_FEED_SEQUENCE')
    r=a['request'];require(isinstance(r,dict) and 'version' in r,'CONTROL_REQUEST')
    ota.validate_request(r,r['version'])
    if r['stage']=='stable':ota.validate_final_review(a.get('finalReview'),a['candidateSha256'],a['sourceCommit'])
    else:require('finalReview' not in a,'OTA_FINAL_REVIEW_UNEXPECTED')
    require(r['channel']=='stable','CONTROL_STABLE_ONLY')
    kinds={'core','worker'} if r['worker'] else {'core'}
    c=a['components'];require(isinstance(c,dict) and set(c)==kinds,'CONTROL_COMPONENTS')
    for k,v in c.items():
        require(isinstance(v,str) and re.fullmatch('ghcr\\.io/xavier9802/ccvv-ailab-'+k+r'@sha256:[a-f0-9]{64}',v) and not v.endswith('0'*64),'CONTROL_IMAGE')
    return a
def run_identity(a,run,artifact,workflow,jobs):
    require(workflow.get('path')=='.github/workflows/ota-release.yml' and run.get('workflow_id')==workflow.get('id'),'CONTROL_WORKFLOW_ID')
    require(run.get('id')==a['runId'] and run.get('run_attempt')==a['runAttempt'] and run.get('head_sha')==a['sourceCommit'] and run.get('head_branch')=='main' and run.get('event') in ('push','workflow_dispatch') and run.get('status')=='completed' and run.get('conclusion')=='success','CONTROL_RUN_NOT_APPROVED')
    require((run.get('head_repository') or {}).get('full_name')==SOURCE and (run.get('repository') or {}).get('full_name')==SOURCE,'CONTROL_RUN_REPOSITORY')
    required={'preflight','tests','candidate'}
    passed={j['name'] for j in jobs if j.get('status')=='completed' and j.get('conclusion')=='success'}
    require(required<=passed,'CONTROL_REQUIRED_BUILD_JOBS')
    w=artifact.get('workflow_run') or {}
    require(artifact.get('id')==a['artifactId'] and artifact.get('name')=='private-release-candidate' and artifact.get('expired') is False and w.get('id')==a['runId'] and w.get('head_sha')==a['sourceCommit'],'CONTROL_ARTIFACT_RUN')
    require(artifact.get('digest')=='sha256:'+a['artifactSha256'] and type(artifact.get('size_in_bytes')) is int and 0<artifact['size_in_bytes']<=LIMIT,'CONTROL_ARTIFACT_DIGEST')
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
def api(path,token,opener=None):
    opener=opener or urllib.request.build_opener(NoRedirect())
    request=urllib.request.Request('https://api.github.com/repos/'+SOURCE+path,headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'CCVV-OTA-Control'})
    try:
        with opener.open(request,timeout=30) as res:
            data=res.read(4*1024*1024+1);require(len(data)<=4*1024*1024,'CONTROL_API_RESPONSE_SIZE')
    except urllib.error.HTTPError as e:
        # Classify only fixed endpoints/status; never log URLs, response bodies or credentials.
        if path.startswith('/branches/'):kind='SOURCE_BRANCH'
        elif path.startswith('/actions/workflows/') and '/runs?' in path:kind='WORKFLOW_RUN_LIST'
        elif path.startswith('/actions/workflows/'):kind='WORKFLOW'
        elif '/attempts/' in path:kind='RUN_JOBS'
        elif '/artifacts?' in path:kind='RUN_ARTIFACT_LIST'
        elif path.startswith('/actions/artifacts/'):kind='ARTIFACT'
        elif path.startswith('/actions/runs/'):kind='RUN'
        else:kind='SOURCE_API'
        raise Reject('CONTROL_'+kind+'_HTTP_'+str(e.code)) from None
    return rt.parse(data)
def download(a,token,out):
    workflow=api('/actions/workflows/ota-release.yml',token)
    run=api('/actions/runs/'+str(a['runId']),token)
    jobs=api('/actions/runs/'+str(a['runId'])+'/attempts/'+str(a['runAttempt'])+'/jobs?per_page=100',token)
    require(jobs.get('total_count',101)<=100,'CONTROL_JOB_PAGE_LIMIT')
    artifact=api('/actions/artifacts/'+str(a['artifactId']),token)
    run_identity(a,run,artifact,workflow,jobs.get('jobs',[]))
    opener=urllib.request.build_opener(NoRedirect())
    request=urllib.request.Request('https://api.github.com/repos/'+SOURCE+'/actions/artifacts/'+str(a['artifactId'])+'/zip',headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','User-Agent':'CCVV-OTA-Control'})
    try:
        response=opener.open(request,timeout=30)
    except urllib.error.HTTPError as e:
        require(e.code in (301,302,303,307,308),'CONTROL_ARTIFACT_DOWNLOAD_HTTP_'+str(e.code))
        url=e.headers.get('Location','');u=urlsplit(url)
        require(u.scheme=='https' and u.hostname and not u.username and not u.password and not u.fragment,'CONTROL_ARTIFACT_REDIRECT')
        # Never forward the source Authorization header to the signed download URL.
        try:
            response=opener.open(urllib.request.Request(url,headers={'User-Agent':'CCVV-OTA-Control'}),timeout=60)
        except urllib.error.HTTPError as failure:
            raise Reject('CONTROL_ARTIFACT_STORAGE_HTTP_'+str(failure.code)) from None
    h=hashlib.sha256();n=0
    with response as res,out.open('xb') as f:
        while True:
            b=res.read(1024*1024)
            if not b:break
            n+=len(b);require(n<=LIMIT,'CONTROL_ARTIFACT_TOO_LARGE');h.update(b);f.write(b)
    require(h.hexdigest()==a['artifactSha256'],'CONTROL_DOWNLOADED_DIGEST')
def safe_extract(archive,dest,a):
    require(archive.stat().st_size<=LIMIT and trust.sha(archive.read_bytes())==a['artifactSha256'],'CONTROL_DOWNLOADED_DIGEST')
    kinds=set(a['components'])
    expected={'candidate.json','ci-tests.log','license-report.json','sbom.spdx.json','THIRD_PARTY_NOTICES.txt'}|{k+'.spdx.json' for k in kinds}|{k+'.image.json' for k in kinds}
    optional={k+'.build.json' for k in kinds}
    if a.get('autoRelease') is True:expected|={'performance.json','security-evidence.json','release-request.json','release-gates.json'}
    dest.mkdir(mode=0o700)
    with zipfile.ZipFile(archive) as z:
        infos=z.infolist();names=[i.filename for i in infos]
        require(len(infos)<=20 and len(names)==len(set(names)) and expected<=set(names)<=expected|optional,'CONTROL_ARCHIVE_FILESET')
        require(sum(i.file_size for i in infos)<=LIMIT,'CONTROL_ARCHIVE_EXPANSION')
        for i in infos:
            mode=(i.external_attr>>16)&0xffff
            require(not i.is_dir() and (stat.S_IFMT(mode) in (0,stat.S_IFREG)) and not i.flag_bits&1 and i.file_size<=64*1024*1024,'CONTROL_ARCHIVE_ENTRY')
            if i.filename in expected:
                with z.open(i) as src,(dest/i.filename).open('xb') as out:
                    n=0
                    while True:
                        b=src.read(1024*1024)
                        if not b:break
                        n+=len(b);require(n<=i.file_size,'CONTROL_ARCHIVE_SIZE');out.write(b)
                    require(n==i.file_size,'CONTROL_ARCHIVE_SIZE')
    check_candidate(dest,a)
def check_candidate(dest,a):
    candidate,sha=rt.candidate(dest/'candidate.json')
    require(sha==a['candidateSha256'] and candidate['version']==a['request']['version'] and candidate['components']==a['components'] and candidate['sourceCommit']==a['sourceCommit'] and candidate['run']==str(a['runId'])+'-'+str(a['runAttempt']),'CONTROL_CANDIDATE_AUTH_MISMATCH')
    if a.get('autoRelease') is True:check_auto_evidence(dest,a)
    return candidate

def verified_container_root(sbom,image_ref):
    """Return the sole structural SPDX image root, never a software-package exemption."""
    if not isinstance(image_ref,str) or not re.fullmatch(r'ghcr\.io/[a-z0-9][a-z0-9-]*/ccvv-ailab-(?:core|worker|runtime)@sha256:[a-f0-9]{64}',image_ref):
        return None
    name,version=image_ref.rsplit('@',1)
    packages=sbom.get('packages')
    relationships=sbom.get('relationships')
    if not isinstance(packages,list) or len(packages)<2 or not isinstance(relationships,list):
        return None
    if not all(isinstance(p,dict) and isinstance(p.get('SPDXID'),str) and p['SPDXID'] for p in packages):
        return None
    ids={p['SPDXID'] for p in packages}
    if len(ids)!=len(packages):return None
    roots=[p for p in packages if p.get('primaryPackagePurpose')=='CONTAINER' or p['SPDXID'].startswith('SPDXRef-DocumentRoot-Image-')]
    if len(roots)!=1:return None
    root=roots[0];rid=root['SPDXID']
    if (root.get('primaryPackagePurpose')!='CONTAINER' or root.get('name')!=name
        or root.get('versionInfo')!=version or not rid.startswith('SPDXRef-DocumentRoot-Image-')
        or root.get('filesAnalyzed') is not True or not isinstance(root.get('packageVerificationCode'),dict)):
        return None
    if not all(isinstance(r,dict) for r in relationships):return None
    described=[r.get('relatedSpdxElement') for r in relationships if r.get('spdxElementId')=='SPDXRef-DOCUMENT' and r.get('relationshipType')=='DESCRIBES']
    if sbom.get('SPDXID')!='SPDXRef-DOCUMENT' or described!=[rid]:return None
    contained={r.get('relatedSpdxElement') for r in relationships if r.get('spdxElementId')==rid and r.get('relationshipType')=='CONTAINS'}
    if not ids-{rid}<=contained or rid in contained:return None
    return rid

# Verified upstream metadata for exact pinned binary records, not a waiver.
BINARY_ANNOTATOR='Tool: CCVV-AILAB-Binary-Evidence-1'
BINARY_NOTICE_ROOT='/usr/share/doc/ccvv-ailab/upstream/'
BINARY_VENDOR_SHA='ac256a1197b47713836348752cca8745012fa779afb9aa0e36ebdd65c7dc91a5'
BINARY_VENDOR_MODULES_SHA='c7297bf2534160963bfff6747ea07a1072a05fa0c772a9ef410c836ccbceb1c6'
BINARY_NODE_NOTICE={'Node-v22.23.5-LICENSE.txt':('a640a1f4708257449c53645022c8762488d7261f','c738ae413cf561f174e34f6961f8ca458aae2369a73640dda6234c629b98bcc4')}
BINARY_DOCKER_NOTICES={
    'Docker-CLI-v28.5.2-LICENSE.txt':('9c8e20ab85c1d538df580fdf137c933707fc92b1','2d81ea060825006fc8f3fe28aa5dc0ffeb80faf325b612c955229157b8c10dc0'),
    'Docker-CLI-v28.5.2-NOTICE.txt':('1c40faaec612667a766c3f53e61845d042e8147a','a8c869fbda819afb8d80e0ac19bac52e766bc6c19cb38cf94f52d64c4be2aab6'),
    'Go-v1.25.3-LICENSE.txt':('2a7cf70da6e498df9c11ab6a5eaa2ddd7af34da4',None),
    'Go-v1.25.3-PATENTS.txt':('733099041f84fa1e58611ab2e11af51c1f26d1d2',None)}
BINARY_IDENTITIES={
    'node':{'name':'node','versionInfo':'22.23.5','purl':'pkg:generic/node@22.23.5',
            'sourceInfo':'acquired package info from the following paths: /usr/local/bin/node',
            'sha256':'2f822d544601dfff107f57d945b649d15c5bf6302595735a6bd9cdc7ee9669bd',
            'version':'22.23.5','notices':BINARY_NODE_NOTICE,
            'upstreamLicense':'Node.js combined upstream LICENSE, including bundled notices',
            'upstreamCommit':'60553651579ec33ca1aef9e1eedab2c3855f1f7e'},
    'docker':{'name':'github.com/docker/cli/cmd/docker','versionInfo':'UNKNOWN','purl':'pkg:golang/github.com/docker/cli/cmd/docker',
              'sourceInfo':'acquired package info from go module information: /usr/local/bin/docker',
              'sha256':'6820392e4066adec6915f5e70bba0d287242dd13cae80f401d9a9eaa6361f3c9',
              'version':'28.5.2','notices':BINARY_DOCKER_NOTICES,
              'upstreamLicense':'Apache-2.0 (Docker CLI source); retain separate vendor and Go runtime notices',
              'upstreamCommit':'ecc694264de6b34e4b59d16245603382f22fa813'}}
def verified_binary_metadata(sbom,image_ref):
    """Accept only exact package identities with independently pinned image-file evidence.

    The original Syft fields stay NOASSERTION. This is affirmative upstream
    metadata evidence, not a conclusion that all distribution obligations
    have been discharged. Missing, substituted or extra evidence fails closed.
    """
    try:
        if not isinstance(image_ref,str) or not re.fullmatch(r'ghcr\.io/xavier9802/ccvv-ailab-(?:core|worker)@sha256:[a-f0-9]{64}',image_ref):
            return set()
        if verified_container_root(sbom,image_ref) is None:return set()
        anns=[a for a in sbom.get('annotations',[]) if isinstance(a,dict) and a.get('annotator')==BINARY_ANNOTATOR]
        if len(anns)!=1 or anns[0].get('annotationType')!='OTHER':return set()
        report=json.loads(anns[0]['comment'])
        if set(report)!= {'format','image','records','scope'} or type(report['format']) is not int or report['format']!=1 or report['image']!=image_ref or report['scope']!='upstream-license-metadata':return set()
        keys={'node','docker'} if '/ccvv-ailab-worker@' in image_ref else {'node'}
        records=report['records']
        if not isinstance(records,dict) or set(records)!=keys:return set()
        result=set()
        for key in keys:
            expected=BINARY_IDENTITIES[key];item=records[key]
            fields={'spdxId','binary','version','sha256','notices','upstreamLicense','upstreamCommit'}
            if key=='docker':fields|={'goBuildInfo','vendor'}
            if not isinstance(item,dict) or set(item)!=fields:return set()
            if any(item[k]!=expected[k] for k in ('version','sha256','upstreamLicense','upstreamCommit')) or item['binary']!='/usr/local/bin/'+key:return set()
            packages=[p for p in sbom['packages'] if p.get('name')==expected['name']]
            if len(packages)!=1:return set()
            package=packages[0]
            if item['spdxId']!=package.get('SPDXID') or not isinstance(item['spdxId'],str):return set()
            if any(package.get(k)!=expected[k] for k in ('versionInfo','sourceInfo')):return set()
            if [r.get('referenceLocator') for r in package.get('externalRefs',[]) if r.get('referenceType')=='purl']!=[expected['purl']]:return set()
            if package.get('licenseDeclared')!='NOASSERTION' or package.get('licenseConcluded')!='NOASSERTION':return set()
            if set(item['notices'])!=set(expected['notices']):return set()
            for filename,(gitblob,digest) in expected['notices'].items():
                n=item['notices'][filename]
                if set(n)!= {'path','sha256','upstreamGitBlob'} or n['path']!=BINARY_NOTICE_ROOT+filename or n['upstreamGitBlob']!=gitblob or not re.fullmatch('[a-f0-9]{64}',n['sha256']) or (digest is not None and n['sha256']!=digest):return set()
            if key=='docker':
                go=item['goBuildInfo']
                if not isinstance(go,str) or len(go)>16384 or not all(s in go for s in (': go1.25.3','\tpath\tgithub.com/docker/cli/cmd/docker','GitCommit=ecc6942','Version=28.5.2','\tbuild\tGOARCH=amd64','\tbuild\tGOOS=linux')):return set()
                if item['vendor']!={'sourceCommit':'ecc694264de6b34e4b59d16245603382f22fa813','vendorTree':'4435739099930ff73dde5e664713ab10e57a13a2','noticeCount':128,'noticesSha256':BINARY_VENDOR_SHA,'modulesSha256':BINARY_VENDOR_MODULES_SHA}:return set()
            result.add(item['spdxId'])
        return result if len(result)==len(keys) else set()
    except (ValueError,KeyError,TypeError,AttributeError):return set()

def check_auto_evidence(dest,a):
    request=rt.load(dest/'release-request.json')
    require(request==a['request'],'CONTROL_RELEASE_REQUEST_MISMATCH')
    gates=rt.load(dest/'release-gates.json')
    require(isinstance(gates,dict) and gates.get('format')==1 and gates.get('status')=='PASS' and gates.get('errors')==[],'CONTROL_AUTOMATED_GATES_BLOCKED')
    require(gates.get('sourceCommit')==a['sourceCommit'] and gates.get('run')==str(a['runId'])+'-'+str(a['runAttempt']) and gates.get('candidateSha256')==a['candidateSha256'],'CONTROL_GATE_CANDIDATE_BINDING')
    expected={'ci-tests.log','performance.json','security-evidence.json','license-report.json'}|{k+'.spdx.json' for k in a['components']}
    evidence=gates.get('evidence');require(isinstance(evidence,dict) and set(evidence)==expected,'CONTROL_GATE_EVIDENCE_SET')
    for name,value in evidence.items():
        require(isinstance(value,str) and HEX.fullmatch(value) and trust.sha((dest/name).read_bytes())==value,'CONTROL_GATE_EVIDENCE_HASH')
    log=(dest/'ci-tests.log').read_text(encoding='utf-8',errors='replace')
    require('PASS: real combined PostgreSQL + filesystem upgrade' in log and 'PASS: actual shared runtime build' in log,'CONTROL_STAGING_UPGRADE_EVIDENCE')
    require('failed-health rollback' in log and 'explicit version-and-state rollback' in log,'CONTROL_ROLLBACK_EVIDENCE')
    require('Chrome hydration, Server Action, scoped PWA registration and offline resource' in log and 'V5 PWA contract' in log,'CONTROL_PWA_EVIDENCE')
    require('verified backup/restore' in log and 'real app-role custom archive restore' in log and 'retained disabled original database' in log,'CONTROL_BACKUP_RESTORE_EVIDENCE')
    require('real non-root read-only Docker' in log and 'scoped role, cross-database isolation' in log,'CONTROL_SECURITY_EVIDENCE')
    performance=rt.load(dest/'performance.json')
    pc=performance.get('container',{})
    require(performance.get('format')==1 and type(pc.get('memoryLimitBytes')) is int and 0<pc['memoryLimitBytes']<=2*1024**3 and type(pc.get('nanoCpus')) is int and pc['nanoCpus']>0 and pc.get('oomKilled') is False and pc.get('restartCount')==0 and bool(performance.get('stats',{}).get('MemUsage')),'CONTROL_PERFORMANCE_EVIDENCE')
    security=rt.load(dest/'security-evidence.json')
    require(security.get('format')==1 and security.get('sourceCommit')==a['sourceCommit'] and security.get('dependencyAudit')=='PASS' and security.get('unitIntegrationTests')=='PASS' and security.get('containerIsolation')=='PASS','CONTROL_SECURITY_ATTESTATION')
    license_report=rt.load(dest/'license-report.json')
    require(license_report.get('status')=='PASS' and license_report.get('blockedCount')==0,'CONTROL_SOURCE_LICENSE_GATE')
    for name in sorted(k for k in expected if k.endswith('.spdx.json')):
        sbom=rt.load(dest/name,SBOM_LIMIT);packages=sbom.get('packages')
        require(isinstance(packages,list) and bool(packages),'CONTROL_IMAGE_SBOM_EMPTY')
        image_ref=a['components'][name.removesuffix('.spdx.json')]
        root_id=verified_container_root(sbom,image_ref)
        binary_ids=verified_binary_metadata(sbom,image_ref)
        for package in packages:
            if (root_id is not None and package.get('SPDXID')==root_id) or package.get('SPDXID') in binary_ids:continue
            declared=str(package.get('licenseDeclared') or '').strip()
            concluded=str(package.get('licenseConcluded') or '').strip()
            unknown={'','NOASSERTION','NONE','UNKNOWN','UNLICENSED'}
            raw_info=package.get('licenseInfoInFiles') or []
            known_info=isinstance(raw_info,list) and any(isinstance(v,str) and v.strip().upper() not in unknown for v in raw_info)
            require(declared.upper() not in unknown or concluded.upper() not in unknown or known_info,'CONTROL_IMAGE_LICENSE_UNKNOWN')
    checks=gates.get('checks');require(isinstance(checks,dict) and set(checks)==ota.FINAL_GATES,'CONTROL_GATE_SET')
    mapping={
      'stagingUpgrade':['ci-tests.log'],
      'rollbackCompatibility':['ci-tests.log'],
      'performance':['performance.json'],
      'pwa':['ci-tests.log'],
      'security':['ci-tests.log','security-evidence.json'],
      'imageLicenses':['license-report.json']+sorted(k for k in expected if k.endswith('.spdx.json')),
      'backupRestore':['ci-tests.log']}
    for name,files in mapping.items():
        item=checks[name];require(isinstance(item,dict) and set(item)=={'status','evidenceSha256'} and item['status']=='PASS','CONTROL_GATE_NOT_PASSED')
        material=''.join(k+':'+evidence[k]+'\n' for k in sorted(files))
        require(hashlib.sha256(material.encode()).hexdigest()==item['evidenceSha256'],'CONTROL_GATE_DIGEST_MISMATCH')
    review=a.get('finalReview');require(isinstance(review,dict) and review.get('reviewer')=='automated-release-gates' and review.get('checks')==checks,'CONTROL_AUTOMATED_REVIEW_MISMATCH')
    return gates

def public_from_secret(directory):
    pem=os.environ.get('OTA_ED25519_PRIVATE_KEY','')
    require(bool(pem) and len(pem)<8192,'OTA_SIGNING_KEY_NOT_CONFIGURED')
    key=directory/'key.pem';pub=directory/'pub.pem'
    fd=os.open(key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f:f.write(pem.rstrip()+'\n')
    subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
    ota.trusted_public(pub);return pub
def pin_feed(site,a,pub):
    policy=ota.make_policy('stable',os.environ['RELEASE_KEY_ID'])
    require(trust.registry(policy,pub) is not None,'CONTROL_TRUST_REGISTRY_REQUIRED')
    highest,_,_,_=ota.read_history(site,policy,pub)
    require(highest==a['expectedFeedSequence'] and trust.sha((site/'stable.json').read_bytes())==a['expectedFeedSha256'],'CONTROL_FEED_PIN_MISMATCH')
def sign(site,bundle,candidate,a):
    check_auto_intent(a)
    check_candidate(candidate,a)
    if a['request']['stage']=='stable':ota.validate_final_review(a.get('finalReview'),a['candidateSha256'],a['sourceCommit'])
    require(os.environ.get('GITHUB_REPOSITORY')==CONTROL and os.environ.get('GITHUB_REF')=='refs/heads/main' and os.environ.get('GITHUB_REF_PROTECTED')=='true','CONTROL_PROTECTED_CONTEXT_REQUIRED')
    with tempfile.TemporaryDirectory(prefix='control-public-') as tmp:
        pin_feed(site,a,public_from_secret(Path(tmp)))
    # Bind the existing signer to the approved private build, not the controller commit.
    control_run=os.environ['GITHUB_RUN_ID']
    os.environ['OTA_APPROVAL_SOURCE']='https://github.com/'+CONTROL+'/actions/runs/'+control_run
    os.environ['OTA_APPROVAL_REVIEWER']='Protected public controller authorization; exact private candidate and feed digest'
    os.environ['GITHUB_SHA']=a['sourceCommit'];os.environ['GITHUB_RUN_ID']=str(a['runId']);os.environ['GITHUB_RUN_ATTEMPT']=str(a['runAttempt'])
    ota.sign_bundle(site,bundle,candidate/'candidate.json',a['request'],a.get('finalReview'))
def stage(site,bundle,a):
    check_auto_intent(a)
    if a['request']['stage']=='stable':ota.validate_final_review(a.get('finalReview'),a['candidateSha256'],a['sourceCommit'])
    pub=bundle/'release-public.pem';ota.trusted_public(pub);pin_feed(site,a,pub)
    policy=ota.make_policy('stable',os.environ['RELEASE_KEY_ID'])
    m,_,_=rt.checked(bundle/'signed.json',policy,pub,a['expectedFeedSequence'],a['expectedFeedSequence'])
    require(m['components']==a['components'],'CONTROL_SIGNED_IMAGE_MISMATCH')
    result=ota.stage_bundle(site,bundle,a['request'])
    Path('ota-publish.json').write_bytes(rt.encode(result))
    with open(os.environ['GITHUB_ENV'],'a') as f:
        for key,val in [('RELEASE_BASE_SHA',result['base']),('RELEASE_SOURCE_SEQUENCE',result['source']),('RELEASE_CHANNEL',result['channel'])]:f.write(f'{key}={val}\n')
def readiness(site):
    with tempfile.TemporaryDirectory(prefix='control-readiness-') as tmp:
        pub=public_from_secret(Path(tmp));policy=ota.make_policy('stable',os.environ['RELEASE_KEY_ID'])
        require(trust.registry(policy,pub) is not None,'CONTROL_TRUST_REGISTRY_REQUIRED')
        seq,current,_,_=ota.read_history(site,policy,pub)
        print('Trusted signing key and signed history verified:',current['version'],seq)
INTENT=Path('release/intent.json')
INTENT_FIELDS={'format','sourceCommit','version','requestSha256','expectedFeedSequence','expectedFeedSha256','issuedAt','expiresAt'}

def validate_intent(intent,now=None,check_expiry=True):
    now=int(time.time()) if now is None else now
    require(isinstance(intent,dict) and set(intent)==INTENT_FIELDS and type(intent['format']) is int and intent['format']==1,'CONTROL_INTENT_FIELDS')
    require(isinstance(intent['sourceCommit'],str) and SHA.fullmatch(intent['sourceCommit']),'CONTROL_INTENT_COMMIT')
    require(isinstance(intent['version'],str) and re.fullmatch(r'\d+\.\d+\.\d+',intent['version']) and len(intent['version'])<=64,'CONTROL_INTENT_VERSION')
    for key in ('requestSha256','expectedFeedSha256'):
        require(isinstance(intent[key],str) and HEX.fullmatch(intent[key]) and intent[key]!='0'*64,'CONTROL_INTENT_DIGEST')
    require(type(intent['expectedFeedSequence']) is int and 4<=intent['expectedFeedSequence']<2**31-1,'CONTROL_INTENT_SEQUENCE')
    issued,expires=intent['issuedAt'],intent['expiresAt']
    require(type(issued) is int and type(expires) is int and 0<expires-issued<=7*86400,'CONTROL_INTENT_EXPIRED')
    if check_expiry:require(issued<=now<expires,'CONTROL_INTENT_EXPIRED')
    return intent

def check_intent(a,intent):
    validate_intent(intent)
    require(a['sourceCommit']==intent['sourceCommit'] and a['request']['version']==intent['version'] and trust.sha(rt.encode(a['request']))==intent['requestSha256'],'CONTROL_INTENT_CANDIDATE_MISMATCH')
    require(a['expectedFeedSequence']==intent['expectedFeedSequence'] and a['expectedFeedSha256']==intent['expectedFeedSha256'],'CONTROL_INTENT_FEED_MISMATCH')

def check_auto_intent(a):
    if a.get('autoRelease') is True:
        require(INTENT.is_file() and not INTENT.is_symlink(),'CONTROL_INTENT_REQUIRED')
        check_intent(a,rt.load(INTENT))

def require_protected_control():
    require(os.environ.get('GITHUB_REPOSITORY')==CONTROL and os.environ.get('GITHUB_REF')=='refs/heads/main' and os.environ.get('GITHUB_REF_PROTECTED')=='true','CONTROL_PROTECTED_CONTEXT_REQUIRED')

def discover(site,candidate_dir,authorization,public_key):
    token=os.environ.pop('SOURCE_ACTIONS_READ_TOKEN','')
    require(bool(token),'CONTROL_SOURCE_READER_REQUIRED')
    require_protected_control()
    if not INTENT.is_file():
        with open(os.environ['GITHUB_OUTPUT'],'a') as f:f.write('ready=false\n')
        print('NO_RELEASE_INTENT');return False
    require(not INTENT.is_symlink(),'CONTROL_INTENT_SYMLINK')
    intent=rt.load(INTENT)
    # A protected-control intent authorizes an immutable commit, not arbitrary
    # future writes to the private main branch. No paid branch rule is assumed.
    validate_intent(intent,check_expiry=False)
    workflow=api('/actions/workflows/ota-release.yml',token)
    require(workflow.get('path')=='.github/workflows/ota-release.yml','CONTROL_WORKFLOW_ID')
    result=api('/actions/workflows/'+str(workflow['id'])+'/runs?branch=main&per_page=20',token)
    runs=result.get('workflow_runs',[])
    require(isinstance(runs,list),'CONTROL_RUN_LIST')
    with tempfile.TemporaryDirectory(prefix='control-auto-discover-') as tmp:
        pub=Path(public_key);ota.trusted_public(pub);policy=ota.make_policy('stable',os.environ['RELEASE_KEY_ID'])
        require(trust.registry(policy,pub) is not None,'CONTROL_TRUST_REGISTRY_REQUIRED')
        highest,current,seen,_=ota.read_history(site,policy,pub)
        latest=site/'stable.json';feed_sha=trust.sha(latest.read_bytes())
        def no_candidate(reason):
            with open(os.environ['GITHUB_OUTPUT'],'a') as f:f.write('ready=false\n')
            print(reason);return False
        if intent['version'] in seen:return no_candidate('INTENT_ALREADY_PUBLISHED')
        if not intent['issuedAt']<=int(time.time())<intent['expiresAt']:return no_candidate('INTENT_INACTIVE')
        branch=api('/branches/main',token)
        if branch.get('name')!='main' or (branch.get('commit') or {}).get('sha')!=intent['sourceCommit']:return no_candidate('INTENT_SOURCE_HEAD_CHANGED')
        validate_intent(intent)
        require(highest==intent['expectedFeedSequence'] and feed_sha==intent['expectedFeedSha256'],'CONTROL_INTENT_FEED_MISMATCH')
        run=next((x for x in runs if x.get('head_branch')=='main' and x.get('head_sha')==intent['sourceCommit'] and (x.get('head_repository') or {}).get('full_name')==SOURCE and (not (x.get('repository') or {}).get('full_name') or (x.get('repository') or {}).get('full_name')==SOURCE)),None)
        if run is None:return no_candidate('NO_SOURCE_RELEASE_RUN')
        if run.get('status')!='completed' or run.get('conclusion')!='success':return no_candidate('LATEST_SOURCE_RELEASE_NOT_SUCCESSFUL')
        if run.get('event') not in ('push','workflow_dispatch'):return no_candidate('SOURCE_RELEASE_EVENT_UNSUPPORTED')
        if True:
            run_id=run.get('id');attempt=run.get('run_attempt')
            if type(run_id) is not int or type(attempt) is not int:return no_candidate('SOURCE_RUN_ID_INVALID')
            artifacts=api('/actions/runs/'+str(run_id)+'/artifacts?per_page=100',token).get('artifacts',[])
            artifact=next((x for x in artifacts if x.get('name')=='private-release-candidate' and x.get('expired') is False),None)
            if artifact is None:return no_candidate('LATEST_SOURCE_RELEASE_ARTIFACT_MISSING')
            digest=artifact.get('digest','')
            require(isinstance(digest,str) and digest.startswith('sha256:') and HEX.fullmatch(digest[7:]),'CONTROL_ARTIFACT_DIGEST')
            a0={'sourceCommit':run['head_sha'],'runId':run_id,'runAttempt':attempt,'artifactId':artifact['id'],
                'artifactSha256':digest[7:],'candidateSha256':'0'*64,'components':{},
                'expectedFeedSequence':highest,'expectedFeedSha256':feed_sha,
                'request':{'version':'0.0.0','channel':'stable','stage':'stable','worker':False,'notes':'pending','rollbackCompatible':True,'waivers':{},'catchupCompatibility':None}}
            archive=Path(tmp)/'candidate.zip';download(a0,token,archive)
            with zipfile.ZipFile(archive) as z:
                infos=z.infolist();names=[i.filename for i in infos]
                require(len(infos)<=20 and len(names)==len(set(names)) and all(n==Path(n).name and not n.startswith('/') for n in names),'CONTROL_ARCHIVE_FILESET')
                if not {'candidate.json','release-request.json','release-gates.json'}<=set(names):return no_candidate('LEGACY_CANDIDATE_NOT_AUTO_RELEASE')
                require(sum(i.file_size for i in infos)<=LIMIT,'CONTROL_ARCHIVE_EXPANSION')
                for info in infos:
                    mode=(info.external_attr>>16)&0xffff
                    require(not info.is_dir() and stat.S_IFMT(mode) in (0,stat.S_IFREG) and not info.flag_bits&1 and info.file_size<=64*1024*1024,'CONTROL_ARCHIVE_ENTRY')
                candidate_raw=z.read('candidate.json');candidate=rt.parse(candidate_raw)
                request=rt.parse(z.read('release-request.json'));gates=rt.parse(z.read('release-gates.json'))
            candidate_sha=trust.sha(candidate_raw)
            require(candidate.get('sourceCommit')==run['head_sha'] and candidate.get('run')==str(run_id)+'-'+str(attempt),'CONTROL_CANDIDATE_PROVENANCE')
            if candidate.get('version') in seen:return no_candidate('CANDIDATE_ALREADY_PUBLISHED')
            ota.validate_request(request,candidate.get('version'))
            if request.get('stage')!='stable' or request.get('channel')!='stable' or request.get('waivers')!={} or request.get('catchupCompatibility') is not None:return no_candidate('CANDIDATE_NOT_STABLE_ZERO_WAIVER')
            require(gates.get('status')=='PASS' and gates.get('sourceCommit')==run['head_sha'] and gates.get('run')==candidate['run'] and gates.get('candidateSha256')==candidate_sha,'CONTROL_AUTOMATED_GATES_BLOCKED')
            checks=gates.get('checks');require(isinstance(checks,dict) and set(checks)==ota.FINAL_GATES and all(v.get('status')=='PASS' for v in checks.values()),'CONTROL_AUTOMATED_GATES_BLOCKED')
            now=int(time.time())
            review={'format':1,'sourceCommit':run['head_sha'],'candidateSha256':candidate_sha,
                    'reviewer':'automated-release-gates','reviewedAt':now,'expiresAt':now+7*86400,'checks':checks}
            auth={'format':1,'sourceCommit':run['head_sha'],'runId':run_id,'runAttempt':attempt,
                  'artifactId':artifact['id'],'artifactSha256':digest[7:],'candidateSha256':candidate_sha,
                  'components':candidate['components'],'expectedFeedSequence':highest,'expectedFeedSha256':feed_sha,
                  'request':request,'finalReview':review,'autoRelease':True}
            check_intent(auth,intent)
            authorization.parent.mkdir(parents=True,exist_ok=True)
            authorization.write_bytes(rt.encode(auth))
            safe_extract(archive,candidate_dir,auth)
            check_candidate(candidate_dir,auth)
            with open(os.environ['GITHUB_OUTPUT'],'a') as f:
                f.write('ready=true\n');f.write('version='+request['version']+'\n');f.write('source_commit='+run['head_sha']+'\n')
            print('AUTO_RELEASE_CANDIDATE_VERIFIED version='+request['version']+' sequence='+str(highest+1))
            return True
    with open(os.environ['GITHUB_OUTPUT'],'a') as f:f.write('ready=false\n')
    print('NO_NEW_APPROVED_CANDIDATE')
    return False

def main():
    p=argparse.ArgumentParser();p.add_argument('op',choices=['validate','fetch','discover','sign','stage','readiness','export-public','validate-intent']);p.add_argument('--authorization',type=Path,default=Path('release/authorization.json'));p.add_argument('--site',type=Path,default=Path('release-site'));p.add_argument('--candidate',type=Path,default=Path('private-candidate'));p.add_argument('--bundle',type=Path,default=Path('ota-bundle'));p.add_argument('--public-key',type=Path,default=Path('control-public.pem'));args=p.parse_args()
    if args.op=='validate-intent':validate_intent(rt.load(INTENT),check_expiry=False);print('Protected release intent schema valid');return
    if args.op=='readiness':readiness(args.site);return
    if args.op=='export-public':
        with tempfile.TemporaryDirectory(prefix='ota-public-key-') as tmp:
            pub=public_from_secret(Path(tmp));args.public_key.write_bytes(pub.read_bytes())
        return
    if args.op=='discover':discover(args.site,args.candidate,args.authorization,args.public_key);return
    a=read_auth(args.authorization)
    if args.op=='validate':print('Public authorization schema valid');return
    if args.op=='fetch':
        token=os.environ.pop('SOURCE_ACTIONS_READ_TOKEN','');require(bool(token),'CONTROL_SOURCE_READER_REQUIRED')
        with tempfile.TemporaryDirectory(prefix='control-candidate-') as tmp:
            archive=Path(tmp)/'candidate.zip';download(a,token,archive);safe_extract(archive,args.candidate,a)
        print('Private candidate verified; no private files uploaded.')
    elif args.op=='sign':sign(args.site,args.bundle,args.candidate,a)
    else:stage(args.site,args.bundle,a)
if __name__=='__main__':
    try:main()
    except Exception as e:
        # Only fixed rejection codes, never source CI logs, HTTP URLs, bodies or key data.
        message=str(e) if isinstance(e,Reject) and re.fullmatch(r'[A-Z0-9_]{1,120}',str(e)) else type(e).__name__
        print('OTA control blocked: '+message,file=sys.stderr);sys.exit(1)
