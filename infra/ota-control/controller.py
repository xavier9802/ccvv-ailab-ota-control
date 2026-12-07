#!/usr/bin/env python3
"""Trusted controller. Never execute code from the private source artifact."""
import argparse, hashlib, json, os, re, stat, subprocess, sys, tempfile, urllib.request, urllib.error, zipfile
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
FIELDS={'format','sourceCommit','runId','runAttempt','artifactId','artifactSha256','candidateSha256','components','expectedFeedSequence','expectedFeedSha256','request'}
def read_auth(path):
    a=rt.load(path)
    require(isinstance(a,dict) and set(a) in (FIELDS,FIELDS|{'finalReview'}) and type(a['format']) is int and a['format']==1,'CONTROL_AUTH_FIELDS')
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
    with opener.open(request,timeout=30) as res:
        data=res.read(4*1024*1024+1);require(len(data)<=4*1024*1024,'CONTROL_API_RESPONSE_SIZE')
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
        require(e.code in (301,302,303,307,308),'CONTROL_ARTIFACT_DOWNLOAD')
        url=e.headers.get('Location','');u=urlsplit(url)
        require(u.scheme=='https' and u.hostname and not u.username and not u.password and not u.fragment,'CONTROL_ARTIFACT_REDIRECT')
        # Never forward the source Authorization header to the signed download URL.
        response=opener.open(urllib.request.Request(url,headers={'User-Agent':'CCVV-OTA-Control'}),timeout=60)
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
    return candidate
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
def main():
    p=argparse.ArgumentParser();p.add_argument('op',choices=['validate','fetch','sign','stage','readiness']);p.add_argument('--authorization',type=Path,default=Path('release/authorization.json'));p.add_argument('--site',type=Path,default=Path('release-site'));p.add_argument('--candidate',type=Path,default=Path('private-candidate'));p.add_argument('--bundle',type=Path,default=Path('ota-bundle'));args=p.parse_args()
    if args.op=='readiness':readiness(args.site);return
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
