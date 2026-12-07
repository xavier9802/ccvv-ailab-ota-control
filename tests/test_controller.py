import base64, hashlib, json, os, subprocess, sys, tempfile, time, unittest, zipfile
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'infra/ota-control'))
import controller as c
import ota, release as rt, trust
from agent import verify

class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.d=Path(self.temp.name);self.site=self.d/'site';self.site.mkdir();(self.site/'.ccvv-release-site').touch()
        subprocess.run(['git','init','-q',str(self.site)],check=True)
        subprocess.run(['git','-C',str(self.site),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','--allow-empty','-qm','fixture'],check=True)
        self.old,self.oldpub=self.key('old');self.new,self.newpub=self.key('new')
        self.image='ghcr.io/xavier9802/ccvv-ailab-core@sha256:'+'a'*64
        now=int(time.time())
        m={'format':1,'product':'ccvv-ailab','version':'0.4.0-alpha.3','sequence':4,'fromSequence':3,'channel':'stable','issuedAt':now-5,'expiresAt':now+600,'components':{'core':self.image},'migrations':[],'notes':'Fixture baseline','rollbackCompatible':True}
        raw=self.d/'old.json';raw.write_bytes(rt.encode(m));latest=self.site/'stable.json'
        subprocess.run([sys.executable,str(ROOT/'infra/updater/release-sign.py'),str(raw),str(self.old),str(latest),'--key-id','ccvv-release-1'],check=True)
        oldhash=trust.sha(latest.read_bytes());archive=self.site/'releases/stable/4';archive.mkdir(parents=True)
        (archive/(rt.sha(raw.read_bytes())+'.json')).write_bytes(latest.read_bytes())
        registry={'format':1,'product':'ccvv-ailab','channel':'stable','active':{'keyId':'ccvv-release-2','publicKeySha256':trust.sha(self.newpub.read_bytes())},'retired':{'keyId':'ccvv-release-1','publicKeySha256':trust.sha(self.oldpub.read_bytes()),'publicKeyPem':self.oldpub.read_text(),'throughSequence':4,'envelopeSha256':[oldhash]},'baseline':{'sequence':4,'version':m['version'],'coreImage':self.image,'envelopeSha256':oldhash}}
        request={'version':'0.4.0-alpha.5','channel':'stable','stage':'alpha','worker':False,'notes':'Synthetic approved candidate only','rollbackCompatible':True,'catchupCompatibility':None,'waivers':{k:'Fixture only; no production validation is asserted.' for k in ota.MANUAL_GATES}}
        evidence={'ci-tests.log':b'private test fixture','license-report.json':rt.encode({'status':'PASS','blockedCount':0}),'sbom.spdx.json':b'{}','THIRD_PARTY_NOTICES.txt':b'private fixture','core.spdx.json':rt.encode({'spdxVersion':'SPDX-2.3','packages':[{'name':'fixture'}]}),'core.image.json':rt.encode({'ref':self.image,'platform':'linux/amd64','manifestType':'application/vnd.oci.image.manifest.v1+json'})}
        candidate={'format':1,'version':request['version'],'sourceCommit':'b'*40,'run':'123-1','components':{'core':self.image},'evidence':{k:rt.sha(v) for k,v in evidence.items()}}
        self.contents=dict(evidence,**{'candidate.json':rt.encode(candidate)})
        self.archive=self.d/'candidate.zip';self.make_zip(self.archive,self.contents)
        self.auth={'format':1,'sourceCommit':'b'*40,'runId':123,'runAttempt':1,'artifactId':456,'artifactSha256':rt.sha(self.archive.read_bytes()),'candidateSha256':rt.sha(self.contents['candidate.json']),'components':{'core':self.image},'expectedFeedSequence':4,'expectedFeedSha256':oldhash,'request':request}
        self.env={'OTA_TRUST_REGISTRY':rt.encode(registry).decode(),'RELEASE_KEY_ID':'ccvv-release-2','RELEASE_PUBLIC_KEY_SHA256':trust.sha(self.newpub.read_bytes()),'OTA_ED25519_PRIVATE_KEY':self.new.read_text(),'GITHUB_REPOSITORY':c.CONTROL,'GITHUB_REF':'refs/heads/main','GITHUB_REF_PROTECTED':'true','GITHUB_RUN_ID':'789','GITHUB_RUN_ATTEMPT':'1','GITHUB_SHA':'c'*40}
    def key(self,name):
        key=self.d/(name+'-key.pem');pub=self.d/(name+'-pub.pem')
        subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(key)],check=True,capture_output=True);key.chmod(0o600)
        subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True,capture_output=True);return key,pub
    def make_zip(self,path,contents):
        with zipfile.ZipFile(path,'w') as z:
            for name,data in contents.items():z.writestr(name,data)
    def test_approved_exact_artifact_and_rotated_key(self):
        dest=self.d/'candidate';bundle=self.d/'bundle';authfile=self.d/'auth.json';authfile.write_bytes(rt.encode(self.auth))
        a=c.read_auth(authfile);c.safe_extract(self.archive,dest,a);self.old.unlink()
        with patch.dict(os.environ,self.env):
            c.sign(self.site,bundle,dest,a)
            self.assertNotIn('OTA_ED25519_PRIVATE_KEY',os.environ)
            c.pin_feed(self.site,a,self.newpub)
            policy=ota.make_policy('stable','ccvv-release-2')
            m,_,_=rt.checked(bundle/'signed.json',policy,self.newpub,4,4)
            self.assertEqual(m['sequence'],5)
            result=ota.stage_bundle(self.site,bundle,a['request'])
            self.assertEqual(result['sources'],[4]);self.assertEqual(result['sequence'],5)
            self.assertEqual(verify(rt.load(self.site/'stable/from-4.json'),self.newpub,policy,{'sequence':4,'highest':4})[0]['version'],'0.4.0-alpha.5')
    def test_reject_unapproved_artifact_and_candidate(self):
        with self.assertRaisesRegex(rt.Reject,'CONTROL_DOWNLOADED_DIGEST'):
            c.safe_extract(self.archive,self.d/'bad',dict(self.auth,artifactSha256='0'*64))
        with self.assertRaisesRegex(rt.Reject,'CONTROL_CANDIDATE_AUTH_MISMATCH'):
            c.safe_extract(self.archive,self.d/'bad2',dict(self.auth,candidateSha256='0'*64))
    def test_archive_path_traversal_and_extra_files(self):
        for i,extra in enumerate(('../secret','malicious.py','subdir/candidate.json')):
            bad=self.d/f'bad-{i}.zip';self.make_zip(bad,dict(self.contents,**{extra:b'bad'}))
            with self.assertRaisesRegex(rt.Reject,'CONTROL_ARCHIVE_FILESET'):
                c.safe_extract(bad,self.d/f'bad-{i}',dict(self.auth,artifactSha256=rt.sha(bad.read_bytes())))
    def test_archive_duplicate_rejected(self):
        bad=self.d/'duplicate.zip';self.make_zip(bad,self.contents)
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            with zipfile.ZipFile(bad,'a') as z:z.writestr('candidate.json',b'{}')
        with self.assertRaisesRegex(rt.Reject,'CONTROL_ARCHIVE_FILESET'):
            c.safe_extract(bad,self.d/'duplicate',dict(self.auth,artifactSha256=rt.sha(bad.read_bytes())))
    def test_wrong_feed_and_unprotected_context(self):
        with patch.dict(os.environ,self.env):
            with self.assertRaisesRegex(rt.Reject,'CONTROL_FEED_PIN_MISMATCH'):c.pin_feed(self.site,dict(self.auth,expectedFeedSha256='0'*64),self.newpub)
        dest=self.d/'candidate';c.safe_extract(self.archive,dest,self.auth)
        with patch.dict(os.environ,dict(self.env,GITHUB_REF_PROTECTED='false')),self.assertRaisesRegex(rt.Reject,'CONTROL_PROTECTED_CONTEXT_REQUIRED'):
            c.sign(self.site,self.d/'bundle',dest,self.auth)
    def test_run_attempt_and_required_jobs(self):
        run={'id':123,'run_attempt':1,'head_sha':'b'*40,'head_branch':'main','event':'push','status':'completed','conclusion':'success','workflow_id':9,'head_repository':{'full_name':c.SOURCE},'repository':{'full_name':c.SOURCE}}
        artifact={'id':456,'name':'private-release-candidate','expired':False,'workflow_run':{'id':123,'head_sha':'b'*40},'digest':'sha256:'+self.auth['artifactSha256'],'size_in_bytes':self.archive.stat().st_size}
        workflow={'id':9,'path':'.github/workflows/ota-release.yml'}
        jobs=[{'name':k,'status':'completed','conclusion':'success'} for k in ('preflight','tests','candidate')]
        c.run_identity(self.auth,run,artifact,workflow,jobs)
        with self.assertRaisesRegex(rt.Reject,'CONTROL_RUN_NOT_APPROVED'):c.run_identity(self.auth,dict(run,run_attempt=2),artifact,workflow,jobs)
        with self.assertRaisesRegex(rt.Reject,'CONTROL_REQUIRED_BUILD_JOBS'):c.run_identity(self.auth,run,artifact,workflow,jobs[:-1])
    def test_authorization_cannot_request_unapproved_channel_or_image(self):
        p=self.d/'bad.json';p.write_bytes(rt.encode(dict(self.auth,request=dict(self.auth['request'],channel='beta'))))
        with self.assertRaisesRegex(rt.Reject,'CONTROL_STABLE_ONLY'):c.read_auth(p)
        p.write_bytes(rt.encode(dict(self.auth,components={'core':'ghcr.io/other/core@sha256:'+'a'*64})))
        with self.assertRaisesRegex(rt.Reject,'CONTROL_IMAGE'):c.read_auth(p)

    def test_final_authorization_needs_exact_nonwaived_review(self):
        path=self.d/'final-auth.json';request=dict(self.auth['request'],version='0.5.0',stage='stable',waivers={},catchupCompatibility=None)
        auth=dict(self.auth,request=request);path.write_bytes(rt.encode(auth))
        with self.assertRaisesRegex(rt.Reject,'OTA_FINAL_REVIEW_REQUIRED'):c.read_auth(path)
        now=int(time.time());review={'format':1,'sourceCommit':auth['sourceCommit'],'candidateSha256':auth['candidateSha256'],'reviewer':'fixture','reviewedAt':now-1,'expiresAt':now+600,'checks':{k:{'status':'PASS','evidenceSha256':'d'*64} for k in ota.FINAL_GATES}}
        auth['finalReview']=review;path.write_bytes(rt.encode(auth));self.assertEqual(c.read_auth(path),auth)
        path.write_bytes(rt.encode(dict(auth,candidateSha256='e'*64)))
        with self.assertRaisesRegex(rt.Reject,'OTA_FINAL_REVIEW_BINDING'):c.read_auth(path)
        path.write_bytes(rt.encode(dict(auth,finalReview=dict(review,expiresAt=now-1))))
        with self.assertRaisesRegex(rt.Reject,'OTA_FINAL_REVIEW_EXPIRED'):c.read_auth(path)


    def test_auto_release_rechecks_every_gate_and_evidence_hash(self):
        dest=self.d/'auto-candidate';dest.mkdir()
        request={'version':'0.5.0','channel':'stable','stage':'stable','worker':False,'notes':'Automated evidence fixture','rollbackCompatible':True,'waivers':{},'catchupCompatibility':None}
        candidate={'format':1,'version':'0.5.0','sourceCommit':'b'*40,'run':'123-1','components':{'core':self.image},'evidence':{}}
        candidate_raw=rt.encode(candidate);candidate_sha=rt.sha(candidate_raw);(dest/'candidate.json').write_bytes(candidate_raw)
        log='\\n'.join(['PASS: real combined PostgreSQL + filesystem upgrade','PASS: actual shared runtime build','failed-health rollback','explicit version-and-state rollback','Chrome hydration, Server Action, scoped PWA registration and offline resource','V5 PWA contract','verified backup/restore','real app-role custom archive restore','retained disabled original database','real non-root read-only Docker','scoped role, cross-database isolation'])
        files={'ci-tests.log':log.encode(),'performance.json':rt.encode({'format':1,'container':{'memoryLimitBytes':268435456,'nanoCpus':350000000,'oomKilled':False,'restartCount':0},'stats':{'MemUsage':'12MiB / 256MiB'}}),'security-evidence.json':rt.encode({'format':1,'sourceCommit':'b'*40,'dependencyAudit':'PASS','unitIntegrationTests':'PASS','containerIsolation':'PASS'}),'license-report.json':rt.encode({'status':'PASS','blockedCount':0}),'core.spdx.json':rt.encode({'packages':[{'licenseDeclared':'MIT'}]})}
        for name,data in files.items():(dest/name).write_bytes(data)
        evidence={name:rt.sha(data) for name,data in files.items()}
        mapping={'stagingUpgrade':['ci-tests.log'],'rollbackCompatibility':['ci-tests.log'],'performance':['performance.json'],'pwa':['ci-tests.log'],'security':['ci-tests.log','security-evidence.json'],'imageLicenses':['license-report.json','core.spdx.json'],'backupRestore':['ci-tests.log']}
        checks={}
        for name,items in mapping.items():
            material=''.join(k+':'+evidence[k]+'\n' for k in sorted(items))
            checks[name]={'status':'PASS','evidenceSha256':rt.sha(material.encode())}
        gates={'format':1,'sourceCommit':'b'*40,'run':'123-1','candidateSha256':candidate_sha,'checks':checks,'evidence':evidence,'status':'PASS','errors':[],'scope':{}}
        (dest/'release-request.json').write_bytes(rt.encode(request));(dest/'release-gates.json').write_bytes(rt.encode(gates))
        auth={'sourceCommit':'b'*40,'runId':123,'runAttempt':1,'candidateSha256':candidate_sha,'components':{'core':self.image},'request':request,'finalReview':{'reviewer':'automated-release-gates','checks':checks}}
        self.assertEqual(c.check_auto_evidence(dest,auth)['status'],'PASS')
        (dest/'performance.json').write_text('{}')
        with self.assertRaisesRegex(rt.Reject,'CONTROL_GATE_EVIDENCE_HASH'):c.check_auto_evidence(dest,auth)

    def test_free_authority_intent_binds_exact_commit_request_and_feed(self):
        now=int(time.time())
        request=dict(self.auth['request'],version='0.5.0',stage='stable',waivers={},catchupCompatibility=None)
        auth=dict(self.auth,request=request,autoRelease=True)
        intent={'format':1,'sourceCommit':auth['sourceCommit'],'version':'0.5.0','requestSha256':trust.sha(rt.encode(request)),'expectedFeedSequence':auth['expectedFeedSequence'],'expectedFeedSha256':auth['expectedFeedSha256'],'issuedAt':now-1,'expiresAt':now+600}
        c.check_intent(auth,intent)
        with self.assertRaisesRegex(rt.Reject,'CONTROL_INTENT_CANDIDATE_MISMATCH'):
            c.check_intent(dict(auth,sourceCommit='f'*40),intent)
        with self.assertRaisesRegex(rt.Reject,'CONTROL_INTENT_CANDIDATE_MISMATCH'):
            c.check_intent(dict(auth,request=dict(request,notes='Changed release request')),intent)
        with self.assertRaisesRegex(rt.Reject,'CONTROL_INTENT_FEED_MISMATCH'):
            c.check_intent(dict(auth,expectedFeedSequence=auth['expectedFeedSequence']+1),intent)
        with self.assertRaisesRegex(rt.Reject,'CONTROL_INTENT_EXPIRED'):
            c.validate_intent(dict(intent,expiresAt=now-1))
        self.assertEqual(c.validate_intent(intent,now=now+900,check_expiry=False),intent)
        with patch.object(c,'INTENT',self.d/'missing-intent.json'):
            with self.assertRaisesRegex(rt.Reject,'CONTROL_INTENT_REQUIRED'):
                c.check_auto_intent(auth)

    def test_discovery_public_key_does_not_need_signing_secret(self):
        # Exported key bytes must still match the pinned fingerprint.
        with patch.dict(os.environ,{'RELEASE_PUBLIC_KEY_SHA256':trust.sha(self.newpub.read_bytes())},clear=True):
            ota.trusted_public(self.newpub)
            self.assertNotIn('OTA_ED25519_PRIVATE_KEY',os.environ)
            with self.assertRaisesRegex(rt.Reject,'TRUSTED_PUBLIC_KEY_FINGERPRINT_MISMATCH'):
                ota.trusted_public(self.oldpub)

    def test_structural_root_is_bound_to_exact_image_and_children(self):
        image='ghcr.io/xavier9802/ccvv-ailab-core@sha256:'+'a'*64
        name,version=image.rsplit('@',1)
        rid='SPDXRef-DocumentRoot-Image-fixture'
        child='SPDXRef-Package-fixture'
        sbom={'SPDXID':'SPDXRef-DOCUMENT','packages':[{'SPDXID':rid,'name':name,'versionInfo':version,'primaryPackagePurpose':'CONTAINER','filesAnalyzed':True,'packageVerificationCode':{'packageVerificationCodeValue':'a'*40}},{'SPDXID':child,'name':'fixture','licenseDeclared':'NOASSERTION'}],'relationships':[{'spdxElementId':'SPDXRef-DOCUMENT','relatedSpdxElement':rid,'relationshipType':'DESCRIBES'},{'spdxElementId':rid,'relatedSpdxElement':child,'relationshipType':'CONTAINS'}]}
        self.assertEqual(c.verified_container_root(sbom,image),rid)
        self.assertIsNone(c.verified_container_root(sbom,image.replace('a'*64,'b'*64)))
        self.assertIsNone(c.verified_container_root(dict(sbom,relationships=sbom['relationships'][:1]),image))
        self.assertIsNone(c.verified_container_root(dict(sbom,packages=sbom['packages']+[dict(sbom['packages'][0])]),image))
        self.assertIsNone(c.verified_container_root(dict(sbom,packages=[dict(sbom['packages'][0],name='other'),sbom['packages'][1]]),image))

    def test_pinned_binary_metadata_fails_closed_on_tampering(self):
        image='ghcr.io/xavier9802/ccvv-ailab-core@sha256:'+'a'*64
        name,version=image.rsplit('@',1);rid='SPDXRef-DocumentRoot-Image-fixture';nid='SPDXRef-Package-binary-node-fixture'
        e=c.BINARY_IDENTITIES['node']
        p={'SPDXID':nid,'name':e['name'],'versionInfo':e['versionInfo'],'sourceInfo':e['sourceInfo'],'externalRefs':[{'referenceType':'purl','referenceLocator':e['purl']}],'licenseDeclared':'NOASSERTION','licenseConcluded':'NOASSERTION'}
        root={'SPDXID':rid,'name':name,'versionInfo':version,'primaryPackagePurpose':'CONTAINER','filesAnalyzed':True,'packageVerificationCode':{'packageVerificationCodeValue':'a'*40}}
        sbom={'SPDXID':'SPDXRef-DOCUMENT','packages':[root,p],'relationships':[{'spdxElementId':'SPDXRef-DOCUMENT','relatedSpdxElement':rid,'relationshipType':'DESCRIBES'},{'spdxElementId':rid,'relatedSpdxElement':nid,'relationshipType':'CONTAINS'}]}
        import json,copy
        record={k:e[k] for k in ('version','sha256','upstreamLicense','upstreamCommit')}
        record.update({'spdxId':nid,'binary':'/usr/local/bin/node','notices':{n:{'path':c.BINARY_NOTICE_ROOT+n,'upstreamGitBlob':b,'sha256':h} for n,(b,h) in e['notices'].items()}})
        report={'format':1,'image':image,'scope':'upstream-license-metadata','records':{'node':record}}
        sbom['annotations']=[{'annotator':c.BINARY_ANNOTATOR,'annotationType':'OTHER','comment':json.dumps(report)}]
        self.assertEqual(c.verified_binary_metadata(sbom,image),{nid})
        self.assertEqual(c.verified_binary_metadata(sbom,image.replace('a'*64,'b'*64)),set())
        for key,value in [('sha256','0'*64),('spdxId',rid),('version','999')]:
            bad=copy.deepcopy(report);bad['records']['node'][key]=value
            altered=copy.deepcopy(sbom);altered['annotations'][0]['comment']=json.dumps(bad)
            self.assertEqual(c.verified_binary_metadata(altered,image),set())
        altered=copy.deepcopy(sbom);altered['annotations']=[]
        self.assertEqual(c.verified_binary_metadata(altered,image),set())
        altered=copy.deepcopy(sbom);altered['packages'][1]['sourceInfo']='other'
        self.assertEqual(c.verified_binary_metadata(altered,image),set())

    def test_source_http_diagnostics_do_not_disclose_url_or_token(self):
        import urllib.error
        from unittest.mock import Mock
        opener=Mock()
        opener.open.side_effect=urllib.error.HTTPError('https://example.invalid/private?secret=hidden',403,'forbidden',{},None)
        with self.assertRaisesRegex(rt.Reject,'^CONTROL_SOURCE_BRANCH_HTTP_403$'):
            c.api('/branches/main','test-token',opener)
        with self.assertRaisesRegex(rt.Reject,'^CONTROL_WORKFLOW_RUN_LIST_HTTP_403$'):
            c.api('/actions/workflows/123/runs?branch=main','test-token',opener)

    def test_image_sbom_read_limit_is_separate_from_manifest_limit(self):
        path=self.d/'large.spdx.json'
        path.write_bytes(rt.encode({'spdxVersion':'SPDX-2.3','packages':[{'name':'fixture','comment':'x'*(3*1024*1024)}]}))
        with self.assertRaisesRegex(rt.Reject,'FILE_TOO_LARGE'):
            rt.load(path)
        self.assertEqual(rt.load(path,c.SBOM_LIMIT)['packages'][0]['name'],'fixture')
        with self.assertRaisesRegex(rt.Reject,'FILE_TOO_LARGE'):
            rt.load(path,1024)
        self.assertEqual(c.SBOM_LIMIT,64*1024*1024)

if __name__=='__main__':unittest.main()
