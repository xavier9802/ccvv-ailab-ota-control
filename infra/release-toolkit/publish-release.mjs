import {createSign,createHash} from 'node:crypto';
import {readFile,appendFile,writeFile} from 'node:fs/promises';
import {join} from 'node:path';

const API='https://api.github.com';
const repository='xavier9802/ccvv-ailab-releases';
const b64url=value=>Buffer.from(value).toString('base64url');

async function appToken(){
  // The isolated public controller may use a separately scoped feed-only token.
  const feedToken=process.env.OTA_FEED_TOKEN;
  if(feedToken){if(!/^github_pat_[A-Za-z0-9_]+$/.test(feedToken))throw Error('FEED_TOKEN_INVALID');return feedToken;}
  const appId=process.env.RELEASE_APP_ID,installationId=process.env.RELEASE_APP_INSTALLATION_ID;
  const pem=(process.env.RELEASE_APP_PRIVATE_KEY||'').replace(/\\n/g,'\n');
  if(!/^\d+$/.test(appId||'')||!/^\d+$/.test(installationId||'')||!pem.includes('PRIVATE KEY'))throw Error('RELEASE_APP_CREDENTIALS_MISSING');
  const now=Math.floor(Date.now()/1000);
  const unsigned=b64url(JSON.stringify({alg:'RS256',typ:'JWT'}))+'.'+b64url(JSON.stringify({iat:now-30,exp:now+540,iss:appId}));
  const signer=createSign('RSA-SHA256');signer.update(unsigned);signer.end();
  const jwt=unsigned+'.'+signer.sign(pem).toString('base64url');
  const response=await fetch(API+'/app/installations/'+installationId+'/access_tokens',{
    method:'POST',headers:{Authorization:'Bearer '+jwt,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','Content-Type':'application/json'},
    body:JSON.stringify({repositories:['ccvv-ailab-releases'],permissions:{contents:'write',pull_requests:'write'}})
  });
  if(!response.ok)throw Error('RELEASE_APP_TOKEN_FAILED');
  const data=await response.json();
  if(!data.token||!data.permissions||data.permissions.contents!=='write'||data.permissions.pull_requests!=='write')throw Error('RELEASE_APP_TOKEN_FAILED');
  return data.token;
}

async function gh(token,path,{method='GET',body}={}){
  const response=await fetch(API+path,{method,headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28',...(body?{'Content-Type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{})});
  const raw=await response.text();let data=null;try{data=raw?JSON.parse(raw):null;}catch{}
  if(!response.ok)throw Object.assign(Error('GITHUB_API_'+response.status),{status:response.status,data});
  return data;
}

async function main(){
  const site=process.env.RELEASE_SITE_DIR||'release-site';
  const channel=process.env.RELEASE_CHANNEL;
  const source=Number(process.env.RELEASE_SOURCE_SEQUENCE);
  const expectedBase=process.env.RELEASE_BASE_SHA;
  const runId=process.env.GITHUB_RUN_ID||String(Date.now());
  const runAttempt=process.env.GITHUB_RUN_ATTEMPT||'1';
  if(!['nightly','beta','stable'].includes(channel)||!Number.isInteger(source)||source<0||!/^([a-f0-9]{40})$/.test(expectedBase||''))throw Error('RELEASE_CONTEXT_INVALID');
  const latestPath=join(site,channel+'.json');
  const envelope=JSON.parse(await readFile(latestPath,'utf8'));
  const payload=Buffer.from(envelope.payload,'base64');
  const manifest=JSON.parse(payload.toString('utf8'));
  if(manifest.channel!==channel||manifest.fromSequence!==source||!Number.isInteger(manifest.sequence))throw Error('STAGED_MANIFEST_MISMATCH');
  const digest=createHash('sha256').update(payload).digest('hex');
  let files=[
    {path:channel+'.json',local:latestPath},
    {path:channel+'/from-'+source+'.json',local:join(site,channel,'from-'+source+'.json')},
    {path:'releases/'+channel+'-index.json',local:join(site,'releases',channel+'-index.json')},
    {path:'releases/'+channel+'/'+manifest.sequence+'/'+digest+'.json',local:join(site,'releases',channel,String(manifest.sequence),digest+'.json')}
  ];
  if(process.env.RELEASE_OTA_BATCH==='true'){
    const batch=JSON.parse(await readFile('ota-publish.json','utf8'));
    if(batch.channel!==channel||batch.source!==source||batch.sequence!==manifest.sequence||batch.base!==expectedBase||
       !Array.isArray(batch.sources)||batch.sources.length<1||batch.sources.length>16||
       batch.sources[0]!==source||new Set(batch.sources).size!==batch.sources.length||
       batch.sources.some(n=>!Number.isInteger(n)||n<0||n>source)||
       !Array.isArray(batch.paths)||batch.paths.length!==2+2*batch.sources.length||
       new Set(batch.paths).size!==batch.paths.length)throw Error('OTA_BATCH_INVALID');
    const expected=new Set([channel+'.json','releases/'+channel+'-index.json']);
    for(const n of batch.sources){
      const path=channel+'/from-'+n+'.json';
      const data=await readFile(join(site,path));
      const signed=JSON.parse(data.toString('utf8'));
      const raw=Buffer.from(signed.payload,'base64');
      const route=JSON.parse(raw.toString('utf8'));
      if(route.fromSequence!==n||route.sequence!==manifest.sequence||route.channel!==channel||
         route.version!==manifest.version||signed.keyId!==envelope.keyId||
         JSON.stringify({...route,fromSequence:source})!==JSON.stringify(manifest))throw Error('OTA_BATCH_ROUTE_INVALID');
      const archive='releases/'+channel+'/'+manifest.sequence+'/'+createHash('sha256').update(raw).digest('hex')+'.json';
      if(!data.equals(await readFile(join(site,archive))))throw Error('OTA_BATCH_ARCHIVE_MISMATCH');
      expected.add(path);expected.add(archive);
    }
    if(batch.paths.some(p=>!expected.has(p)))throw Error('OTA_BATCH_PATH_INVALID');
    files=batch.paths.map(path=>({path,local:join(site,path)}));
  }
  const token=await appToken();
  const ref=await gh(token,'/repos/'+repository+'/git/ref/heads/main');
  if(ref.object.sha!==expectedBase)throw Error('RELEASE_BASE_MOVED');
  const commit=await gh(token,'/repos/'+repository+'/git/commits/'+expectedBase);
  const tree=[];
  for(const file of files){
    const bytes=await readFile(file.local);
    if(bytes.length>256*1024)throw Error('RELEASE_FILE_TOO_LARGE');
    const blob=await gh(token,'/repos/'+repository+'/git/blobs',{method:'POST',body:{content:bytes.toString('base64'),encoding:'base64'}});
    tree.push({path:file.path,mode:'100644',type:'blob',sha:blob.sha});
  }
  const nextTree=await gh(token,'/repos/'+repository+'/git/trees',{method:'POST',body:{base_tree:commit.tree.sha,tree}});
  const nextCommit=await gh(token,'/repos/'+repository+'/git/commits',{method:'POST',body:{message:'release: '+channel+' '+manifest.version+' (sequence '+manifest.sequence+')',tree:nextTree.sha,parents:[expectedBase]}});
  const branch='automation/release-'+channel+'-'+manifest.sequence+'-'+runId+'-'+runAttempt;
  await gh(token,'/repos/'+repository+'/git/refs',{method:'POST',body:{ref:'refs/heads/'+branch,sha:nextCommit.sha}});
  const pr=await gh(token,'/repos/'+repository+'/pulls',{method:'POST',body:{
    title:'Release '+channel+' '+manifest.version+' · sequence '+manifest.sequence,
    head:branch,base:'main',
    body:[
      '## Signed CCVV AILAB release',
      '',
      '- Version: '+manifest.version,
      '- Channel: '+channel,
      '- Sequence: '+manifest.sequence,
      '- Source sequence: '+manifest.fromSequence,
      '- Key ID: '+envelope.keyId,
      '- Payload SHA256: '+digest,
      '',
      'Generated by the authorized CCVV release controller. The release signer verified the existing Update Agent envelope before staging.',
      '',
      'The immutable history archive and source-specific update path are included.'
    ].join('\n')
  }});
  let merged=false,mergeNote='PR opened; waiting for branch protection or maintainer approval.';
  if(process.env.RELEASE_AUTO_MERGE==='true'){
    try{
      const result=await gh(token,'/repos/'+repository+'/pulls/'+pr.number+'/merge',{method:'PUT',body:{sha:nextCommit.sha,merge_method:'squash',commit_title:'release: '+channel+' '+manifest.version}});
      merged=result?.merged===true;mergeNote=merged?'Release feed PR merged. GitHub Pages publication is now queued.':'Merge not completed; PR remains open.';
    }catch(error){
      if([405,409,422].includes(error.status)){mergeNote='PR opened; automatic merge was blocked by repository branch protection. Manual review/merge is required.';}
      else throw error;
    }
  }
  const result={repository,pr:pr.html_url,number:pr.number,branch,version:manifest.version,channel,sequence:manifest.sequence,merged,mergeNote};
  process.stdout.write(JSON.stringify(result,null,2)+'\n');
  if(process.env.GITHUB_STEP_SUMMARY){
    await appendFile(process.env.GITHUB_STEP_SUMMARY,'\n## Release feed publication\n- PR: '+pr.html_url+'\n- Version: '+manifest.version+'\n- Channel: '+channel+'\n- Sequence: '+manifest.sequence+'\n- '+mergeNote+'\n');
  }
  const resultFile=process.env.RELEASE_RESULT_FILE||join(site,'..','publish-result.json');
  await writeFile(resultFile,JSON.stringify(result,null,2)+'\n',{mode:0o600});
  if(process.env.RELEASE_AUTO_MERGE==='true'&&!merged){
    process.stderr.write('Release feed PR was created but not merged: '+pr.html_url+'\n');
    process.exitCode=1;
  }
}

main().catch(error=>{process.stderr.write('Release publication failed: '+error.message+'\n');process.exit(1);});
