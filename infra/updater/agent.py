"""Public OTA format-1 verification primitives only."""
import base64,hashlib,json,os,re,subprocess,tempfile,time
from pathlib import Path
MAX=256*1024
IMAGE=re.compile(r'[a-z0-9][a-z0-9.:-]*/[a-z0-9][a-z0-9._/-]*@sha256:[a-f0-9]{64}\Z')
VERSION=re.compile(r'\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\Z')
IDENT=re.compile(r'[a-z][a-z0-9_]{0,39}\Z')
ACTIVE={'UPLOADING','QUEUED','RUNNING','NEEDS_ATTENTION'}
class Reject(Exception): pass

def require(condition, code):
    if not condition: raise Reject(code)

def atomic(path, data, mode=0o600):
    path=Path(path)
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.update-')
    try:
        if hasattr(os,'fchmod'): os.fchmod(fd,mode)  # not available on Windows workstations
        with os.fdopen(fd,'wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
        if hasattr(os,'O_DIRECTORY'):  # directory fsync is POSIX-only durability
            d=os.open(path.parent,os.O_DIRECTORY); os.fsync(d); os.close(d)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def dump(path,obj): atomic(path,json.dumps(obj,ensure_ascii=False,indent=2).encode())
def parse(raw):
    def pairs(items):
        d={}
        for k,v in items:
            require(k not in d,'DUPLICATE_JSON_KEY'); d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(Reject('INVALID_JSON')))

def digest(path):
    with open(path,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def verify(envelope, key, cfg, state, now=None):
    now=int(time.time()) if now is None else now
    require(isinstance(envelope,dict) and set(envelope)=={'keyId','payload','signature'},'ENVELOPE_INVALID')
    require(envelope['keyId']==cfg['keyId'],'UNTRUSTED_KEY')
    try: raw=base64.b64decode(envelope['payload'],validate=True); sig=base64.b64decode(envelope['signature'],validate=True)
    except Exception: raise Reject('ENCODING_INVALID')
    require(len(raw)<=MAX and len(sig)==64,'ENVELOPE_SIZE')
    with tempfile.TemporaryDirectory() as d:
        p=Path(d); (p/'msg').write_bytes(raw); (p/'sig').write_bytes(sig)
        r=subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey',str(key),'-rawin','-in',str(p/'msg'),'-sigfile',str(p/'sig')],capture_output=True,timeout=10)
        require(r.returncode==0,'SIGNATURE_INVALID')
    m=parse(raw)
    require(isinstance(m,dict) and set(m)=={'format','product','version','sequence','fromSequence','channel','issuedAt','expiresAt','components','migrations','notes','rollbackCompatible'},'MANIFEST_FIELDS')
    require(m['rollbackCompatible'] is True,'ROLLBACK_COMPATIBILITY_REQUIRED')
    require(m['format']==1 and m['product']=='ccvv-ailab' and m['channel']==cfg['channel'],'RELEASE_INCOMPATIBLE')
    require(isinstance(m['version'],str) and len(m['version'])<=64 and VERSION.fullmatch(m['version']),'VERSION_INVALID')
    require(type(m['sequence']) is int and type(m['fromSequence']) is int and 0<m['sequence']<=2**31-1 and m['sequence']>state['highest'] and m['fromSequence']==state['sequence'],'RELEASE_SEQUENCE')
    require(type(m['issuedAt']) is int and type(m['expiresAt']) is int and m['issuedAt']<=now+60 and now<m['expiresAt']<=m['issuedAt']+30*86400,'RELEASE_EXPIRED')
    c=m['components']; require(isinstance(c,dict) and 'core' in c and set(c)<= {'core','worker','runtime'},'COMPONENTS_INVALID')
    for k,v in c.items():
        require(isinstance(v,str) and IMAGE.fullmatch(v) and not v.endswith('0'*64) and v.split('@')[0] in cfg['repositories'].get(k,[]),'IMAGE_NOT_APPROVED')
    require('runtime' not in c or 'worker' in c,'RUNTIME_REQUIRES_COMPATIBLE_WORKER')
    require(isinstance(m['notes'],str) and len(m['notes'])<=8000,'NOTES_INVALID')
    require(isinstance(m['migrations'],list) and len(m['migrations'])<=20,'MIGRATIONS_INVALID')
    ids=set()
    for op in m['migrations']:
        require(isinstance(op,dict) and set(op)=={'id','table','column','type'} and all(isinstance(v,str) for v in op.values()),'MIGRATION_INVALID')
        require(IDENT.fullmatch(op['id']) and op['id'] not in ids and op['table'] in ['np_catalog','np_catalog_audit'] and IDENT.fullmatch(op['column']) and op['type'] in ['text','bigint','boolean','jsonb','timestamptz'],'MIGRATION_UNSAFE'); ids.add(op['id'])
    return m,hashlib.sha256(raw).hexdigest()

