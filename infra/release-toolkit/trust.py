"""Operator-pinned trust registry. Retired keys verify frozen historical bytes only."""
import base64, hashlib, os, re, subprocess, tempfile
from pathlib import Path
from contextlib import contextmanager
from agent import require, parse, MAX

KEY=re.compile(r'[A-Za-z0-9_-]{1,64}\Z')
HEX=re.compile(r'[a-f0-9]{64}\Z')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def pem_valid(raw):
    require(isinstance(raw,bytes) and len(raw)<=8192 and raw.startswith(b'-----BEGIN PUBLIC KEY-----\n') and b'PRIVATE KEY' not in raw,'TRUST_PUBLIC_PEM')
    result=subprocess.run(['openssl','pkey','-pubin','-outform','DER'],input=raw,capture_output=True,timeout=10)
    require(result.returncode==0 and len(result.stdout)==44 and result.stdout.startswith(bytes.fromhex('302a300506032b6570032100')),'TRUST_ED25519_REQUIRED')
    return raw
def validate(raw):
    require(len(raw)<=48*1024,'TRUST_REGISTRY_SIZE')
    r=parse(raw)
    require(isinstance(r,dict) and set(r)=={'format','product','channel','active','retired','baseline'},'TRUST_REGISTRY_FIELDS')
    require(type(r['format']) is int and r['format']==1 and r['product']=='ccvv-ailab' and r['channel']=='stable','TRUST_REGISTRY_PRODUCT')
    a=r['active'];o=r['retired'];b=r['baseline']
    require(isinstance(a,dict) and set(a)=={'keyId','publicKeySha256'} and isinstance(o,dict) and set(o)=={'keyId','publicKeySha256','publicKeyPem','throughSequence','envelopeSha256'},'TRUST_KEY_FIELDS')
    for k in (a,o):
        require(isinstance(k['keyId'],str) and KEY.fullmatch(k['keyId']) and isinstance(k['publicKeySha256'],str) and HEX.fullmatch(k['publicKeySha256']),'TRUST_KEY_ID_OR_HASH')
    require(a['keyId']!=o['keyId'] and a['publicKeySha256']!=o['publicKeySha256'],'TRUST_KEY_REUSE')
    require(isinstance(o['publicKeyPem'],str),'TRUST_RETIRED_PEM')
    old=pem_valid(o['publicKeyPem'].encode('ascii'))
    require(sha(old)==o['publicKeySha256'],'TRUST_RETIRED_FINGERPRINT')
    cutoff=o['throughSequence']; hashes=o['envelopeSha256']
    require(type(cutoff) is int and 0<cutoff<2**31-1 and isinstance(hashes,list) and 1<=len(hashes)<=512 and all(isinstance(x,str) and HEX.fullmatch(x) for x in hashes) and len(hashes)==len(set(hashes)),'TRUST_HISTORY_SNAPSHOT')
    require(isinstance(b,dict) and set(b)=={'sequence','version','coreImage','envelopeSha256'} and type(b['sequence']) is int and b['sequence']==cutoff and isinstance(b['version'],str) and isinstance(b['coreImage'],str) and b['envelopeSha256'] in hashes,'TRUST_BASELINE')
    return r
def registry(policy,pub):
    raw=os.environ.get('OTA_TRUST_REGISTRY','')
    if not raw:return None
    r=validate(raw.encode('utf-8'))
    require(policy['channel']==r['channel'] and policy['keyId']==r['active']['keyId'],'TRUST_ACTIVE_POLICY_MISMATCH')
    require(sha(pem_valid(Path(pub).read_bytes()))==r['active']['publicKeySha256'],'TRUST_ACTIVE_FINGERPRINT')
    return r
@contextmanager
def historical_key(raw,policy,pub):
    r=registry(policy,pub)
    if r is None:
        yield policy,pub
        return
    envelope=parse(raw)
    require(isinstance(envelope,dict) and set(envelope)=={'keyId','payload','signature'},'ENVELOPE_INVALID')
    m=parse(base64.b64decode(envelope['payload'],validate=True))
    n=m.get('sequence');require(type(n) is int,'TRUST_SEQUENCE')
    old=r['retired']
    if envelope['keyId']==old['keyId']:
        require(n<=old['throughSequence'] and sha(raw) in old['envelopeSha256'],'RETIRED_KEY_HISTORY_NOT_PINNED')
        with tempfile.TemporaryDirectory(prefix='ota-history-') as d:
            key=Path(d)/'retired.pem';key.write_bytes(old['publicKeyPem'].encode('ascii'))
            yield dict(policy,keyId=old['keyId']),key
    else:
        require(envelope['keyId']==r['active']['keyId'] and n>old['throughSequence'],'TRUST_KEY_SEQUENCE_BOUNDARY')
        yield policy,pub
def active_release(policy,pub,manifest):
    r=registry(policy,pub)
    if r is not None:require(manifest['sequence']>r['retired']['throughSequence'],'TRUST_ACTIVE_SEQUENCE_BOUNDARY')
