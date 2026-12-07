#!/usr/bin/env python3
"""Offline publisher utility; never place private release key on the server."""
import argparse,base64,json,os,subprocess,tempfile
from pathlib import Path
p=argparse.ArgumentParser(); p.add_argument('manifest');p.add_argument('private_key');p.add_argument('output');p.add_argument('--key-id',required=True);a=p.parse_args()
raw=Path(a.manifest).read_bytes(); json.loads(raw); assert len(raw)<=160*1024,'manifest too large'
with tempfile.TemporaryDirectory() as d:
 f=Path(d)/'payload';f.write_bytes(raw); sig=subprocess.run(['openssl','pkeyutl','-sign','-inkey',a.private_key,'-rawin','-in',str(f)],capture_output=True,check=True).stdout
assert len(sig)==64,'Ed25519 key required'
obj={'keyId':a.key_id,'payload':base64.b64encode(raw).decode(),'signature':base64.b64encode(sig).decode()}
with open(a.output,'x') as f: json.dump(obj,f,separators=(',',':'));f.write('\n')
