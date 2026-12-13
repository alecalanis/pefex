#!/usr/bin/env python3
"""Independent detached signature tool. Private keys are encrypted PKCS#8 PEM.
Requires cryptography; never executes selected files. Exit 0 only for trusted verify.
"""
import argparse, base64, getpass, hashlib, json, os, pathlib, re, sys
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
DOMAIN=b'PEFEX detached signature v1\0'; ALG='Ed25519-SHA512-PEFEX-v1'; LIMIT=128*1024*1024

def require(c,msg):
 if not c: raise ValueError(msg)
def read(path,limit=LIMIT):
 with open(path,'rb') as f: b=f.read(limit+1)
 require(len(b)<=limit,'File exceeds limit');return b
def enc(b): return base64.b64encode(b).decode('ascii')
def dec(s,n):
 b=base64.b64decode(s,validate=True);require(len(b)==n and enc(b)==s,'Invalid base64 encoding');return b
def public(key):return key.public_bytes(ser.Encoding.Raw,ser.PublicFormat.Raw)
def fingerprint(pub):return hashlib.sha256(pub).hexdigest()
def sign(data,key):
 require(len(data)<=LIMIT,'File exceeds limit');d=hashlib.sha512(data).digest();return {'v':1,'alg':ALG,'publicKey':enc(public(key.public_key())),'digest':d.hex(),'signature':enc(key.sign(DOMAIN+d))}
def verify(data,r,expected=''):
 require(len(data)<=LIMIT,'File exceeds limit');require(isinstance(r,dict) and set(r)=={'v','alg','publicKey','digest','signature'} and type(r['v']) is int and r['v']==1 and r['alg']==ALG,'Unsupported signature record');require(isinstance(r['digest'],str) and re.fullmatch('[a-f0-9]{128}',r['digest']),'Invalid digest');require(not expected or re.fullmatch('[a-f0-9]{64}',expected),'Invalid trusted fingerprint')
 pub=dec(r['publicKey'],32);sig=dec(r['signature'],64);fp=fingerprint(pub);d=hashlib.sha512(data).digest();valid=r['digest']==d.hex()
 try: Ed25519PublicKey.from_public_bytes(pub).verify(sig,DOMAIN+d)
 except InvalidSignature:valid=False
 return {'valid':valid,'fingerprint':fp,'trusted':valid and bool(expected) and fp==expected}
def pairs(items):
 d={}
 for k,v in items:require(k not in d,'Duplicate signature field');d[k]=v
 return d
def write_new(path,b,mode=0o600):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
 with os.fdopen(fd,'wb') as f:f.write(b)
def main():
 p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
 g=sub.add_parser('generate');g.add_argument('key');s=sub.add_parser('sign');s.add_argument('key');s.add_argument('file');s.add_argument('signature');v=sub.add_parser('verify');v.add_argument('file');v.add_argument('signature');v.add_argument('--fingerprint',default='');a=p.parse_args()
 if a.cmd=='generate':
  pw=getpass.getpass('Private key passphrase: ');require(len(pw)>=12 and pw==getpass.getpass('Repeat: '),'Passphrases must match and contain at least 12 characters');key=Ed25519PrivateKey.generate();write_new(a.key,key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.BestAvailableEncryption(pw.encode())));print(fingerprint(public(key.public_key())))
 elif a.cmd=='sign':
  key=ser.load_pem_private_key(read(a.key,65536),password=getpass.getpass('Private key passphrase: ').encode());require(isinstance(key,Ed25519PrivateKey),'Expected Ed25519 private key');r=sign(read(a.file),key);write_new(a.signature,(json.dumps(r,indent=2)+'\n').encode());print('Signer fingerprint:',fingerprint(dec(r['publicKey'],32)))
 else:
  r=verify(read(a.file),json.loads(read(a.signature,4096),object_pairs_hook=pairs),a.fingerprint.lower());print(json.dumps(r));return 0 if r['trusted'] else 2 if r['valid'] else 1
 return 0
if __name__=='__main__':
 try:sys.exit(main())
 except Exception as e:sys.exit(f'Signature operation failed: {e}')
