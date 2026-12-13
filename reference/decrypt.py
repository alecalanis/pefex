#!/usr/bin/env python3
"""Independent, non-executing PEFEX v1 recovery implementation.
Dependencies: Python 3.10+, cryptography, system libsodium (for XChaCha only), argon2-cffi (for Argon2id only).
Never runs HTML, JavaScript or embedded WASM. Writes to a new directory only.
"""
import argparse, base64, datetime, ctypes as ct, ctypes.util, getpass, hashlib, json, pathlib, re, struct, sys, zlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
MAX=96*1024*1024; CHUNK=1024*1024; FILEMAX=32*1024*1024
MAGIC=re.compile(rb'<script type="application/octet-stream" id="pefex-payload">([A-Za-z0-9+/=]+)</script>')
def require(c,msg):
 if not c:raise ValueError(msg)
def number(x,lo,hi):return type(x) is int and lo<=x<=hi
def b64(x):
 b=base64.b64decode(x,validate=True);require(base64.b64encode(b)==(x.encode('ascii') if isinstance(x,str) else x),'Noncanonical base64');return b
def pairs(items):
 d={}
 for k,v in items:
  require(k not in d,'Duplicate JSON key');d[k]=v
 return d
def reject_constant(value):raise ValueError(f'Invalid JSON constant: {value}')
def u32(i):return struct.pack('>I',i)
def unpack(m,b):
 require(8<=len(b)<=MAX and b[:4]==m,'Invalid frame');n=struct.unpack('>I',b[4:8])[0];require(0<n<=262144 and 8+n<=len(b),'Invalid header length');h=json.loads(b[8:8+n].decode('utf-8'),object_pairs_hook=pairs,parse_constant=reject_constant);require(isinstance(h,dict),'Invalid header');return h,b[:8+n],b[8+n:]
def check_kdf(h):
 if h.get('kdf')=='PBKDF2-SHA256':
  require(number(h.get('iter'),600000,2000000) and not {'kdfVersion','memoryKiB','passes','lanes'}.intersection(h),'Invalid PBKDF2 parameters')
  return
 require(h.get('kdf')=='Argon2id' and number(h.get('kdfVersion'),19,19) and 'iter' not in h and
         number(h.get('memoryKiB'),65536,131072) and number(h.get('passes'),3,4) and
         number(h.get('lanes'),1,4) and h['memoryKiB']%(4*h['lanes'])==0,'Invalid Argon2id parameters')
def derive_key(h,material,salt):
 if h['kdf']=='PBKDF2-SHA256':
  return hashlib.pbkdf2_hmac('sha256',material,salt,h['iter'],32)
 try:
  from argon2.low_level import Type, hash_secret_raw
 except ImportError as e:
  raise ValueError('argon2-cffi is required to recover Argon2id layers') from e
 return hash_secret_raw(material,salt,time_cost=h['passes'],memory_cost=h['memoryKiB'],
                        parallelism=h['lanes'],hash_len=32,type=Type.ID,version=h['kdfVersion'])
def info(b):
 h,prefix,body=unpack(b'PFX1',b);require(number(h.get('v'),1,1) and h.get('alg') in ('AES-256-GCM','XChaCha20-Poly1305'),'Unknown version or algorithm');check_kdf(h);require(number(h.get('index'),1,5) and number(h.get('total'),h['index'],5),'Invalid layer index');require(type(h.get('reuse')) is bool and type(h.get('keyfile')) is bool and not (h['index']==1 and h['reuse']),'Invalid flags');require(number(h.get('size'),1,MAX-CHUNK) and number(h.get('chunk'),CHUNK,CHUNK),'Invalid size');salt,nonce=b64(h['salt']),b64(h['nonce']);require(len(salt)==32 and len(nonce)==(8 if h['alg']=='AES-256-GCM' else 20),'Invalid nonce/salt');count=(h['size']+CHUNK-1)//CHUNK;require(len(body)==h['size']+16*count,'Invalid ciphertext length');return h,prefix,body,salt,nonce,count
class Sodium:
 def __init__(self):
  path=ctypes.util.find_library('sodium');require(path,'libsodium required for XChaCha');self.lib=ct.CDLL(path);require(self.lib.sodium_init()>=0,'libsodium initialization failed');self.fn=self.lib.crypto_aead_xchacha20poly1305_ietf_decrypt;self.fn.argtypes=[ct.c_void_p,ct.POINTER(ct.c_ulonglong),ct.c_void_p,ct.c_void_p,ct.c_ulonglong,ct.c_void_p,ct.c_ulonglong,ct.c_void_p,ct.c_void_p];self.fn.restype=ct.c_int
 def decrypt(self,key,nonce,data,aad):
  out=ct.create_string_buffer(len(data)-16);n=ct.c_ulonglong();require(self.fn(out,ct.byref(n),None,data,len(data),aad,len(aad),nonce,key)==0,'Authentication failed');return out.raw[:n.value]
def decrypt_layer(b,password,keyfile_hash=None):
 h,prefix,body,salt,nonce,count=info(b);p=password.encode('utf-8');require(0<len(p)<=4096,'Invalid password length');require(not h['keyfile'] or isinstance(keyfile_hash,bytes) and len(keyfile_hash)==32,'Keyfile required');extra=keyfile_hash if h['keyfile'] else b'';material=b'PEFEX-v1 credential\x00'+u32(len(p))+p+u32(len(extra))+extra;key=derive_key(h,material,salt);aead=AESGCM(key) if h['alg']=='AES-256-GCM' else Sodium();out=bytearray();pos=0
 for i in range(count):
  n=min(CHUNK,h['size']-i*CHUNK);data=body[pos:pos+n+16];iv=nonce+u32(i);aad=prefix+u32(i);out.extend(aead.decrypt(iv,data,aad) if h['alg']=='AES-256-GCM' else aead.decrypt(key,iv,data,aad));pos+=len(data)
 return h,bytes(out)
def safe_name(n):
 require(isinstance(n,str) and 0<len(n)<=255 and n not in ('.','..') and not re.search(r'[\x00-\x1f\x7f/\\\u202a-\u202e\u2066-\u2069]',n),'Invalid filename');return n
def output_name(n):
 # Preserve original metadata, but never create Windows device/ADS names on disk.
 if re.search(r'[<>:"|?*]',n) or n.endswith((' ','.')) or n.split('.')[0].rstrip(' ').upper() in {'CON','PRN','AUX','NUL','CONIN$','CONOUT$',*[f'COM{i}' for i in '123456789¹²³'],*[f'LPT{i}' for i in '123456789¹²³']}:return 'recovered-file.bin'
 return n

def archive(b):
 h,_,body=unpack(b'PFA1',b);require(number(h.get('v'),1,1) and isinstance(h.get('files'),list) and 1<=len(h['files'])<=256,'Invalid archive');require(number(h.get('plainSize'),0,FILEMAX) and number(h.get('dataSize'),0,MAX) and number(h.get('appSize'),1,16*1024*1024) and number(h.get('pad'),0,65535),'Invalid sizes');require(h['dataSize']+h['appSize']+h['pad']==len(body),'Archive size mismatch');expiry=h.get('expiry');require(expiry is None or isinstance(expiry,str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}',expiry) and datetime.date.fromisoformat(expiry).isoformat()==expiry,'Invalid expiry');require(sum(e['size'] for e in h['files'] if number(e.get('size'),0,h['plainSize']))==h['plainSize'],'Invalid entries');content=body[:h['dataSize']]
 if h['compression']=='gzip':
  z=zlib.decompressobj(31);content=z.decompress(content,h['plainSize']+1);require(z.eof and not z.unconsumed_tail and not z.unused_data,'Invalid/oversize gzip')
 else:require(h['compression']=='none','Unknown compression')
 require(len(content)==h['plainSize'],'Plain size mismatch');files=[];o=0
 for e in h['files']:
  require(number(e.get('size'),0,h['plainSize']),'Invalid entry');name=safe_name(e['name']);files.append((name,content[o:o+e['size']]));o+=e['size']
 require(o==len(content),'Entry sizes mismatch');return h,files,body[h['dataSize']:h['dataSize']+h['appSize']]
def extract(html,credential_provider):
 require(len(html)<=128*1024*1024,'HTML too large');matches=list(MAGIC.finditer(html));require(len(matches)==1,'Expected one PEFEX payload');layer=b64(matches[0].group(1));total=None;previous=None
 for i in range(1,6):
  h,*_=info(layer);require(h['index']==i and (total is None or total==h['total']),'Invalid layer order');total=h['total'];password,keyfile=credential_provider(h,previous);h,p=decrypt_layer(layer,password,keyfile);previous=(password,keyfile)
  if i==total:return archive(p)
  sh,_,body=unpack(b'PFN1',p);require(number(sh.get('v'),1,1) and number(sh.get('codeSize'),1,16*1024*1024) and sh['codeSize']<len(body),'Invalid stage');layer=body[sh['codeSize']:] # Intentionally ignore executable bytes.
 raise ValueError('Missing archive')
def cli():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('container',type=pathlib.Path);p.add_argument('output',type=pathlib.Path,help='Must not already exist');p.add_argument('--sha256',help='Optional independently obtained checksum');a=p.parse_args();require(a.container.stat().st_size<=128*1024*1024,'File too large');raw=a.container.read_bytes();require(not a.sha256 or hashlib.sha256(raw).hexdigest()==a.sha256.lower(),'Checksum mismatch')
 def get(h,previous):
  if h['reuse'] and previous:return previous
  password=getpass.getpass(f"Layer {h['index']}/{h['total']} passphrase: ");key=None
  if h['keyfile']:
   k=pathlib.Path(input('Keyfile path: '));require(0<k.stat().st_size<=16*1024*1024,'Invalid keyfile size');key=hashlib.sha256(k.read_bytes()).digest()
  return password,key
 h,files,app=extract(raw,get);a.output.mkdir(exist_ok=False);(a.output/'files').mkdir();(a.output/'application').mkdir();
 # Numbered entries avoid collisions and accidental overwriting of other files.
 for i,(name,data) in enumerate(files):
  folder=a.output/'files'/f'{i+1:04d}';folder.mkdir();(folder/output_name(name)).write_bytes(data)
 (a.output/'application'/'pefex.html').write_bytes(app);(a.output/'manifest.json').write_text(json.dumps(h,indent=2,ensure_ascii=False),encoding='utf-8');print(f'Recovered {len(files)} files without executing embedded code. Expiry (advisory): {h.get("expiry")}')
if __name__=='__main__':
 try:cli()
 except Exception as e:sys.exit(f'PEFEX recovery failed: {e or type(e).__name__}')
