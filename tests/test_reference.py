import pathlib,sys,unittest,hashlib,json
ROOT=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'reference'))
from decrypt import MAGIC, b64, extract, info, u32
class ReferenceTests(unittest.TestCase):
 def test_standard(self):
  raw=(ROOT/'tests/fixtures/standard.pefex.html').read_bytes();h,files,app=extract(raw,lambda h,p:('correct horse battery staple',None));self.assertEqual(files,[('x.txt',b'test')]);self.assertEqual(app,(ROOT/'dist/pefex.html').read_bytes())
 def test_five_layers(self):
  raw=(ROOT/'tests/fixtures/five-layer.pefex.html').read_bytes();h,files,app=extract(raw,lambda h,p:('correct horse battery staple' if h['index']%2 else 'another separate passphrase',None));self.assertEqual(files,[('hello.txt',b'hello'*1000),('empty.bin',b''),('unsafe.html',b'<script>alert(1)</script>')]);self.assertEqual(app,(ROOT/'dist/pefex.html').read_bytes())
 def test_mixed_kdf_and_keyfile(self):
  raw=(ROOT/'tests/fixtures/argon2id.pefex.html').read_bytes()
  def credentials(h,previous):
   if h['index']==1:
    self.assertEqual((h['kdf'],h['kdfVersion'],h['memoryKiB'],h['passes'],h['lanes']),('Argon2id',19,65536,3,4))
    return 'correct horse battery staple',hashlib.sha256(b'synthetic Argon2id keyfile').digest()
   self.assertEqual(h['kdf'],'PBKDF2-SHA256')
   return 'another separate passphrase',None
  _,files,app=extract(raw,credentials)
  self.assertEqual(files,[('argon.txt',b'argon2id data')]);self.assertEqual(app,(ROOT/'dist/pefex.html').read_bytes())
 def test_shared_malformed_kdf_headers(self):
  raw=(ROOT/'tests/fixtures/argon2id.pefex.html').read_bytes()
  h,_,body,*_=info(b64(MAGIC.search(raw).group(1)))
  vectors=json.loads((ROOT/'tests/vectors.json').read_text())
  def rejected(header):
   with self.assertRaises((ValueError,UnicodeError)):
    info(b'PFX1'+u32(len(header))+header+body)
  for change in vectors['argon2idInvalidHeaders']+[{ 'v': True },{ 'chunk': 1048576.0 }]:
   rejected(json.dumps(h|change,separators=(',',':')).encode('utf-8'))
  header=json.dumps(h,separators=(',',':'))
  rejected(header.encode('utf-16'))
  rejected(('{"v":1,'+header[1:]).encode('utf-8'))
  rejected((header[:-1]+',"invalid":NaN}').encode('utf-8'))
 def test_bad_password(self):
  raw=(ROOT/'tests/fixtures/standard.pefex.html').read_bytes();with_error=False
  try:extract(raw,lambda h,p:('wrong',None))
  except Exception:with_error=True
  self.assertTrue(with_error)
if __name__=='__main__':unittest.main(verbosity=2)
