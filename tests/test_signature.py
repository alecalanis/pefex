import pathlib,sys,unittest,json,tempfile,os
ROOT=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'reference'))
from signature import sign,verify,public,fingerprint,pairs,write_new,read
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser
from decrypt import output_name,extract
class SignatureTests(unittest.TestCase):
 def test_valid_invalid_untrusted(self):
  key=Ed25519PrivateKey.generate();data=b'test';r=sign(data,key);fp=fingerprint(public(key.public_key()));self.assertTrue(verify(data,r,fp)['trusted']);self.assertFalse(verify(data,r)['trusted']);self.assertFalse(verify(b'changed',r,fp)['valid']);self.assertFalse(verify(data,r,'0'*64)['trusted'])
 def test_encrypted_persistent_key_and_exclusive_write(self):
  key=Ed25519PrivateKey.generate();pem=key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.BestAvailableEncryption(b'test only password'));self.assertIn(b'ENCRYPTED PRIVATE KEY',pem);self.assertEqual(public(ser.load_pem_private_key(pem,password=b'test only password').public_key()),public(key.public_key()));
  with self.assertRaises((ValueError,TypeError)):ser.load_pem_private_key(pem,password=b'wrong')
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)/'key';write_new(p,pem);self.assertEqual(read(p),pem)
   if os.name=='posix':self.assertEqual(p.stat().st_mode&0o777,0o600)
   with self.assertRaises(FileExistsError):write_new(p,b'replacement')
 def test_duplicate_fields_and_windows_names(self):
  with self.assertRaises(ValueError):json.loads('{"v":1,"v":2}',object_pairs_hook=pairs)
  for n in ('CON.txt','test:stream','file.','AUX','LPT¹.txt'):self.assertEqual(output_name(n),'recovered-file.bin')
  self.assertEqual(output_name('valid.txt'),'valid.txt')
 def test_old_reference_reader_compatibility(self):
  p=ROOT/'tests/fixtures/legacy';h,files,app=extract((p/'standard.pefex.html').read_bytes(),lambda h,old:('correct horse battery staple',None));self.assertEqual(files,[('x.txt',b'test')]);self.assertEqual(app,(p/'clean.html').read_bytes())
if __name__=='__main__':unittest.main(verbosity=2)
