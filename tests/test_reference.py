import pathlib,sys,unittest,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'reference'))
from decrypt import extract
class ReferenceTests(unittest.TestCase):
 def test_standard(self):
  raw=(ROOT/'tests/fixtures/standard.pefex.html').read_bytes();h,files,app=extract(raw,lambda h,p:('correct horse battery staple',None));self.assertEqual(files,[('x.txt',b'test')]);self.assertEqual(app,(ROOT/'dist/pefex.html').read_bytes())
 def test_five_layers(self):
  raw=(ROOT/'tests/fixtures/five-layer.pefex.html').read_bytes();h,files,app=extract(raw,lambda h,p:('correct horse battery staple' if h['index']%2 else 'another separate passphrase',None));self.assertEqual(files,[('hello.txt',b'hello'*1000),('empty.bin',b''),('unsafe.html',b'<script>alert(1)</script>')]);self.assertEqual(app,(ROOT/'dist/pefex.html').read_bytes())
 def test_bad_password(self):
  raw=(ROOT/'tests/fixtures/standard.pefex.html').read_bytes();with_error=False
  try:extract(raw,lambda h,p:('wrong',None))
  except Exception:with_error=True
  self.assertTrue(with_error)
if __name__=='__main__':unittest.main(verbosity=2)
