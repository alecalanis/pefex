#!/usr/bin/env python3
"""Real Chromium, local file URLs, network disabled; no mock crypto."""
import hashlib, os, pathlib, tempfile, time, unittest
from playwright.sync_api import sync_playwright
ROOT=pathlib.Path(__file__).resolve().parents[1]
class BrowserTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.p=sync_playwright().start(); engine=os.environ.get('PEFEX_BROWSER','chromium'); options={'headless':True};
  if engine=='chromium' and os.environ.get('CHROMIUM'):options['executable_path']=os.environ['CHROMIUM']
  elif engine=='chromium' and pathlib.Path('/usr/bin/chromium').exists():options['executable_path']='/usr/bin/chromium'
  cls.browser=getattr(cls.p,engine).launch(**options); cls.tmp=tempfile.TemporaryDirectory(); cls.path=pathlib.Path(cls.tmp.name)
 @classmethod
 def tearDownClass(cls):
  cls.browser.close(); cls.p.stop(); cls.tmp.cleanup()
 def setUp(self):
  self.ctx=self.browser.new_context(offline=True,accept_downloads=True); self.requests=[]; self.errors=[]; self.ctx.on('request',lambda r:self.requests.append(r.url)); self.page=self.ctx.new_page(); self.page.on('pageerror',lambda e:self.errors.append(str(e))); self.page.goto((ROOT/'dist/pefex.html').as_uri()); self.page.locator('#encrypt').wait_for(timeout=10000)
 def tearDown(self):
  self.assertFalse([x for x in self.requests if x.startswith(('http://','https://','ws://','wss://'))],self.requests); self.assertFalse(self.errors,self.errors); self.ctx.close()
 def download(self,selector,path):
  with self.page.expect_download(timeout=30000) as event:self.page.locator(selector).click()
  event.value.save_as(path); return pathlib.Path(path).read_bytes()
 def generate(self,profile='standard',individual=False,key=False,files=None,expiry='',padding=False):
  p=self.page; p.locator('#profile').select_option(profile); p.locator('#individual').set_checked(individual); p.locator('#padding').set_checked(padding)
  if expiry:p.locator('#expiry').fill(expiry)
  files=files or [('hello.txt',b'hello PEFEX\n'),('empty.bin',b''),('unsafe.html',b'<script>throw new Error("must not execute")</script>')]
  p.locator('#files').set_input_files([{'name':n,'mimeType':'application/octet-stream','buffer':b} for n,b in files]); p.locator('#layers fieldset').nth(0).locator('input[type=password]').fill('correct horse battery staple')
  if individual:p.locator('#layers fieldset').nth(1).locator('input[type=password]').fill('another separate passphrase')
  if key:p.locator('#layers fieldset').nth(0).locator('input[type=file]').set_input_files({'name':'key.bin','mimeType':'application/octet-stream','buffer':b'key material\x00\x01'})
  t=time.perf_counter();p.locator('#encrypt').click();p.locator('#result').wait_for(state='visible',timeout=20000); elapsed=time.perf_counter()-t
  sha=p.locator('#sha256').input_value(); name=self.path/(self.id().split('.')[-1]+'.pefex.html'); data=self.download('#download',name); self.assertEqual(hashlib.sha256(data).hexdigest(),sha);self.assertEqual(hashlib.sha512(data).hexdigest(),p.locator('#sha512').input_value())
  return name,data,elapsed,files
 def unlock(self,path,individual=False,key=False,wrong=False):
  p=self.page;p.goto(path.as_uri());p.locator('#unlock').wait_for();t=time.perf_counter()
  if wrong:
   p.locator('#pass').fill('bad password');
   if key:p.locator('#key').set_input_files({'name':'key.bin','mimeType':'application/octet-stream','buffer':b'key material\x00\x01'})
   p.locator('#unlock').click();p.wait_for_function("document.getElementById('status').textContent.includes('Authentication failed')");self.assertFalse(p.locator('#files').count())
  p.locator('#pass').fill('correct horse battery staple');
  if key:p.locator('#key').set_input_files({'name':'key.bin','mimeType':'application/octet-stream','buffer':b'key material\x00\x01'})
  p.locator('#unlock').click()
  if individual:
   p.wait_for_function("document.getElementById('stage-title')?.textContent.includes('2 of 2')");p.locator('#pass').fill('another separate passphrase');p.locator('#unlock').click()
  p.locator('#clean').wait_for(timeout=20000); return time.perf_counter()-t
 def test_standard_wrong_password_keyfile_and_verifier(self):
  path,data,_,files=self.generate(key=True,padding=True,expiry='2000-01-01');p=self.page
  p.locator('#verify-file').set_input_files(str(path));p.locator('#expected').fill(hashlib.sha256(data).hexdigest());p.locator('#verify').click();p.wait_for_function("document.getElementById('verification').textContent.startsWith('MATCH')")
  p.locator('#expected').fill('0'*64);p.locator('#verify').click();p.wait_for_function("document.getElementById('verification').textContent.startsWith('MISMATCH')")
  self.unlock(path,key=True,wrong=True);self.assertIn('past its requested expiry',p.locator('#expiry').inner_text());
  for i,(name,contents) in enumerate(files):self.assertEqual(contents,self.download(f'#files div:nth-child({i+1}) button',self.path/('f'+str(i))))
  clean=self.path/'clean.html';self.assertEqual(self.download('#clean',clean),(ROOT/'dist/pefex.html').read_bytes());p.goto(clean.as_uri());p.locator('#encrypt').wait_for()
 def test_high_shared_and_individual(self):
  for individual in [False,True]:
   self.page.goto((ROOT/'dist/pefex.html').as_uri()); path,data,_,files=self.generate('high',individual);self.unlock(path,individual=individual); self.assertEqual(files[0][1],self.download('#files div:first-child button',self.path/'hello'))
 def test_tampered_ciphertext(self):
  path,data,_,_=self.generate();tag=b'<script type="application/octet-stream" id="pefex-payload">';start=data.index(tag)+len(tag);end=data.index(b'</script>',start);idx=end-12;modified=data[:idx]+(b'A' if data[idx:idx+1]!=b'A' else b'B')+data[idx+1:];path.write_bytes(modified);self.page.goto(path.as_uri());self.page.locator('#pass').fill('correct horse battery staple');self.page.locator('#unlock').click();self.page.wait_for_function("document.getElementById('status').textContent.includes('Authentication failed')");self.assertEqual(0,self.page.locator('#clean').count())
 def test_trusted_recovery_migration_and_legacy(self):
  p=self.page; legacy=ROOT/'tests/fixtures/legacy/standard.pefex.html';p.locator('#recover-file').set_input_files(str(legacy));p.locator('#recover-load').click();p.locator('#recover-form').wait_for(state='visible');p.locator('#recover-pass').fill('bad password');p.locator('#recover-unlock').click();p.wait_for_function("document.getElementById('recover-status').textContent.includes('Authentication failed')");p.locator('#recover-pass').fill('correct horse battery staple');p.locator('#recover-unlock').click();p.locator('#recover-migrate').wait_for(state='visible');self.assertEqual(self.download('#recover-results button',self.path/'recovered.txt'),b'test');p.locator('#recover-migrate').click();p.locator('#layers fieldset input[type=password]').fill('another separate passphrase');p.locator('#encrypt').click();p.locator('#result').wait_for(state='visible');self.download('#download',self.path/'migrated.pefex.html')
 def test_detached_signature(self):
  p=self.page; path=ROOT/'tests/fixtures/legacy/standard.pefex.html';p.locator('#sign-file').set_input_files(str(path));p.locator('#sign-key').click();p.wait_for_function("document.getElementById('sign-fingerprint').textContent.includes('Session key fingerprint:')");fp=p.locator('#sign-fingerprint').inner_text().split(': ')[1];sig=self.path/'signature.json';self.download('#sign',sig);p.locator('#signature-file').set_input_files(str(sig));p.locator('#trusted-fingerprint').fill(fp);p.locator('#verify-signature').click();p.wait_for_function("document.getElementById('signature-status').textContent.startsWith('VALID —')");p.locator('#sign-file').set_input_files({'name':'changed.txt','mimeType':'text/plain','buffer':b'changed'});p.locator('#verify-signature').click();p.wait_for_function("document.getElementById('signature-status').textContent.startsWith('INVALID')")
 def test_outer_xchacha(self):
  self.page.locator('#profile').select_option('custom');self.page.locator('#layers select').select_option('XChaCha20-Poly1305');path,_,_,_=self.generate('custom');self.unlock(path)
if __name__=='__main__':unittest.main(verbosity=2)
