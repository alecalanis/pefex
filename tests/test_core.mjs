import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {bundle,root} from '../scripts/bundle.mjs';
const b=await bundle();vm.runInThisContext(b.core+'\n'+b.pack);vm.runInThisContext(b.kdf);vm.runInThisContext(b.aead);const C=makeCore(),P=makePack(C,b),resources={kdf:b.kdf,aead:b.aead};
const pass={password:'correct horse battery staple',keyfile:null}, second={password:'another separate passphrase',keyfile:null};
const params=(alg='AES-256-GCM',index=1,total=1,reuse=false)=>({alg,index,total,reuse,iter:600000});
const payload=()=>new Uint8Array(2*C.CHUNK+53).map((_,i)=>i%251);
async function peel(html,creds){const m=C.str(html).match(/<script type="application\/octet-stream" id="pefex-payload">([A-Za-z0-9+/=]+)<\/script>/);assert.ok(m);let layer=C.un64(m[1]);for(let i=0;i<creds.length;i++){const info=C.layerInfo(layer);assert.equal(info.h.index,i+1);const p=await C.cryptLayer(false,layer,null,creds[i],resources);if(i+1===creds.length)return await C.openArchive(p);const n=C.openNext(p);assert.ok(n.source.includes('PEFEX_STAGE'));new vm.Script(n.source);layer=n.layer;}throw Error('No archive');}
const opts={compress:true,padding:true,expiry:'2000-01-01',manifest:{test:true}};
test('native AES-GCM known-answer: NIST empty plaintext, zero key and IV',async()=>{const key=await crypto.subtle.importKey('raw',new Uint8Array(32),'AES-GCM',false,['encrypt']);const result=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:new Uint8Array(12)},key,new Uint8Array()));assert.equal(C.hex(result),'530f8afbc74536b9a963b4f1c4cb738b');});
test('XChaCha rejects changed tag and matches known-answer generated independently',async()=>{await C.cryptLayer(true,C.utf('warmup'),params('XChaCha20-Poly1305'),pass,resources);const key=new Uint8Array(32),nonce=new Uint8Array(24),pt=C.utf('PEFEX'),aad=C.utf('context');const out=pefexXChaCha(true,key,nonce,pt,aad);const expected=JSON.parse(await readFile(new URL('./vectors.json',import.meta.url),'utf8'));assert.equal(C.hex(out),expected.xchacha);assert.deepEqual(pefexXChaCha(false,key,nonce,out,aad),pt);out[0]^=1;assert.throws(()=>pefexXChaCha(false,key,nonce,out,aad));});
for(const alg of ['AES-256-GCM','XChaCha20-Poly1305'])test(`${alg}: chunk roundtrip, incorrect passphrase, mutated tag, truncation`,async()=>{const p=payload(),l=await C.cryptLayer(true,p,params(alg),pass,resources);assert.deepEqual(await C.cryptLayer(false,l,null,pass,resources),p);await assert.rejects(C.cryptLayer(false,l,null,{password:'wrong',keyfile:null},resources),/Authentication/);const tamper=l.slice();tamper[tamper.length-1]^=1;await assert.rejects(C.cryptLayer(false,tamper,null,pass,resources),/Authentication/);assert.throws(()=>C.layerInfo(l.subarray(0,l.length-1)),/length/);});
test('authenticated header and chunk order',async()=>{const l=await C.cryptLayer(true,payload(),params(),pass,resources);const info=C.layerInfo(l),p=info.prefix.length;const reorder=l.slice();reorder.set(l.subarray(p+C.CHUNK+16,p+2*(C.CHUNK+16)),p);reorder.set(l.subarray(p,p+C.CHUNK+16),p+C.CHUNK+16);await assert.rejects(C.cryptLayer(false,reorder,null,pass,resources),/Authentication/);const header=l.slice(),idx=C.str(info.prefix.subarray(8)).indexOf('false')+8;header.set(C.utf('true '),idx);await assert.rejects(C.cryptLayer(false,header,null,pass,resources));});
test('fresh salt and nonce, keyfile mandatory',async()=>{const cred={password:pass.password,keyfile:await C.hash(C.utf('keyfile'))};const l=await C.cryptLayer(true,C.utf('data'),params(),cred,resources);const l2=await C.cryptLayer(true,C.utf('data'),params(),cred,resources);assert.notDeepEqual(C.layerInfo(l).salt,C.layerInfo(l2).salt);assert.notDeepEqual(C.layerInfo(l).nonce,C.layerInfo(l2).nonce);await assert.rejects(C.cryptLayer(false,l,null,pass,resources),/Keyfile/);await assert.rejects(C.cryptLayer(false,l,null,{...cred,keyfile:new Uint8Array(32)},resources),/Authentication/);assert.equal(C.str(await C.cryptLayer(false,l,null,cred,resources)),'data');});
test('five layers, two AEADs, independent passwords, gzip/pad, exact clean app, nonexecuted file bytes',async()=>{const plans=Array.from({length:5},(_,i)=>params(i%2?'XChaCha20-Poly1305':'AES-256-GCM',i+1,5,false)),creds=[pass,second,pass,second,pass],files=[new File(['hello'.repeat(1000)],'hello.txt'),new File([],'empty.bin'),new File(['<script>alert(1)</script>'],'unsafe.html')];const h=await P.create(files,plans,creds,opts);const a=await peel(h,creds);assert.equal(a.h.compression,'gzip');assert.ok(a.h.pad>0);assert.equal(a.h.expiry,opts.expiry);for(let i=0;i<files.length;i++){assert.equal(a.files[i].name,files[i].name);assert.deepEqual(a.files[i].bytes,new Uint8Array(await files[i].arrayBuffer()));}assert.deepEqual(a.app,C.utf(await P.clean()));assert.deepEqual(a.app,new Uint8Array(await readFile(root+'/dist/pefex.html')));assert.ok(!C.str(h).includes('hello.txt'));await mkdir(root+'/tests/fixtures',{recursive:true});await writeFile(root+'/tests/fixtures/five-layer.pefex.html',h);});
test('HTML source and CSP hash, deterministic rebuild, SHA verification',async()=>{const h=await P.create([new File(['test'],'x.txt')],[params()],[pass],opts);const html=C.str(h);const script=html.match(/<script>([\s\S]*)<\/script>/)[1];new vm.Script(script);assert.ok(html.includes('sha256-'+createHash('sha256').update(script).digest('base64')));assert.ok(html.includes("connect-src 'none'"));assert.equal(await P.inspect(h),true);assert.equal(await P.inspect(C.utf(html.replace('<noscript>','<noscript>changed'))),false);assert.equal(C.hex(await C.hash(h)),createHash('sha256').update(h).digest('hex'));const a=await peel(h,[pass]);assert.equal(C.str(a.files[0].bytes),'test');await mkdir(root+'/tests/fixtures',{recursive:true});await writeFile(root+'/tests/fixtures/standard.pefex.html',h);});
test('invalid frame lengths, KDF bounds, archive traversal, random malformed input',async()=>{const l=await C.cryptLayer(true,C.utf('data'),params(),pass,resources);let x=l.slice();x.set([255,255,255,255],4);assert.throws(()=>C.layerInfo(x),/header length/);x=l.slice();const txt=C.str(C.layerInfo(l).prefix.subarray(8));x.set(C.utf('9000000'),8+txt.indexOf('600000'));assert.throws(()=>C.layerInfo(x));assert.throws(()=>C.safeName('../bad'));assert.throws(()=>C.safeName('foo\\bar'));for(let i=0;i<500;i++){assert.throws(()=>C.layerInfo(C.random(i%64)));}});

const argonParams={...params(),kdf:'Argon2id',kdfVersion:19,memoryKiB:65536,passes:3,lanes:4};

test('Argon2id derives an independent known answer and requires both factors',async()=>{
  const salt=new Uint8Array(32).fill(2),password=new Uint8Array(32).fill(1);
  const vector=JSON.parse(await readFile(new URL('./vectors.json',import.meta.url),'utf8'));
  const reference=vector.argon2idReference;
  assert.equal(await pefexArgon2id({password:reference.password,salt:reference.salt,
    memorySize:reference.memorySize,iterations:reference.iterations,parallelism:reference.parallelism,
    hashLength:32,outputType:'hex'}),reference.hex);
  const key=await pefexArgon2id({password,salt,memorySize:65536,iterations:3,parallelism:4,hashLength:32,outputType:'binary'});
  assert.equal(C.hex(key),vector.argon2id);
  const credential={...pass,keyfile:await C.hash(C.utf('synthetic Argon2id keyfile'))};
  const bytes=C.utf('argon2id data');
  const layer=await C.cryptLayer(true,bytes,argonParams,credential,resources);
  assert.deepEqual(await C.cryptLayer(false,layer,null,credential,resources),bytes);
  await assert.rejects(C.cryptLayer(false,layer,null,pass,resources),/Keyfile/);
  await assert.rejects(C.cryptLayer(false,layer,null,{...credential,password:'wrong'},resources),/Authentication/);
  await assert.rejects(C.cryptLayer(false,layer,null,{...credential,keyfile:new Uint8Array(32)},resources),/Authentication/);
  const {h,body}=C.layerInfo(layer);
  for(const change of vector.argon2idInvalidHeaders){
    const header=C.utf(JSON.stringify({...h,...change})),length=new Uint8Array(4);
    new DataView(length.buffer).setUint32(0,header.length);
    const malformed=C.concat(C.utf('PFX1'),length,header,body);
    assert.throws(()=>C.layerInfo(malformed),/Unsupported.*parameters/);
  }
  const plans=[{...argonParams,total:2},params('XChaCha20-Poly1305',2,2)];
  const html=await P.create([new File(['argon2id data'],'argon.txt')],plans,[credential,second],opts);
  assert.equal(C.str((await peel(html,[credential,second])).files[0].bytes),'argon2id data');
  assert.equal(await P.inspect(html),true);
  await writeFile(root+'/tests/fixtures/argon2id.pefex.html',html);
});
