/* PEFEX v1 core. Cryptographic operations use Web Crypto or pinned vendored dependencies. */
function makeCore() {
  'use strict';
  const enc = new TextEncoder(), dec = new TextDecoder('utf-8', {fatal:true});
  const MAX = 96 * 1024 * 1024, MAX_FILES = 256, CHUNK = 1024 * 1024;
  const utf = s => enc.encode(s), str = b => dec.decode(b);
  const fail = s => { throw new Error(s); };
  const check = (v,s) => { if (!v) fail(s); };
  const integer = (x,min,max) => Number.isSafeInteger(x) && x >= min && x <= max;
  const concat = (...parts) => { const n=parts.reduce((s,p)=>s+p.length,0); check(n<=MAX,'Container exceeds memory limit'); const b=new Uint8Array(n); let o=0; for(const p of parts){b.set(p,o);o+=p.length;} return b; };
  const u32 = n => {const a=new Uint8Array(4);new DataView(a.buffer).setUint32(0,n);return a;};
  const read32 = (b,o) => new DataView(b.buffer,b.byteOffset,b.byteLength).getUint32(o);
  const random = n => {const b=new Uint8Array(n);for(let i=0;i<n;i+=65536)crypto.getRandomValues(b.subarray(i,i+65536));return b;};
  const hex = b => Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
  const hash = async (b,alg='SHA-256') => new Uint8Array(await crypto.subtle.digest(alg,b));
  const b64 = b => {let s='';for(let i=0;i<b.length;i+=32766)s+=btoa(String.fromCharCode(...b.subarray(i,i+32766)));return s;};
  const un64 = (s,max=MAX) => {check(typeof s==='string' && s.length<=Math.ceil(max/3)*4 && s.length%4===0,'Invalid base64 length');let raw;try{raw=atob(s);}catch{fail('Invalid base64');}check(raw.length<=max && btoa(raw)===s,'Noncanonical base64 or decoded size exceeds limit');const b=new Uint8Array(raw.length);for(let i=0;i<b.length;i++)b[i]=raw.charCodeAt(i);return b;};
  const json = x => utf(JSON.stringify(x));
  const parse = b => JSON.parse(str(b));
  const codeJSON = x => JSON.stringify(x).replace(/</g,'\\u003c').replace(/\u2028/g,'\\u2028').replace(/\u2029/g,'\\u2029');
  // Frames: ASCII magic, big-endian header length, exact JSON bytes, binary body.
  function frame(m,h,b){const j=json(h);check(j.length<=256*1024,'Header too large');return concat(utf(m),u32(j.length),j,b);}
  function unpack(m,b){check(b instanceof Uint8Array && b.length>=8 && b.length<=MAX,'Invalid frame length');check(str(b.subarray(0,4))===m,'Unknown frame magic');const n=read32(b,4);check(n>0&&n<=256*1024&&8+n<=b.length,'Invalid header length');const prefix=b.subarray(0,8+n),raw=b.subarray(8,8+n),h=parse(raw);check(h&&typeof h==='object'&&!Array.isArray(h)&&str(json(h))===str(raw),'Invalid or noncanonical JSON header');return {h,prefix,body:b.subarray(8+n)};}
  const algorithms=['AES-256-GCM','XChaCha20-Poly1305'];
  function checkKdf(h){
    if(h.kdf==='PBKDF2-SHA256'){
      check(integer(h.iter,600000,2000000)&&!['kdfVersion','memoryKiB','passes','lanes'].some(k=>Object.hasOwn(h,k)), 'Unsupported PBKDF2 parameters');
      return;
    }
    check(h.kdf==='Argon2id'&&h.kdfVersion===19&&!Object.hasOwn(h,'iter')&&
      integer(h.memoryKiB,65536,131072)&&integer(h.passes,3,4)&&integer(h.lanes,1,4)&&
      h.memoryKiB%(4*h.lanes)===0,'Unsupported Argon2id parameters');
  }
  function kdfLabel(h){
    return h.kdf==='Argon2id'?`Argon2id v1.3, ${h.memoryKiB/1024} MiB, ${h.passes} passes, ${h.lanes} lanes`:
      `${h.kdf}, ${h.iter.toLocaleString()} iterations`;
  }
  function layerInfo(b){const {h,prefix,body}=unpack('PFX1',b);check(h && h.v===1 && algorithms.includes(h.alg),'Unsupported algorithm/version');checkKdf(h);check(integer(h.index,1,5)&&integer(h.total,h.index,5),'Invalid layer number');check(typeof h.reuse==='boolean'&&typeof h.keyfile==='boolean'&&!(h.index===1&&h.reuse),'Invalid credential flags');check(integer(h.size,1,MAX-1024*1024)&&h.chunk===CHUNK,'Invalid size/chunk');const salt=un64(h.salt,32), nonce=un64(h.nonce,20);check(salt.length===32&&nonce.length===(h.alg==='AES-256-GCM'?8:20),'Invalid salt/nonce');const count=Math.ceil(h.size/CHUNK);check(body.length===h.size+16*count,'Invalid ciphertext length');return {h,prefix,body,salt,nonce,count};}
  async function keyFor(h,salt,password,keyfile,resources){
    check(typeof password==='string'&&password.length>0&&utf(password).length<=4096,'Invalid passphrase');
    check(!h.keyfile||(keyfile instanceof Uint8Array&&keyfile.length===32),'Keyfile required');
    const p=utf(password),factor=h.keyfile?keyfile:new Uint8Array();
    const material=concat(utf('PEFEX-v1 credential\0'),u32(p.length),p,u32(factor.length),factor);
    try{
      if(h.kdf==='Argon2id'){
        const argon2id=await library(resources?.kdf,'pefexArgon2id');
        const key=await argon2id({password:material,salt,memorySize:h.memoryKiB,iterations:h.passes,
          parallelism:h.lanes,hashLength:32,outputType:'binary'});
        check(key instanceof Uint8Array&&key.length===32,'Invalid Argon2id output');
        return key;
      }
      const base=await crypto.subtle.importKey('raw',material,'PBKDF2',false,['deriveBits']);
      return new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt,iterations:h.iter},base,256));
    }finally{material.fill(0);p.fill(0);}
  }
  async function loadScript(source){check(typeof document!=='undefined','Browser required');check(typeof source==='string'&&source.length<=16*1024*1024,'Invalid script');const url=URL.createObjectURL(new Blob([source],{type:'text/javascript'}));try{await new Promise((ok,no)=>{const s=document.createElement('script');s.src=url;s.onload=()=>{s.remove();ok();};s.onerror=()=>{s.remove();no(new Error('Application component could not load'));};document.head.append(s);});}finally{URL.revokeObjectURL(url);}}
  const libraries=new Map();
  async function library(source,name){
    if(typeof globalThis[name]==='function')return globalThis[name];
    if(!libraries.has(name)){
      const ready=(async()=>{
        check(typeof source==='string','Missing cryptography component');
        await loadScript(source);
        check(typeof globalThis[name]==='function','Cryptography component could not initialize');
        return globalThis[name];
      })();
      libraries.set(name,ready);
    }
    try{return await libraries.get(name);}catch(e){libraries.delete(name);throw e;}
  }
  async function cipher(h,key,resources){if(h.alg==='AES-256-GCM'){const k=await crypto.subtle.importKey('raw',key,{name:'AES-GCM'},false,['encrypt','decrypt']);return async (seal,nonce,data,aad)=>new Uint8Array(await crypto.subtle[seal?'encrypt':'decrypt']({name:'AES-GCM',iv:nonce,additionalData:aad,tagLength:128},k,data));}const xchacha=await library(resources?.aead,'pefexXChaCha');return async(seal,nonce,data,aad)=>{const r=xchacha(seal,key,nonce,data,aad);check(r instanceof Uint8Array,'Authentication failed');return r;};}
  async function cryptLayer(seal,input,params,credential,resources,progress=()=>{}){let h,prefix,body,salt,nonce,count;if(seal){check(input.length>0&&input.length<=MAX-1024*1024,'Layer too large');salt=random(32);nonce=random(params.alg==='AES-256-GCM'?8:20);const kdf=params.kdf??'PBKDF2-SHA256';const cost=kdf==='Argon2id'?{kdfVersion:params.kdfVersion,memoryKiB:params.memoryKiB,passes:params.passes,lanes:params.lanes}:{iter:params.iter};h={v:1,alg:params.alg,kdf,...cost,index:params.index,total:params.total,reuse:!!params.reuse,keyfile:!!credential.keyfile,size:input.length,chunk:CHUNK,salt:b64(salt),nonce:b64(nonce)};prefix=frame('PFX1',h,new Uint8Array());body=input;count=Math.ceil(h.size/CHUNK);check(algorithms.includes(h.alg),'Invalid algorithm');checkKdf(h);check(integer(h.index,1,5)&&integer(h.total,h.index,5)&&!(h.index===1&&h.reuse),'Invalid layer number or reuse');}else({h,prefix,body,salt,nonce,count}=layerInfo(input));const key=await keyFor(h,salt,credential.password,credential.keyfile,resources);try{const crypt=await cipher(h,key,resources),output=new Uint8Array(h.size+(seal?16*count:0));let pos=0,offset=0;for(let i=0;i<count;i++){const n=Math.min(CHUNK,h.size-i*CHUNK);const a=concat(prefix,u32(i));const chunk=body.subarray(pos,pos+n+(seal?0:16));let r;try{r=await crypt(seal,concat(nonce,u32(i)),chunk,a);}catch{output.fill(0);fail('Authentication failed or incorrect credentials');}output.set(r,offset);pos+=chunk.length;offset+=r.length;progress(i+1,count);if((i&7)===7)await new Promise(r=>setTimeout(r,0));}return seal?concat(prefix,output):output;}finally{key.fill(0);}}
  const validExpiry = x => x===null||(typeof x==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(x)&&Number.isFinite(Date.parse(x))&&new Date(x).toISOString().slice(0,10)===x);
  const safeName = n => {check(typeof n==='string'&&n.length>0&&n.length<=255&&!/[\x00-\x1f\x7f/\\\u202a-\u202e\u2066-\u2069]/.test(n)&&n!=='.'&&n!=='..','Invalid filename');return n;};
  async function transform(b,mode,limit){const stream=new Blob([b]).stream().pipeThrough(mode==='gzip'?new CompressionStream('gzip'):new DecompressionStream('gzip'));const reader=stream.getReader();const parts=[];let n=0;try{while(true){const {done,value}=await reader.read();if(done)break;n+=value.length;check(n<=limit,'Decompression/size limit exceeded');parts.push(value);}return concat(...parts);}catch(e){await reader.cancel().catch(()=>{});throw e;}finally{reader.releaseLock();}}
  async function archive(files,app,options){check(files.length>0&&files.length<=MAX_FILES,'Select 1–256 files');check(validExpiry(options.expiry||null),'Invalid expiry');let total=0;const entries=[];for(const f of files){safeName(f.name);total+=f.size;check(total<=32*1024*1024,'Total input limit: 32 MiB');entries.push({name:f.name,size:f.size});}const content=concat(...await Promise.all(files.map(async f=>new Uint8Array(await f.arrayBuffer()))));let data=content,compression='none';if(options.compress&&typeof CompressionStream!=='undefined'){const c=await transform(content,'gzip',MAX);if(c.length<content.length){data=c;compression='gzip';}}const application=utf(app);check(application.length<=16*1024*1024,'Application too large');const pad=options.padding?((65536-(data.length%65536))%65536):0;return frame('PFA1',{v:1,files:entries,compression,plainSize:content.length,dataSize:data.length,appSize:application.length,pad,expiry:options.expiry||null,manifest:options.manifest},concat(data,application,random(pad)));}
  async function openArchive(b){const {h,body}=unpack('PFA1',b);check(h&&h.v===1&&Array.isArray(h.files)&&h.files.length>0&&h.files.length<=MAX_FILES,'Invalid archive');check(integer(h.plainSize,0,32*1024*1024)&&integer(h.dataSize,0,MAX)&&integer(h.appSize,1,16*1024*1024)&&integer(h.pad,0,65535)&&h.dataSize+h.appSize+h.pad===body.length,'Invalid archive sizes');let n=0;for(const e of h.files){safeName(e.name);check(integer(e.size,0,h.plainSize),'Invalid entry size');n+=e.size;}check(n===h.plainSize,'File size mismatch');check(validExpiry(h.expiry),'Invalid expiry');let content=body.subarray(0,h.dataSize);if(h.compression==='gzip')content=await transform(content,'gunzip',h.plainSize);else check(h.compression==='none','Unknown compression');check(content.length===h.plainSize,'Archive length mismatch');let o=0;const files=h.files.map(e=>{const f={name:e.name,bytes:content.subarray(o,o+e.size)};o+=e.size;return f;});return {h,files,app:body.subarray(h.dataSize,h.dataSize+h.appSize)};}
  function nextFrame(source,layer){const b=utf(source);check(b.length<=16*1024*1024,'Stage too large');return frame('PFN1',{v:1,codeSize:b.length},concat(b,layer));}
  function openNext(b){const {h,body}=unpack('PFN1',b);check(h&&h.v===1&&integer(h.codeSize,1,16*1024*1024)&&h.codeSize<body.length,'Invalid stage');return {source:str(body.subarray(0,h.codeSize)),layer:body.subarray(h.codeSize)};}
  function download(name,b,type='application/octet-stream'){const url=URL.createObjectURL(new Blob([b],{type}));const a=document.createElement('a');a.href=url;a.download=safeName(name);document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);}
  const style=`
:root {
  color-scheme: light dark;
  font: 16px/1.5 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --canvas: #edf2fb;
  --surface: #fff;
  --soft: #f5f7fb;
  --text: #152341;
  --muted: #4a5973;
  --line: #cbd5e6;
  --control-line: #98a7c0;
  --accent: #244bc4;
  --accent-hover: #1b379a;
  --on-accent: #fff;
  --accent-soft: #e9efff;
  --focus: #3156e0;
  --success: #176444;
  --success-bg: #e7f6ee;
  --success-line: #86c3a6;
  --error: #932a35;
  --error-bg: #fff0f1;
  --error-line: #e0a0a9;
  --shadow: 0 1px 2px #172a5010, 0 18px 48px #2339610d;
}
@media (prefers-color-scheme: dark) {
  :root {
    --canvas: #0e1626;
    --surface: #172236;
    --soft: #111d30;
    --text: #f0f4ff;
    --muted: #b7c4db;
    --line: #364760;
    --control-line: #667b9e;
    --accent: #aec0ff;
    --accent-hover: #ccd7ff;
    --on-accent: #161f43;
    --accent-soft: #26375f;
    --focus: #a4baff;
    --success: #a3e8c1;
    --success-bg: #15362d;
    --success-line: #478c75;
    --error: #ffbac2;
    --error-bg: #422630;
    --error-line: #9f6471;
    --shadow: 0 1px 2px #0005, 0 18px 48px #0003;
  }
}
*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
body {
  margin: 0;
  min-width: 0;
  min-height: 100vh;
  background: var(--canvas);
  color: var(--text);
}
#root {
  width: min(100% - 3rem, 52rem);
  margin-inline: auto;
  padding: clamp(2rem, 7vh, 4.5rem) 0 2rem;
}
.app-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: .75rem 1rem;
  margin-bottom: 1.65rem;
}
.brand { display: inline-flex; gap: .85rem; align-items: center; font-weight: 780; }
.brand-mark {
  display: grid;
  position: relative;
  place-items: center;
  flex: none;
  width: 2.85rem;
  height: 2.85rem;
  border-radius: .8rem;
  background: var(--accent);
  color: var(--on-accent);
  font-weight: 750;
}
.brand-mark:empty::before {
  content: "";
  position: absolute;
  width: 1.15rem;
  height: .85rem;
  top: 1.21rem;
  border: 2px solid currentColor;
  border-radius: .25rem;
}
.brand-mark:empty::after {
  content: "";
  position: absolute;
  width: .68rem;
  height: .48rem;
  top: .82rem;
  border: 2px solid currentColor;
  border-bottom: 0;
  border-radius: .45rem .45rem 0 0;
}
h1, h2, h3 { margin: 0; line-height: 1.16; }
h1 { font-size: 1.46rem; font-weight: 780; letter-spacing: -.045em; }
h2 { font-size: clamp(1.65rem, 4vw, 2.15rem); letter-spacing: -.042em; }
h3 { font-size: 1.06rem; letter-spacing: -.012em; }
p { margin: .55rem 0; }
.brand p, .app-header p { margin: .12rem 0 0; }
.muted, small, footer { color: var(--muted); font-size: .8875rem; }
.eyebrow { color: var(--muted); font-size: .875rem; font-weight: 650; }
.tabs {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: .3rem;
  padding: .35rem;
  margin: 0 0 .85rem;
  border: 1px solid var(--line);
  border-radius: .9rem;
  background: var(--soft);
}
.tabs button {
  width: 100%;
  min-width: 0;
  min-height: 2.6rem;
  border-color: transparent;
  border-radius: .6rem;
  padding: .48rem .3rem;
  background: transparent;
  color: var(--muted);
  font-size: .88rem;
}
.tabs button:hover { color: var(--accent); background: var(--accent-soft); }
.tabs button[aria-selected="true"] {
  border-color: var(--accent);
  background: var(--accent-soft);
  color: var(--accent);
}
section, .panel {
  min-width: 0;
  border: 1px solid var(--line);
  border-radius: 1.2rem;
  padding: clamp(1.2rem, 4.5vw, 2.5rem);
  background: var(--surface);
  box-shadow: var(--shadow);
}
section + section:not([role=tabpanel]) { margin-top: 1rem; }
.panel > p, section > p { max-width: 65ch; }
.panel > h2 + p { margin-top: .65rem; }
label { display: block; margin: .85rem 0; font-weight: 625; }
.field { min-width: 0; margin: 1.03rem 0; }
.field label { margin: 0; }
.field small, label small { margin-top: .35rem; font-weight: 400; }
label > small { display: inline; }
input, button, select, textarea { max-width: 100%; font: inherit; }
input:not([type=checkbox],[type=radio]), select, textarea {
  min-width: 0;
  min-height: 2.75rem;
  border: 1px solid var(--control-line);
  border-radius: .6rem;
  padding: .58rem .75rem;
  background: var(--soft);
  color: var(--text);
}
label > input:not([type=checkbox],[type=radio]), label > textarea, label > select {
  display: block;
  margin-top: .35rem;
}
input[type=password], input[type=text], input[type=file], textarea { width: 100%; }
input[type=file] { color: var(--muted); font-size: .9rem; font-weight: 500; }
input::file-selector-button {
  min-height: 2.05rem;
  margin-inline-end: .7rem;
  border: 1px solid var(--line);
  border-radius: .4rem;
  padding: .27rem .66rem;
  background: var(--surface);
  color: var(--text);
  font: inherit;
  font-weight: 650;
  cursor: pointer;
}
input[type=file]:hover::file-selector-button { border-color: var(--accent); }
input[type=checkbox], input[type=radio] { accent-color: var(--accent); }
input::placeholder { color: var(--muted); opacity: 1; }
textarea { resize: vertical; font-family: ui-monospace, "Cascadia Mono", monospace; font-size: .85rem; }
button {
  min-height: 2.75rem;
  border: 1px solid var(--control-line);
  border-radius: .6rem;
  padding: .56rem .9rem;
  background: var(--surface);
  color: var(--accent);
  font-weight: 650;
  cursor: pointer;
}
button:hover:not(:disabled) { border-color: var(--accent); background: var(--accent-soft); }
button:disabled, input:disabled { opacity: .63; cursor: not-allowed; }
button.primary { border-color: var(--accent); background: var(--accent); color: var(--on-accent); }
button.primary:hover:not(:disabled) { border-color: var(--accent-hover); background: var(--accent-hover); }
button.secondary { border-color: var(--control-line); }
button.quiet { border-color: transparent; background: transparent; }
:focus-visible { outline: 3px solid var(--focus); outline-offset: 3px; }
.password-row, .form-actions {
  display: flex;
  flex-wrap: wrap;
  gap: .6rem;
  align-items: center;
}
.password-row > input { flex: 1 1 10rem; }
.password-row > button { flex: none; }
.form-actions { margin-top: 1.2rem; }
.status {
  margin-top: .95rem;
  color: var(--muted);
  font-size: .9rem;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.status:empty { margin: 0; }
.status[data-tone="error"] { color: var(--error); }
.outcome {
  display: flex;
  align-items: flex-start;
  gap: .85rem;
  margin: 1.1rem 0;
  padding: 1rem;
  border: 1px solid var(--line);
  border-radius: .85rem;
  background: var(--soft);
  overflow-wrap: anywhere;
}
.outcome[data-tone="success"] {
  border-color: var(--success-line);
  background: var(--success-bg);
  color: var(--success);
}
.outcome[data-tone="error"] {
  border-color: var(--error-line);
  background: var(--error-bg);
  color: var(--error);
}
.outcome-mark {
  display: grid;
  place-items: center;
  flex: none;
  width: 2.65rem;
  height: 2.65rem;
  border: 1px solid currentColor;
  border-radius: 50%;
  font-size: 1.62rem;
  font-weight: 800;
  line-height: 1;
}
.outcome p { margin: .25rem 0 0; }
.outcome h3 { margin-top: .18rem; font-size: 1.15rem; }
.stage-panel > .outcome:first-child { margin-top: 0; }
.file-results { display: grid; gap: .55rem; margin-block: .9rem; }
.file-results:empty { margin: 0; }
.file-results button { text-align: left; overflow-wrap: anywhere; }
.stage-panel h1 { font-size: clamp(1.65rem, 4vw, 2.15rem); }
.segment-heading { display: inline-block; margin-top: .75rem; font-weight: 625; }
.segments { display: flex; flex-wrap: wrap; gap: .35rem; margin-top: .35rem; }
.segments label { position: relative; margin: 0; }
.segments input[type=radio] {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: 0;
  opacity: 0;
}
.segments label > span {
  display: grid;
  place-items: center;
  min-height: 2.58rem;
  min-width: 2.58rem;
  padding: .35rem .7rem;
  border: 1px solid var(--control-line);
  border-radius: .55rem;
  background: var(--surface);
  color: var(--muted);
  text-align: center;
  font-size: .88rem;
  cursor: pointer;
}
.segments input[type=radio]:checked + span {
  border-color: var(--accent);
  background: var(--accent);
  color: var(--on-accent);
}
.segments input[type=radio]:focus-visible + span { outline: 3px solid var(--focus); outline-offset: 3px; }
.segments label:hover > span { border-color: var(--accent); }
.segments input:disabled + span { opacity: .63; cursor: not-allowed; }
.advanced-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 12rem), 1fr)); gap: .2rem .85rem; }
fieldset {
  min-width: 0;
  margin: .95rem 0;
  padding: .7rem .95rem .95rem;
  border: 1px solid var(--line);
  border-radius: .8rem;
}
legend { padding-inline: .32rem; font-weight: 700; }
details { margin-top: 1rem; padding: .75rem .85rem; border: 1px solid var(--line); border-radius: .7rem; }
summary { color: var(--accent); cursor: pointer; font-weight: 650; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; }
small { display: block; }
footer { margin-top: 1.35rem; padding: .2rem 0; overflow-wrap: anywhere; }
.legal { width: min(100% - 3rem, 52rem); margin: 0 auto 2rem; }
.legal-footer { display: flex; flex-wrap: wrap; gap: .5rem 1rem; margin-top: 0; }
.legal a { color: var(--accent); }
.legal-panel:not(:target) { display: none; }
.legal-panel { margin-top: .75rem; }
@media (max-width: 39rem) {
  #root { width: calc(100% - 2rem); padding-top: 1.75rem; }
  .legal { width: calc(100% - 2rem); }
  .app-header { margin-bottom: 1.1rem; }
  .tabs { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .tabs button { min-height: 2.75rem; }
  .segments label > span { min-height: 2.75rem; }
}
@media (forced-colors: active) {
  .tabs button[aria-selected="true"], .segments input[type=radio]:checked + span { border: 2px solid Highlight; }
}
`;
  function legalMarkup({disclaimer,notices}){
    const escape=text=>text.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
    const paragraphs=disclaimer.split(/\r?\n\s*\r?\n/).map(line=>'<p>'+escape(line)+'</p>').join('');
    return `<div class="legal">
      <footer class="legal-footer">
        <a id="app-disclaimer-link" href="#app-disclaimer">Disclaimer</a>
        <a id="app-license-link" href="#app-license">License</a>
      </footer>
      <section id="app-disclaimer" class="legal-panel" aria-labelledby="app-disclaimer-title" tabindex="-1">
        <h2 id="app-disclaimer-title">Disclaimer</h2>
        ${paragraphs}
        <a href="#app-disclaimer-link">Close disclaimer</a>
      </section>
      <section id="app-license" class="legal-panel" aria-labelledby="app-license-title" tabindex="-1">
        <h2 id="app-license-title">License and third-party notices</h2>
        <pre>${escape(notices)}</pre>
        <a href="#app-license-link">Close license</a>
      </section>
    </div>`;
  }
  async function html(script,payload=null,wasm=false,legal=null){check(!/<\/script/i.test(script),'Unsafe inline source');const sh=b64(await hash(utf(script))),css=b64(await hash(utf(style)));const csp=`default-src 'none'; script-src 'sha256-${sh}' blob:${wasm?" 'wasm-unsafe-eval'":''}; style-src 'sha256-${css}'; connect-src 'none'; img-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; worker-src 'none'`; // WASM also needed for inner stages, even when outer layer uses AES.
    return '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="'+csp+'"><title>PEFEX — Portable Encrypted File Exchange</title><style>'+style+'</style></head><body><main id="root"></main>'+(legal?legalMarkup(legal):'')+'<noscript>JavaScript is required.</noscript>'+(payload?'<script type="application/octet-stream" id="pefex-payload">'+b64(payload)+'</'+'script>':'')+'<script>'+script+'</'+'script></body></html>\n';}
  return {MAX,CHUNK,utf,str,fail,check,integer,concat,random,hex,hash,b64,un64,codeJSON,kdfLabel,layerInfo,cryptLayer,safeName,archive,openArchive,nextFrame,openNext,download,loadScript,html};
}
