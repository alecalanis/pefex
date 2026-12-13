// Coverage-guided parser exercise. Never decrypt layers or execute input bytes.
import vm from 'node:vm';
import { Session } from 'node:inspector/promises';
import { gzipSync } from 'node:zlib';
import { bundle } from '../scripts/bundle.mjs';

const inputCount=Number(process.argv[2]??3000);
if(!Number.isSafeInteger(inputCount)||inputCount<1)throw new Error('Provide a positive input count');
let seed=0x50454658;
function pick(n){
  seed^=seed<<13;
  seed^=seed>>>17;
  seed^=seed<<5;
  return (seed>>>0)%n;
}
const scripts=await bundle();
const context=vm.createContext({ TextEncoder, TextDecoder, Uint8Array, DataView, Blob,
  CompressionStream, DecompressionStream, atob, btoa, crypto });
vm.runInContext(scripts.core,context,{filename:'pefex-fuzz-core.js'});
vm.runInContext(scripts.trust,context,{filename:'pefex-fuzz-trust.js'});
const C=vm.runInContext('makeCore()',context);
const T=vm.runInContext('makeTrust',context)(C,{});
const frame=(magic,header,body)=>{
  const encoded=C.utf(JSON.stringify(header)), length=new Uint8Array(4);
  new DataView(length.buffer).setUint32(0,encoded.length);
  return C.concat(C.utf(magic),length,encoded,body);
};
const layer={ v:1,alg:'AES-256-GCM',kdf:'PBKDF2-SHA256',iter:600000,index:1,total:1,
  reuse:false,keyfile:false,size:1,chunk:C.CHUNK,salt:C.b64(new Uint8Array(32)),nonce:C.b64(new Uint8Array(8)) };
const pfx=frame('PFX1',layer,new Uint8Array(17));
const archive={v:1,files:[{name:'example.txt',size:1}],compression:'none',plainSize:1,dataSize:1,appSize:1,pad:0,expiry:null};
const compressed=gzipSync(C.utf('a'));
const targets=[
  {parse:C.layerInfo, corpus:[pfx,frame('PFX1',{...layer,kdf:'Argon2id',iter:undefined,kdfVersion:19,memoryKiB:65536,passes:3,lanes:4},new Uint8Array(17))]},
  {parse:C.openNext, corpus:[C.nextFrame('synthetic stage bytes',pfx)]},
  {parse:C.openArchive, corpus:[frame('PFA1',archive,C.utf('a_')),
    frame('PFA1',{...archive,compression:'gzip',dataSize:compressed.length},C.concat(compressed,C.utf('_')))]},
  {parse:T.extract, corpus:[C.utf(`<script type="application/octet-stream" id="pefex-payload">${C.b64(pfx)}</script>`)]},
  {parse:bytes=>T.parseRecord(C.str(bytes)), corpus:[C.utf('{"v":1,"alg":"Ed25519-SHA512-PEFEX-v1"}')]},
];
function mutate(bytes){
  const at=pick(bytes.length+1), mutation=pick(4);
  if(mutation===0)return C.concat(bytes.subarray(0,at),Uint8Array.of(pick(256)),bytes.subarray(at));
  if(mutation===1)return C.concat(bytes.subarray(0,at),bytes.subarray(at+1+pick(10)));
  if(mutation===2)return bytes.subarray(0,at);
  const changed=bytes.slice();
  if(at<changed.length)changed[at]^=1<<pick(8);
  return changed;
}
const session=new Session();
session.connect();
const covered=new Set();
let accepted=0;
try{
  await session.post('Profiler.enable');
  await session.post('Profiler.startPreciseCoverage',{callCount:true,detailed:true});
  for(let i=0;i<inputCount;i++){
    const {parse,corpus}=targets[i%targets.length];
    const original=corpus[pick(corpus.length)];
    const bytes=i<targets.length?original:mutate(original);
    try{await parse(bytes);accepted++;}catch(error){
      // Validation errors are expected; stack overflow or memory failure is not.
      if(error.name==='RangeError')throw error;
    }
    const {result}=await session.post('Profiler.takePreciseCoverage');
    let discovered=false;
    for(const script of result.filter(s=>/^pefex-fuzz-(core|trust)\.js$/.test(s.url))){
      for(const fn of script.functions)for(const range of fn.ranges){
        const key=`${script.url}:${range.startOffset}:${range.endOffset}`;
        if(range.count&&!covered.has(key)){covered.add(key);discovered=true;}
      }
    }
    if(discovered&&bytes!==original)corpus.push(bytes);
  }
  await session.post('Profiler.stopPreciseCoverage');
}finally{session.disconnect();}
if(!accepted||!covered.size)throw new Error('Parser seeds or V8 coverage did not work');
console.log(`Parser fuzz: ${inputCount} inputs, ${accepted} accepted, ${covered.size} V8 ranges exercised (seed 0x50454658)`);
