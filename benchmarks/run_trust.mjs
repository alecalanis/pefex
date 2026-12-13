// Separate child per workload; process lifetime high-water RSS (not incremental or browser RSS).
import vm from 'node:vm';
import {performance} from 'node:perf_hooks';
import {writeFile} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import os from 'node:os';
import {bundle,root} from '../scripts/bundle.mjs';
const self=fileURLToPath(import.meta.url);
if(process.argv[2]==='worker'){
 const size=Number(process.argv[3]),layers=Number(process.argv[4]);
 const b=await bundle();vm.runInThisContext(b.core+'\n'+b.pack+'\n'+b.trust);vm.runInThisContext(b.kdf);vm.runInThisContext(b.aead);const C=makeCore(),P=makePack(C,b),T=makeTrust(C,{kdf:b.kdf,aead:b.aead});
 const cred={password:'benchmark only random-like passphrase',keyfile:null};const plans=Array.from({length:layers},(_,i)=>({alg:i%2?'XChaCha20-Poly1305':'AES-256-GCM',kdf:'Argon2id',kdfVersion:19,memoryKiB:65536,passes:3,lanes:4,index:i+1,total:layers,reuse:i>0}));const data=C.random(size*1024*1024);const html=await P.create([new File([data],'random.bin')],plans,Array(layers).fill(cred),{compress:false,manifest:{bench:true}});
 const t=performance.now(),reader=T.reader(html);let result;for(let i=0;i<layers;i++)result=await reader.unlock(cred);const recoveryMs=performance.now()-t;
 if(!result.done||C.hex(await C.hash(data))!==C.hex(await C.hash(result.archive.files[0].bytes)))throw Error('Recovery mismatch');
 const k=await T.generate(),ts=performance.now(),sig=await T.sign(html,k),signMs=performance.now()-ts,fp=await T.fingerprint(C.un64(sig.publicKey)),tv=performance.now(),verification=await T.verify(html,sig,fp),verifyMs=performance.now()-tv;if(!verification.trusted)throw Error('Signature mismatch');
 console.log(JSON.stringify({sizeMiB:size,layers,outputBytes:html.length,recoveryMs:Math.round(recoveryMs),signMs:Math.round(signMs),verifyMs:Math.round(verifyMs),maxProcessRssMiB:Math.round(process.resourceUsage().maxRSS/1024)}));
}else{
 const rows=[];for(const size of [1,10,32])for(const layers of [1,2]){const r=JSON.parse(execFileSync(process.execPath,[self,'worker',String(size),String(layers)],{encoding:'utf8'}));rows.push(r);console.log(JSON.stringify(r));}
 await writeFile(root+'/benchmarks/trust-results.json',JSON.stringify({runtime:process.version,cpu:os.cpus()[0].model,notes:'One fresh process and one sample per condition; max RSS is process high-water including app build, input allocation, encryption, safe recovery, signing, verification. Linux KiB units; not browser peak or an isolated recovery allocation.',rows},null,2)+'\n');
}
