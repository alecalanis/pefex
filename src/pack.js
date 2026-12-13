/* Shared deterministic application rendering and container construction. */
function makePack(C,bundle){
  const resources={go:bundle.go,wasm:bundle.wasm};
  const notice='\n/* Embedded components and license notices:\n'+bundle.notices.replace(/\*\//g,'* /')+'\n*/\n';
  const appScript=()=>bundle.core+'\n'+bundle.pack+'\n'+bundle.trust+'\n'+bundle.trustUI+'\n'+bundle.app+'\n'+notice+'\nstartApp('+C.codeJSON(bundle)+').catch(e=>{document.getElementById("root").textContent=e.message;});';
  let cleanPromise;
  const clean=()=>cleanPromise??=C.html(appScript(),null,true);
  function stageScript(alg,first){const r=alg==='XChaCha20-Poly1305'?resources:null;return (first?bundle.core+'\n':'')+bundle.stage+'\n'+(first||r?notice:'')+(first?'startStage(makeCore(),makeCore().un64(document.getElementById("pefex-payload").textContent),':'globalThis.PEFEX_STAGE=(C,layer,previous,expected)=>startStage(C,layer,')+C.codeJSON(r)+(first?').catch(e=>{document.getElementById("root").textContent=e.message;});':',previous,expected);');}
  async function create(files,plans,credentials,options,progress=()=>{}){C.check(plans.length>=1&&plans.length<=5&&credentials.length===plans.length,'Invalid plans');for(let i=0;i<plans.length;i++){C.check(plans[i].index===i+1&&plans[i].total===plans.length,'Invalid plan sequence');}let input=await C.archive(files,await clean(),options);for(let i=plans.length-1;i>=0;i--){const p=plans[i];input=await C.cryptLayer(true,input,p,credentials[i],resources,(n,t)=>progress(i+1,n,t));if(i>0)input=C.nextFrame(stageScript(p.alg,false),input);}return C.utf(await C.html(stageScript(plans[0].alg,true),input,true));}
  // Exact outer-template verification against this independently obtained release.
  // No DOM insertion, no HTML parsing or execution; encrypted stages remain unknown.
  async function inspect(bytes){try{const text=C.str(bytes),m=text.match(/<script type="application\/octet-stream" id="pefex-payload">([A-Za-z0-9+/=]+)<\/script>/);if(!m)return false;const layer=C.un64(m[1]),{h}=C.layerInfo(layer);if(h.index!==1)return false;const expected=C.utf(await C.html(stageScript(h.alg,true),layer,true));if(bytes.length!==expected.length)return false;return C.hex(await C.hash(bytes))===C.hex(await C.hash(expected));}catch{return false;}}
  return {clean,create,stageScript,inspect};
}
