/* Stage code is authenticated by the preceding layer before execution. */
async function startStage(C, layer, resources, previous=null, expected=null) {
  const root=document.getElementById('root');
  const {h}=C.layerInfo(layer);
  C.check(expected===null?(h.index===1):(h.index===expected.index&&h.total===expected.total),'Unexpected layer sequence');
  root.innerHTML='<h1>PEFEX</h1><p>Portable Encrypted File Exchange</p><section><h2 id="stage-title"></h2><p id="stage-info" class="muted"></p><p class="muted">Only enter credentials if you trust the sender and this HTML. Verify the complete file independently first if in doubt.</p><label>Passphrase<input id="pass" type="password" autocomplete="off" maxlength="4096"></label><label id="key-label">Keyfile<input id="key" type="file"></label><button id="unlock">Decrypt layer</button><button id="reuse" hidden>Reuse previous credentials</button><p class="status" id="status" role="status"></p></section><footer>PEFEX v1 · Offline · Experimental format, not audited</footer>';
  const $=id=>document.getElementById(id);
  $('stage-title').textContent=`Unlock layer ${h.index} of ${h.total}`;
  $('stage-info').textContent=`${h.alg} · ${h.kdf} · ${h.iter.toLocaleString()} iterations`;
  $('key-label').hidden=!h.keyfile;
  $('reuse').hidden=!(previous&&h.reuse);
  let busy=false;
  async function unlock(reuse=false){if(busy)return;busy=true;$('unlock').disabled=true;$('reuse').disabled=true;let advanced=false,credential;
    try{
      if(reuse){C.check(previous,'No previous credentials');credential=previous;}else{const file=$('key').files[0];C.check(!h.keyfile||file,'Select the required keyfile');C.check(!h.keyfile||(file.size>0&&file.size<=16*1024*1024),'Keyfile must be 1 byte to 16 MiB');credential={password:$('pass').value,keyfile:h.keyfile?await C.hash(new Uint8Array(await file.arrayBuffer())):null};}
      $('pass').value='';$('status').textContent='Deriving key and authenticating…';
      const plain=await C.cryptLayer(false,layer,null,credential,resources,(n,t)=>{$('status').textContent=`Authenticated chunks: ${n}/${t}`;});
      if(h.index<h.total){const next=C.openNext(plain), info=C.layerInfo(next.layer);C.check(info.h.index===h.index+1&&info.h.total===h.total,'Invalid next layer');
        // Never interpret user file bytes as source. Only PFN1's authenticated code field is executable.
        globalThis.PEFEX_STAGE=null;await C.loadScript(next.source);const fn=globalThis.PEFEX_STAGE;delete globalThis.PEFEX_STAGE;C.check(typeof fn==='function','Invalid stage module');advanced=true;await fn(C,next.layer,info.h.reuse?credential:null,{index:h.index+1,total:h.total});
      }else{const a=await C.openArchive(plain);advanced=true;showArchive(a);}
    }catch(e){if(!advanced&&$('status'))$('status').textContent=e.message||'Decryption failed';else{root.textContent='Cannot load the next authenticated component: '+e.message;}}
    finally{busy=false;if(!advanced){$('unlock').disabled=false;$('reuse').disabled=false;}if(advanced)previous=null;}
  }
  $('unlock').onclick=()=>void unlock(false);$('reuse').onclick=()=>void unlock(true);$('pass').onkeydown=e=>{if(e.key==='Enter')void unlock(false);};
  if(previous&&h.reuse)void unlock(true);
  function showArchive(a){root.innerHTML='<h1>PEFEX</h1><section><h2>Authenticated archive</h2><p id="expiry" role="status"></p><div id="files"></div><button id="all" hidden>Download all individually</button></section><section><h2>Portable application</h2><p>The encrypted application is now available. Export a clean copy to encrypt or verify future files. Treat this application as sender-supplied code.</p><button id="clean">Export clean PEFEX application</button><details><summary>Security manifest</summary><pre id="manifest"></pre></details></section><footer>Offline · No data is sent by this application.</footer>';
    if(a.h.expiry){const expired=new Date().toISOString().slice(0,10)>a.h.expiry;$('expiry').textContent=(expired?'Advisory: this archive is past its requested expiry date. ':'Requested expiry date: ')+a.h.expiry+' (UTC, inclusive). This is not an enforced restriction.';}
    for(const f of a.files){const d=document.createElement('div'),button=document.createElement('button');button.textContent='Download '+f.name+' ('+f.bytes.length.toLocaleString()+' bytes)';button.onclick=()=>C.download(f.name,f.bytes);d.append(button);$('files').append(d);}
    $('clean').onclick=()=>C.download('pefex.html',a.app,'text/html');$('manifest').textContent=JSON.stringify(a.h.manifest,null,2);}
}
