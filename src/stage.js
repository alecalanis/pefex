/* Stage code is authenticated by the preceding layer before execution. */
async function startStage(C, layer, resources, previous=null, expected=null) {
  const root=document.getElementById('root');
  const {h}=C.layerInfo(layer);
  C.check(expected===null?h.index===1:h.index===expected.index&&h.total===expected.total,'Unexpected layer sequence');

  const heading='<header class="app-header"><div class="brand"><span class="brand-mark" aria-hidden="true"></span><span>PEFEX</span></div></header>';
  const footer='<footer>Works offline · Experimental preview</footer>';
  root.innerHTML=heading+`
    <section class="panel stage-panel">
      <h1 id="stage-title"></h1>
      <p class="muted">Only enter your password if you trust this HTML. If you’re unsure, open a trusted copy of PEFEX and choose Decrypt there instead.</p>
      <form id="unlock-form">
        <label class="field">Password<input id="pass" type="password" autocomplete="off" maxlength="4096"></label>
        <label class="field" id="key-label">Key file<input id="key" type="file"></label>
        <div class="form-actions">
          <button class="primary" id="unlock" type="submit">Unlock files</button>
          <button class="secondary" id="reuse" type="button" hidden>Reuse previous credentials</button>
        </div>
      </form>
      <p class="status" id="status" role="status"></p>
      <details class="advanced"><summary>Encryption details</summary><p id="stage-info"></p></details>
    </section>
  `+footer;
  const $=id=>document.getElementById(id);
  $('stage-title').textContent=h.total===1?'Unlock files':`Unlock layer ${h.index} of ${h.total}`;
  $('stage-info').textContent=`${h.alg} · ${C.kdfLabel(h)}`;
  $('key-label').hidden=!h.keyfile;
  $('reuse').hidden=!(previous&&h.reuse);

  let busy=false;
  async function unlock(reuse=false) {
    if(busy)return;
    busy=true;
    const pass=$('pass'), key=$('key'), status=$('status');
    const controls=[pass,key,$('unlock'),$('reuse')];
    for(const control of controls)control.disabled=true;
    delete status.dataset.tone;
    status.textContent='Unlocking…';

    let advanced=false;
    try {
      let credential=previous;
      if(!reuse){
        const file=key.files[0],password=pass.value;
        C.check(password,'Enter the password to unlock these files');
        C.check(!h.keyfile||file,'Select the required keyfile');
        C.check(!h.keyfile||(file.size>0&&file.size<=16*1024*1024),'Keyfile must be 1 byte to 16 MiB');
        pass.value='';
        credential={password,keyfile:h.keyfile?await C.hash(new Uint8Array(await file.arrayBuffer())):null};
      }
      const plain=await C.cryptLayer(false,layer,null,credential,resources);
      if(h.index<h.total){
        const next=C.openNext(plain), info=C.layerInfo(next.layer);
        C.check(info.h.index===h.index+1&&info.h.total===h.total,'Invalid next layer');
        // Only PFN1's authenticated code field is executable, never original file bytes.
        globalThis.PEFEX_STAGE=null;
        await C.loadScript(next.source);
        const fn=globalThis.PEFEX_STAGE;
        delete globalThis.PEFEX_STAGE;
        C.check(typeof fn==='function','Invalid stage module');
        advanced=true;
        await fn(C,next.layer,info.h.reuse?credential:null,{index:h.index+1,total:h.total});
      }else{
        const archive=await C.openArchive(plain);
        advanced=true;
        showArchive(archive);
      }
    }catch(error){
      if(advanced){
        root.textContent='Cannot load the next authenticated component: '+error.message;
      }else{
        status.dataset.tone='error';
        status.textContent=error.message?.startsWith('Authentication failed')
          ?'Authentication failed. Check your password and any required key file, then try again.'
          :error.message||'Decryption failed';
      }
    }finally{
      busy=false;
      if(advanced)previous=null;
      else for(const control of controls)control.disabled=false;
    }
  }

  $('unlock-form').onsubmit=event=>{event.preventDefault();void unlock();};
  $('reuse').onclick=()=>void unlock(true);
  if(previous&&h.reuse)void unlock(true);
  else if(expected)$('pass').focus();

  function showArchive(archive) {
    root.innerHTML=heading+`
      <section class="panel stage-panel">
        <div class="outcome" data-tone="success">
          <span class="outcome-mark" aria-hidden="true">✓</span>
          <div><h1 id="stage-success" tabindex="-1">Files unlocked</h1><p>Your files are ready to download.</p></div>
        </div>
        <p id="expiry" role="status" hidden></p>
        <div id="files" class="file-results"></div>
        <details class="advanced">
          <summary>Embedded app and encryption details</summary>
          <p>Only open the exported app if you trust its source.</p>
          <button class="secondary" id="clean" type="button">Export PEFEX app</button>
          <h2>Security manifest</h2>
          <pre id="manifest"></pre>
        </details>
      </section>
    `+footer;
    if(archive.h.expiry){
      const expired=new Date().toISOString().slice(0,10)>archive.h.expiry;
      $('expiry').hidden=false;
      $('expiry').textContent=(expired?'Advisory: this archive is past its requested expiry date. ':'Requested expiry date: ')+archive.h.expiry+' (UTC, inclusive). This is not an enforced restriction.';
    }
    for(const file of archive.files){
      const row=document.createElement('div'), button=document.createElement('button');
      button.type='button';
      button.className='secondary';
      button.textContent='Download '+file.name+' ('+file.bytes.length.toLocaleString()+' bytes)';
      button.onclick=()=>C.download(file.name,file.bytes);
      row.append(button);
      $('files').append(row);
    }
    $('clean').onclick=()=>C.download('pefex.html',archive.app,'text/html');
    $('manifest').textContent=JSON.stringify(archive.h.manifest,null,2)??'No security manifest.';
    $('stage-success').focus();
  }
}
