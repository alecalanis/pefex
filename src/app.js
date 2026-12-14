/* Standalone encryptor and independent byte-level verifier. */
async function startApp(bundle) {
  'use strict';
  const C=makeCore(), root=document.getElementById('root'), $=id=>document.getElementById(id);
  const VERSION='0.2.3';
  const standard='AES-256-GCM', xchacha='XChaCha20-Poly1305';
  const defaultCost={kdf:'Argon2id',kdfVersion:19,memoryKiB:65536,passes:3,lanes:4};
  const tools=[
    ['encrypt','Encrypt'], ['decrypt','Decrypt'], ['verify','Verify'],
    ['advanced','Advanced'], ['signatures','Signatures'], ['export','App'],
  ];
  root.className='app-shell';
  root.innerHTML=`
    <header class="app-header">
      <h1 class="brand"><span class="brand-mark" aria-hidden="true"></span><span>PEFEX</span></h1>
    </header>
    <div class="tabs" role="tablist" aria-label="PEFEX tools">
      ${tools.map(([id,label])=>`<button type="button" id="tab-${id}" role="tab" aria-controls="panel-${id}" aria-selected="false" tabindex="-1">${label}</button>`).join('')}
    </div>
    <section id="panel-encrypt" class="panel">
      <h2>Encrypt files</h2>
      <form id="quick-form">
        <div id="quick-files"><label id="file-field" class="field">Files<input type="file" id="files" multiple required></label></div>
        <label class="field">Password<input id="quick-password" type="password" autocomplete="new-password" maxlength="4096" required></label>
        <div class="form-actions"><button class="primary" id="encrypt">Encrypt</button></div>
      </form>
      <p class="status" id="status" role="status"></p>
      <div id="quick-result"></div>
    </section>
    <section id="panel-verify" class="panel" hidden>
      <h2>Verify a checksum</h2>
      <form id="verify-form">
        <label class="field">File<input type="file" id="verify-file" required></label>
        <label class="field">Expected checksum <small>(optional)</small><input type="text" id="expected" placeholder="SHA-256 or SHA-512" autocomplete="off" spellcheck="false"></label>
        <div class="form-actions"><button class="primary" id="verify">Verify</button></div>
      </form>
      <div id="verification" class="outcome" role="status" hidden></div>
      <details id="verification-details" hidden>
        <summary>Checksums and outer template</summary>
        <pre id="verification-values"></pre>
      </details>
    </section>
    <section id="panel-advanced" class="panel" hidden>
      <h2>Advanced encryption</h2>
      <form id="advanced-form">
        <div id="advanced-files"></div>
        <label class="field">Container filename <small>(optional)</small><input id="name" type="text" placeholder="Name from first file" maxlength="200"></label>
        <div id="profile"></div>
        <div id="count"></div>
        <label class="field"><input id="individual" type="checkbox"> Use a separate password and keyfile per layer</label>
        <div id="layers"></div>
        <div class="form-actions">
          <button class="secondary" id="generate" type="button">Generate passwords</button>
          <button class="quiet" id="clear-secrets" type="button">Clear credentials</button>
          <label><input id="reveal" type="checkbox"> Show passwords</label>
        </div>
        <details>
          <summary>Compression, padding and expiry</summary>
          <label class="field"><input type="checkbox" id="compress" checked> Compress files when beneficial (gzip)</label>
          <label class="field"><input type="checkbox" id="padding"> Pad archive data to the next 64 KiB boundary</label>
          <label class="field">Advisory expiry date (UTC)<input id="expiry" type="date"></label>
          <p class="muted">Expiry adds a reminder. It does not prevent recovery.</p>
        </details>
        <div class="form-actions"><button class="primary" id="advanced-encrypt">Encrypt with these settings</button></div>
      </form>
      <p class="status" id="advanced-status" role="status"></p>
      <div id="advanced-result"></div>
    </section>
    <section id="panel-export" class="panel" hidden>
      <h2>Save a copy of PEFEX</h2>
      <p>Keep this HTML file to encrypt, decrypt, or verify without a connection.</p>
      <button class="primary" id="export" type="button">Download PEFEX</button>
      <p class="status" id="export-status" role="status"></p>
    </section>
    <div id="result" hidden>
      <div class="outcome" data-tone="success" role="status">
        <span class="outcome-mark" aria-hidden="true">✓</span>
        <div><strong>Files encrypted</strong><p>Save the encrypted file and keep its password separately.</p></div>
      </div>
      <div class="form-actions"><button class="primary" id="download" type="button">Download encrypted file</button></div>
      <details id="result-details">
        <summary>Checksums for independent verification</summary>
        <label class="field">SHA-256<textarea readonly rows="2" id="sha256"></textarea></label>
        <label class="field">SHA-512<textarea readonly rows="3" id="sha512"></textarea></label>
        <button class="secondary" id="hashdownload" type="button">Download checksums</button>
        <p class="muted">Share the checksum separately through a channel your recipient trusts.</p>
      </details>
    </div>
    <footer>PEFEX ${VERSION} · Offline · Experimental, not independently audited</footer>`;

  const pack=makePack(C,bundle);
  attachTrustUI(C,bundle,pack,$);
  let activeTab=null;
  function showTab(id,focus=false){
    for(const [name] of tools){
      const selected=name===id, tab=$('tab-'+name), panel=$('panel-'+name);
      tab.setAttribute('aria-selected',String(selected));
      tab.tabIndex=selected?0:-1;
      panel.hidden=!selected;
    }
    const files=id==='advanced'?$('advanced-files'):id==='encrypt'?$('quick-files'):null;
    if(files&&$('file-field').parentNode!==files)files.append($('file-field'));
    activeTab=id;
    if(focus)$('tab-'+id).focus();
  }
  tools.forEach(([id],index)=>{
    const tab=$('tab-'+id), panel=$('panel-'+id);
    panel.setAttribute('role','tabpanel');
    panel.setAttribute('aria-labelledby',tab.id);
    tab.onclick=()=>showTab(id);
    tab.onkeydown=event=>{
      const end=tools.length-1;
      const next={ArrowLeft:(index+end)%tools.length,ArrowRight:(index+1)%tools.length,Home:0,End:end}[event.key];
      if(next===undefined)return;
      event.preventDefault();
      showTab(tools[next][0],true);
    };
  });
  showTab('encrypt');

  function segments(label,name,choices,selected,change,radioClass=''){
    const wrapper=document.createElement('div'), heading=document.createElement('span');
    const group=document.createElement('div');
    heading.className='segment-heading';
    heading.id='legend-'+name;
    heading.textContent=label;
    group.className='segments';
    group.setAttribute('role','radiogroup');
    group.setAttribute('aria-labelledby',heading.id);
    for(const [value,text] of choices){
      const option=document.createElement('label'), radio=document.createElement('input'), title=document.createElement('span');
      radio.type='radio';
      radio.name=name;
      radio.value=value;
      radio.checked=value===selected;
      radio.className=radioClass;
      radio.onchange=change;
      title.textContent=text;
      option.append(radio,title);
      group.append(option);
    }
    wrapper.append(heading,group);
    return wrapper;
  }
  const choices=(...values)=>values.map(value=>[String(value),String(value)]);
  const chosen=(area,name)=>area.querySelector(`[name="${name}"]:checked`).value;
  const choose=(area,name,value)=>{area.querySelector(`[name="${name}"][value="${value}"]`).checked=true;};
  const layerFields=()=>$('layers').querySelectorAll('fieldset');
  const passwordInput=field=>field.querySelector('[data-pass]');
  $('profile').append(segments('Profile','profile',[
    ['standard','Standard'],['high','Two algorithms'],['custom','Custom'],
  ],'standard',()=>{
    const profile=chosen($('profile'),'profile');
    if(profile!=='custom'){
      const count=profile==='high'?2:1;
      if(!confirmLayerRemoval(count)){
        choose($('profile'),'profile','custom');
        return;
      }
      choose($('count'),'count',count);
    }
    renderLayers();
  }));
  $('count').append(segments('Number of layers','count',choices(1,2,3,4,5),'1',()=>{
    if(!confirmLayerRemoval(Number(chosen($('count'),'count')))){
      choose($('count'),'count',layerFields().length);
      return;
    }
    choose($('profile'),'profile','custom');
    renderLayers();
  }));
  function confirmLayerRemoval(count){
    return count>=layerFields().length||confirm('Remove the extra layers and discard their settings and credentials?');
  }
  function createLayer(index){
    const field=document.createElement('fieldset');
    field.innerHTML=`<legend>Layer ${index+1} (outer → inner)</legend>
      <div class="algorithm-slot"></div><div class="kdf-slot"></div>
      <div class="argon2 advanced-grid"></div>
      <label class="pbkdf2 field" hidden>PBKDF2 iterations<input type="number" min="600000" max="2000000" step="1" value="600000"></label>
      <div class="credential"><label class="field">Password<input data-pass type="password" autocomplete="new-password" maxlength="4096"></label>
      <label class="field">Keyfile <small>(optional)</small><input type="file"></label></div>`;
    const custom=()=>choose($('profile'),'profile','custom');
    field.querySelector('.algorithm-slot').append(segments('Algorithm','algorithm-'+index,choices(standard,xchacha),
      index%2?xchacha:standard,custom,'algorithm'));
    const argon=field.querySelector('.argon2'), pbkdf=field.querySelector('.pbkdf2');
    field.querySelector('.kdf-slot').append(segments('Key derivation','kdf-'+index,choices('Argon2id','PBKDF2-SHA256'),
      'Argon2id',event=>{
        const isArgon=event.target.value==='Argon2id';
        argon.hidden=!isArgon;
        pbkdf.hidden=isArgon;
        custom();
      },'kdf'));
    argon.append(
      segments('Memory','memory-'+index,[['65536','64 MiB'],['98304','96 MiB'],['131072','128 MiB']],'65536',custom),
      segments('Passes','passes-'+index,choices(3,4),'3',custom),
      segments('Lanes','lanes-'+index,choices(1,2,4),'4',custom),
    );
    return field;
  }
  function renderLayers(){
    const count=Number(chosen($('count'),'count')), profile=chosen($('profile'),'profile');
    const fields=[...layerFields()];
    for(const extra of fields.splice(count))extra.remove();
    for(let i=0;i<count;i++){
      const field=fields[i]||createLayer(i);
      if(!fields[i])$('layers').append(field);
      if(profile!=='custom')choose(field,'algorithm-'+i,profile==='high'&&i>0?xchacha:standard);
      field.querySelector('.credential').hidden=i>0&&!$('individual').checked;
      passwordInput(field).type=$('reveal').checked?'text':'password';
    }
  }
  $('individual').onchange=renderLayers;
  $('reveal').onchange=renderLayers;
  renderLayers();

  function randomPassword(){return C.b64(C.random(24)).replace(/\+/g,'-').replace(/\//g,'_');}
  $('generate').onclick=()=>{
    if(busy)return;
    invalidateResult('advanced');
    const first=randomPassword();
    for(const [i,field] of [...layerFields()].entries()){
      passwordInput(field).value=i&&$('individual').checked?randomPassword():first;
    }
    $('reveal').checked=true;
    renderLayers();
    $('advanced-status').textContent='Passwords generated. Save them before closing this page.';
  };
  $('clear-secrets').onclick=()=>{
    if(busy)return;
    invalidateResult();
    $('quick-password').value='';
    for(const field of layerFields()){
      passwordInput(field).value='';
      field.querySelector('input[type=file]').value='';
    }
    $('reveal').checked=false;
    renderLayers();
    $('advanced-status').textContent='Password and keyfile fields cleared.';
  };
  function expertPlans(fields,shared){
    return fields.map((field,i)=>{
      const read=name=>chosen(field,name+'-'+i);
      const kdf=read('kdf');
      const cost=kdf==='Argon2id'?{...defaultCost,memoryKiB:Number(read('memory')),passes:Number(read('passes')),lanes:Number(read('lanes'))}:
        {kdf,iter:Number(field.querySelector('.pbkdf2 input').value)};
      return {alg:read('algorithm'),...cost,index:i+1,total:fields.length,reuse:i>0&&shared};
    });
  }
  function outputName(files,custom){
    if(custom.trim()){
      const name=C.safeName(custom.trim().replace(/\.pefex\.html$/i,''));
      C.check(name.length<=200,'Choose a container name of at most 200 characters.');
      return name+'.pefex.html';
    }
    const name=files.length===1?files[0].name.replace(/\.[^.]+$/,'').slice(0,200):'encrypted-files';
    const base=(!name||name==='.'||name==='..')?'encrypted-file':name;
    return C.safeName(base)+'.pefex.html';
  }
  let busy=false, out=null;
  function invalidateResult(mode){
    if(mode&&$('result').parentElement.id!==mode+'-result')return;
    $('result').hidden=true;
    out=null;
  }
  $('files').onchange=()=>{
    if(busy)return;
    invalidateResult();
    $('status').textContent='';
    $('advanced-status').textContent='';
  };
  for(const mode of ['quick','advanced']){
    $(mode+'-form').addEventListener('input',event=>{
      if(!busy&&event.target!==$('files'))invalidateResult(mode);
    });
  }
  async function encrypt(advanced){
    if(busy)return;
    busy=true;
    const form=$(advanced?'advanced-form':'quick-form');
    const otherButton=$(advanced?'encrypt':'advanced-encrypt');
    const controls=[...form.elements,otherButton].filter(field=>!field.disabled);
    const status=$(advanced?'advanced-status':'status');
    invalidateResult();
    for(const field of controls)field.disabled=true;
    try{
      C.check(typeof crypto.subtle!=='undefined','Use a browser that supports Web Crypto for local files.');
      const files=[...$('files').files];
      C.check(files.length>0&&files.length<=256,'Choose 1–256 files.');
      const filename=outputName(files,advanced?$('name').value:'');
      const shared=!$('individual').checked, fields=[...layerFields()];
      const plans=advanced?expertPlans(fields,shared):[{alg:standard,...defaultCost,index:1,total:1,reuse:false}];
      const inputs=plans.map((_,i)=>{
        if(!advanced)return {password:$('quick-password').value};
        const field=fields[shared?0:i];
        return {password:passwordInput(field).value,file:field.querySelector('input[type=file]').files[0]};
      });
      const expiry=advanced?$('expiry').value||null:null;
      const compress=!advanced||$('compress').checked, padding=advanced&&$('padding').checked;
      status.textContent='Encrypting your files…';
      const credentials=[];
      for(const {password,file} of inputs){
        C.check(password.length>=12&&C.utf(password).length<=4096,'Choose a password with at least 12 characters.');
        C.check(!file||file.size>0&&file.size<=16*1024*1024,'Choose a keyfile from 1 byte to 16 MiB.');
        credentials.push({password,keyfile:file?await C.hash(new Uint8Array(await file.arrayBuffer())):null});
      }
      const manifest={format:1,appVersion:VERSION,
        layers:plans.map(({alg,index,total,reuse,...kdf},i)=>({algorithm:alg,...kdf,keyfile:!!credentials[i].keyfile})),
        implementation:{AES:'Web Crypto',XChaCha:'Vendored XChaCha20-Poly1305',Argon2id:'hash-wasm'},
        expiryPolicy:'advisory',application:'embedded clean copy'};
      const bytes=await pack.create(files,plans,credentials,{compress,padding,expiry,manifest},
        (layer,n,total)=>{if(advanced)status.textContent=`Encrypting layer ${layer}: ${n}/${total} chunks…`;});
      const sha256=C.hex(await C.hash(bytes)), sha512=C.hex(await C.hash(bytes,'SHA-512'));
      out={filename,bytes,sha256,sha512};
      $('sha256').value=sha256;
      $('sha512').value=sha512;
      $('result-details').open=false;
      $(advanced?'advanced-result':'quick-result').append($('result'));
      status.textContent='';
      $('result').hidden=false;
      if(activeTab===(advanced?'advanced':'encrypt'))$('download').focus();
    }catch(error){status.textContent=error.message||'Encryption failed.';}
    finally{
      busy=false;
      for(const field of controls)field.disabled=false;
    }
  }
  $('quick-form').onsubmit=event=>{event.preventDefault();void encrypt(false);};
  $('advanced-form').onsubmit=event=>{event.preventDefault();void encrypt(true);};
  $('download').onclick=()=>{if(out)C.download(out.filename,out.bytes,'text/html');};
  $('hashdownload').onclick=()=>{
    if(!out)return;
    const {filename,sha256,sha512}=out;
    C.download(filename+'.checksums.txt',C.utf(`SHA-256: ${sha256}\nSHA-512: ${sha512}\nFilename: ${filename}\n`),'text/plain');
  };
  $('export').onclick=async()=>{
    try{C.download('pefex.html',await pack.clean(),'text/html');}
    catch(error){$('export-status').textContent=error.message;}
  };

  function showVerification(tone,title,detail){
    const result=$('verification'), mark=document.createElement('span'), body=document.createElement('div');
    const heading=document.createElement('strong'), message=document.createElement('p');
    result.dataset.tone=tone;
    mark.className='outcome-mark';
    mark.setAttribute('aria-hidden','true');
    mark.textContent=tone==='success'?'✓':tone==='error'?'!':'i';
    heading.textContent=title;
    message.textContent=detail;
    body.append(heading,message);
    result.replaceChildren(mark,body);
    result.hidden=false;
  }
  let verifyRevision=0;
  function resetVerification(){
    verifyRevision++;
    $('verification').hidden=true;
    $('verification-details').hidden=true;
  }
  $('verify-file').onchange=resetVerification;
  $('expected').oninput=resetVerification;
  $('verify-form').onsubmit=async event=>{
    event.preventDefault();
    resetVerification();
    const revision=verifyRevision, button=$('verify'), details=$('verification-details');
    button.disabled=true;
    try{
      const file=$('verify-file').files[0], expected=$('expected').value.trim().toLowerCase();
      C.check(file&&file.size<=128*1024*1024,'Choose a file up to 128 MiB.');
      C.check(!expected||/^(?:[a-f0-9]{64}|[a-f0-9]{128})$/.test(expected),'Enter a valid SHA-256 or SHA-512 checksum.');
      showVerification('neutral','Checking file…','No file content is run.');
      const bytes=new Uint8Array(await file.arrayBuffer());
      const [sha256,sha512,known]=await Promise.all([C.hash(bytes),C.hash(bytes,'SHA-512'),pack.inspect(bytes)]);
      if(revision!==verifyRevision)return;
      const x=C.hex(sha256), y=C.hex(sha512);
      if(!expected)showVerification('neutral','Checksums calculated','Enter a checksum from a trusted source to check whether the file matches.');
      else if(expected===x||expected===y)showVerification('success','Checksum matches','The file matches the checksum you entered. This does not prove who sent it or that it is safe to open.');
      else showVerification('error','Checksum doesn’t match','Do not open this copy. Ask the sender for the file and checksum again.');
      $('verification-values').textContent=`SHA-256: ${x}\nSHA-512: ${y}\nOuter template: ${known?'Matches this PEFEX build. Encrypted stages were not verified.':'Unknown, modified, or not a PEFEX container. This is not a malware verdict.'}`;
      details.open=!expected;
      details.hidden=false;
    }catch(error){
      if(revision===verifyRevision)showVerification('error','Couldn’t verify the file',error.message);
    }finally{button.disabled=false;}
  };
}
