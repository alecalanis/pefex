/* Trusted recovery and optional detached signatures in the clean app only. */
function attachTrustUI(C, bundle, pack, $) {
  const T=makeTrust(C,{kdf:bundle.kdf,aead:bundle.aead});
  const recovery=document.createElement('section');
  recovery.id='panel-decrypt';
  recovery.className='panel';
  recovery.hidden=true;
  recovery.innerHTML=`
    <h2>Decrypt files</h2>
    <p class="muted">Use a copy of PEFEX you trust. This tab reads the selected file without running its code.</p>
    <label class="field">PEFEX file <input id="recover-file" type="file"></label>
    <form id="recover-form" hidden>
      <p id="recover-step" hidden></p>
      <label class="field">Password <input id="recover-pass" type="password" autocomplete="off" maxlength="4096"></label>
      <label class="field" id="recover-key-label">Key file <input id="recover-key" type="file"></label>
      <button class="primary" id="recover-unlock" type="submit">Decrypt</button>
      <details class="advanced"><summary>Encryption details</summary><p id="recover-header"></p></details>
    </form>
    <div id="recover-status" class="status" role="status"></div>
    <div id="recover-results" class="file-results"></div>
    <div class="form-actions">
      <button class="secondary" id="recover-migrate" type="button" hidden>Encrypt these files again</button>
      <button class="quiet" id="recover-clear" type="button" hidden>Clear</button>
    </div>
    <p id="recover-transfer-status" class="status" role="status"></p>
  `;

  const signatures=document.createElement('section');
  signatures.id='panel-signatures';
  signatures.className='panel';
  signatures.hidden=true;
  signatures.innerHTML=`
    <h2>Digital signatures</h2>
    <p class="muted">Check that a file matches a signature. To verify who signed it, enter a fingerprint you received from a trusted source.</p>
    <label class="field">File to sign or verify <input id="sign-file" type="file"></label>
    <form id="verify-signature-form">
      <label class="field">Signature file (.json) <input id="signature-file" type="file"></label>
      <label class="field">Trusted signer fingerprint (optional) <input id="trusted-fingerprint" type="text" autocomplete="off" spellcheck="false"></label>
      <button class="primary" id="verify-signature" type="submit">Verify signature</button>
    </form>
    <div id="signature-status" class="status" role="status"></div>
    <details class="advanced" id="signing-options">
      <summary>Create a signature</summary>
      <p>These Ed25519 keys last only while this page is open and are not post-quantum signatures. Share the public fingerprint separately. For a persistent identity, use the encrypted-key command-line tool.</p>
      <button class="secondary" id="sign-key" type="button">Generate session signing key</button>
      <p id="sign-fingerprint" class="status" role="status"></p>
      <button class="secondary" id="sign" type="button" disabled>Sign file and download signature</button>
    </details>
  `;
  $('panel-export').before(recovery,signatures);

  function showStatus(target, text='', {title, tone}={}) {
    target.className=title&&tone?'outcome':'status';
    if(tone)target.dataset.tone=tone;
    else delete target.dataset.tone;
    if(!title){
      target.textContent=text;
      return;
    }
    const content=document.createElement('div'), label=document.createElement('h3'), detail=document.createElement('p');
    label.textContent=title;
    detail.textContent=text;
    content.append(label,detail);
    if(!tone){target.replaceChildren(content);return;}
    const mark=document.createElement('span');
    mark.className='outcome-mark';
    mark.setAttribute('aria-hidden','true');
    mark.textContent=tone==='success'?'✓':'!';
    target.replaceChildren(mark,content);
  }

  let reader=null, recovered=null, recoveryBusy=false;
  const recoveryStatus=$('recover-status');
  const recoveryInput=$('recover-file');
  function resetRecovery(){
    reader=null;
    recovered=null;
    $('recover-form').hidden=true;
    $('recover-migrate').hidden=true;
    $('recover-pass').value='';
    $('recover-key').value='';
    $('recover-results').replaceChildren();
    showStatus(recoveryStatus);
    showStatus($('recover-transfer-status'));
  }
  function showRecoveryHeader(){
    const h=reader.header();
    $('recover-step').textContent=`Layer ${h.index} of ${h.total}`;
    $('recover-step').hidden=h.total===1;
    $('recover-header').textContent=`${h.alg} · ${C.kdfLabel(h)}`;
    $('recover-key-label').hidden=!h.keyfile;
    $('recover-unlock').textContent=h.total===1?'Decrypt':'Unlock layer';
    $('recover-form').hidden=false;
  }
  function lockRecovery(value){
    recoveryBusy=value;
    for(const id of ['recover-file','recover-pass','recover-key','recover-unlock','recover-clear','recover-migrate'])$(id).disabled=value;
  }
  $('recover-clear').onclick=()=>{
    if(recoveryBusy)return;
    resetRecovery();
    recoveryInput.value='';
    $('recover-clear').hidden=true;
    recoveryInput.focus();
  };
  recoveryInput.onchange=async()=>{
    if(recoveryBusy)return;
    const file=recoveryInput.files[0];
    resetRecovery();
    $('recover-clear').hidden=!file;
    if(!file)return;
    lockRecovery(true);
    showStatus(recoveryStatus,'Reading file…');
    try{
      reader=T.reader(await T.readFile(file));
      showRecoveryHeader();
      showStatus(recoveryStatus);
    }catch(error){
      showStatus(recoveryStatus,`Couldn’t open this PEFEX file. ${error.message}`,{tone:'error'});
    }finally{
      lockRecovery(false);
    }
  };

  $('recover-form').onsubmit=async event=>{
    event.preventDefault();
    if(recoveryBusy||!reader)return;
    lockRecovery(true);
    try{
      const h=reader.header(), file=$('recover-key').files[0], password=$('recover-pass').value;
      C.check(password,'Enter the password to decrypt these files');
      C.check(!h.keyfile||file&&file.size>0&&file.size<=16*1024*1024,'Select the required keyfile (1 byte to 16 MiB)');
      $('recover-pass').value='';
      showStatus(recoveryStatus,'Unlocking…');
      const result=await reader.unlock({password,keyfile:h.keyfile?await C.hash(new Uint8Array(await file.arrayBuffer())):null});
      $('recover-key').value='';
      if(!result.done){
        showRecoveryHeader();
        showStatus(recoveryStatus,result.header.reuse?'Layer unlocked. Try the same password and key file for the next layer.':'Layer unlocked. Enter the password for the next layer.');
        return;
      }
      recovered=result.archive.files;
      reader=null;
      $('recover-form').hidden=true;
      const expiry=result.archive.h.expiry?' Advisory expiry: '+result.archive.h.expiry+'.':'';
      showStatus(recoveryStatus,'All layers authenticated. No sender code was run.'+expiry,{title:'Files decrypted',tone:'success'});
      for(const file of recovered){
        const row=document.createElement('div'), button=document.createElement('button');
        button.type='button';
        button.className='secondary';
        button.textContent=`Download ${file.name} (${file.bytes.length.toLocaleString()} bytes)`;
        button.onclick=()=>C.download(file.name,file.bytes);
        row.append(button);
        $('recover-results').append(row);
      }
      $('recover-migrate').hidden=false;
      if(!recovery.hidden){
        const heading=recoveryStatus.querySelector('h3');
        heading.tabIndex=-1;
        heading.focus();
      }
    }catch(error){
      const message=error.message?.startsWith('Authentication failed')
        ?'Authentication failed. Check your password and any required key file, then try again.'
        :error.message||'Couldn’t decrypt the files';
      showStatus(recoveryStatus,message,{tone:'error'});
    }finally{
      lockRecovery(false);
    }
  };

  $('recover-migrate').onclick=()=>{
    const input=$('files'), transferStatus=$('recover-transfer-status');
    showStatus(transferStatus);
    if(input.disabled){
      showStatus(transferStatus,'Wait for encryption to finish, then try again.',{tone:'error'});
      return;
    }
    try{
      C.check(recovered,'No recovered files');
      const files=new DataTransfer();
      for(const file of recovered)files.items.add(new File([file.bytes],file.name,{type:'application/octet-stream'}));
      $('tab-encrypt').click();
      $('clear-secrets').click();
      input.files=files.files;
      input.dispatchEvent(new Event('change'));
      const status=$('status');
      delete status.dataset.tone;
      status.textContent='Recovered files selected. Use a new password to encrypt them. The original PEFEX file stays unchanged.';
      input.focus();
    }catch(error){
      showStatus(transferStatus,'Couldn’t select these files automatically. Download them and select them in Encrypt.',{tone:'error'});
    }
  };

  let keys=null, signatureBusy=false;
  const signatureStatus=$('signature-status');
  const signInputs=['sign-file','signature-file','trusted-fingerprint'];
  for(const id of signInputs)$(id).addEventListener('input',()=>showStatus(signatureStatus));

  async function signatureOperation(action){
    if(signatureBusy)return;
    signatureBusy=true;
    const controls=[...signInputs,'sign-key','sign','verify-signature'];
    for(const id of controls)$(id).disabled=true;
    showStatus(signatureStatus);
    try{await action();}
    catch(error){showStatus(signatureStatus,error.message||'Signature operation failed',{tone:'error'});}
    finally{
      signatureBusy=false;
      for(const id of controls)$(id).disabled=false;
      $('sign').disabled=!keys;
    }
  }
  $('sign-key').onclick=()=>signatureOperation(async()=>{
    keys=null;
    $('sign-fingerprint').textContent='';
    keys=await T.generate();
    const publicKey=new Uint8Array(await crypto.subtle.exportKey('raw',keys.publicKey));
    $('sign-fingerprint').textContent='Session key fingerprint: '+await T.fingerprint(publicKey);
  });
  $('sign').onclick=()=>signatureOperation(async()=>{
    C.check(keys,'Generate a key first');
    const record=await T.sign(await T.readFile($('sign-file').files[0]),keys);
    C.download('pefex-signature.json',C.utf(JSON.stringify(record,null,2)+'\n'),'application/json');
    showStatus(signatureStatus,'Signature created. The private key remains in this session.');
  });
  $('verify-signature-form').onsubmit=event=>{
    event.preventDefault();
    return signatureOperation(async()=>{
      const file=$('signature-file').files[0];
      C.check(file&&file.size<=4096,'Select a signature JSON up to 4 KiB');
      const bytes=await T.readFile($('sign-file').files[0]);
      const record=T.parseRecord(C.str(new Uint8Array(await file.arrayBuffer())));
      const result=await T.verify(bytes,record,$('trusted-fingerprint').value.trim().toLowerCase());
      if(!result.valid){
        showStatus(signatureStatus,'The file or signature does not match.',{title:'INVALID — signature did not match',tone:'error'});
        return;
      }
      const fingerprint='Signer fingerprint: '+result.fingerprint;
      if(!result.trusted){
        showStatus(signatureStatus,'The file matches the signature, but the signer’s identity is not verified. '+fingerprint,{title:'VALID signature, UNTRUSTED identity'});
        return;
      }
      showStatus(signatureStatus,'The signer matches your trusted fingerprint. A signature does not establish code safety. '+fingerprint,{title:'VALID — signature and signer matched',tone:'success'});
    });
  };
}
