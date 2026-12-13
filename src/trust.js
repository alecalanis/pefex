/* Independent reader and detached signatures. Uses only this app's own crypto.
 * No foreign HTML, stage source or embedded application is ever executed here. */
function makeTrust(C, resources) {
  const LIMIT=128*1024*1024;
  const readFile=async f=>{C.check(f&&Number.isSafeInteger(f.size)&&f.size<=LIMIT,'Select a file up to 128 MiB');return new Uint8Array(await f.arrayBuffer());};
  function extract(bytes){
    C.check(bytes instanceof Uint8Array&&bytes.length<=LIMIT,'Invalid HTML size');
    const text=C.str(bytes), pattern=/<script type="application\/octet-stream" id="pefex-payload">([A-Za-z0-9+/]+={0,2})<\/script>/g;
    const matches=pattern.exec(text);C.check(matches&&!pattern.exec(text),'Missing or ambiguous payload marker');
    const data=matches[1];
    const layer=C.un64(data);
    C.check(C.layerInfo(layer).h.index===1,'Invalid outer index');return layer;
  }
  function reader(bytes){
    let layer=extract(bytes), initial=C.layerInfo(layer).h, index=1, done=false,busy=false;
    return {header(){C.check(!done,'Reader finished');return {...C.layerInfo(layer).h};},async unlock(credential,progress=()=>{}){
      C.check(!done&&!busy,'Reader finished or busy');busy=true;
      try{const h=C.layerInfo(layer).h;C.check(h.index===index&&h.total===initial.total,'Unexpected layer sequence');
        const plain=await C.cryptLayer(false,layer,null,credential,resources,progress);
        if(index===initial.total){const archive=await C.openArchive(plain);done=true;layer=null;return {done:true,archive:{h:archive.h,files:archive.files}};}
        const next=C.openNext(plain), info=C.layerInfo(next.layer).h;
        C.check(info.index===index+1&&info.total===initial.total,'Unexpected layer sequence');
        // Ignore the code field entirely. In particular, never call loadScript on it.
        layer=next.layer.slice();plain.fill(0);index++;return {done:false,header:{...info}};
      }finally{busy=false;}
    }};
  }
  // PEFEX detached signature v1: Ed25519 over domain separator + SHA-512(file).
  const domain=C.utf('PEFEX detached signature v1\0');
  async function digestMessage(bytes){C.check(bytes instanceof Uint8Array&&bytes.length<=LIMIT,'Invalid signed file size');const digest=await C.hash(bytes,'SHA-512');return {digest,message:C.concat(domain,digest)};}
  async function generate(){return crypto.subtle.generateKey({name:'Ed25519'},false,['sign','verify']);}
  async function fingerprint(publicBytes){C.check(publicBytes.length===32,'Invalid public key');return C.hex(await C.hash(publicBytes));}
  async function sign(bytes,keys){const pub=new Uint8Array(await crypto.subtle.exportKey('raw',keys.publicKey));const {digest,message}=await digestMessage(bytes);const sig=new Uint8Array(await crypto.subtle.sign('Ed25519',keys.privateKey,message));return {v:1,alg:'Ed25519-SHA512-PEFEX-v1',publicKey:C.b64(pub),digest:C.hex(digest),signature:C.b64(sig)};}
  function parseRecord(text){C.check(typeof text==='string'&&text.length<=4096,'Invalid signature record size');const r=JSON.parse(text);C.check(text.replace(/[ \t\r\n]/g,'')===JSON.stringify(r),'Noncanonical or duplicate signature fields');return r;}
  async function verify(bytes,record,expected=''){
    C.check(record&&record.v===1&&record.alg==='Ed25519-SHA512-PEFEX-v1'&&Object.keys(record).sort().join(',')==='alg,digest,publicKey,signature,v','Unsupported signature record');
    C.check(typeof record.digest==='string'&&/^[a-f0-9]{128}$/.test(record.digest),'Invalid signature digest');
    const pub=C.un64(record.publicKey,32),sig=C.un64(record.signature,64);
    C.check(pub.length===32&&sig.length===64&&C.b64(pub)===record.publicKey&&C.b64(sig)===record.signature,'Invalid signature encoding');
    C.check(typeof expected==='string'&&(!expected||/^[a-f0-9]{64}$/.test(expected)),'Invalid trusted fingerprint');
    const fp=await fingerprint(pub),{digest,message}=await digestMessage(bytes);
    const key=await crypto.subtle.importKey('raw',pub,'Ed25519',false,['verify']);
    const valid=record.digest===C.hex(digest)&&await crypto.subtle.verify('Ed25519',key,sig,message);
    return {valid, fingerprint:fp, trusted:valid&&!!expected&&expected===fp};
  }
  return {readFile,extract,reader,generate,fingerprint,sign,verify,parseRecord};
}
