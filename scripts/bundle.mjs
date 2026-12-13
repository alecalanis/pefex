import {gzipSync} from 'node:zlib';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
export const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const read=p=>readFile(path.join(root,p),'utf8');
export async function bundle(){return {core:await read('src/core.js'),pack:await read('src/pack.js'),stage:await read('src/stage.js'),app:await read('src/app.js'),trust:await read('src/trust.js'),trustUI:await read('src/trust-ui.js'),go:await read('vendor/wasm_exec.js'),wasm:gzipSync(await readFile(path.join(root,'vendor/xchacha.wasm')),{level:9}).toString('base64'),notices:(await Promise.all(['LICENSE','vendor/GO-LICENSE','vendor/golang.org/x/crypto/LICENSE','vendor/golang.org/x/crypto/PATENTS'].map(read))).join('\n\n')};}
