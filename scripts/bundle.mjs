import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
export const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const read=p=>readFile(path.join(root,p),'utf8');

export async function bundle() {
  const [core, pack, stage, app, trust, trustUI, aead, argon, lockText, disclaimerText, ...licenses] = await Promise.all([
    'src/core.js',
    'src/pack.js',
    'src/stage.js',
    'src/app.js',
    'src/trust.js',
    'src/trust-ui.js',
    'vendor/noble-ciphers/pefex-xchacha.js',
    'vendor/hash-wasm/argon2.umd.min.js',
    'vendor/crypto-lock.json',
    'DISCLAIMER.md',
    'LICENSE',
    'vendor/noble-ciphers/LICENSE',
    'vendor/hash-wasm/LICENSE',
    'vendor/hash-wasm/GO-CRYPTO-LICENSE',
    'vendor/hash-wasm/GO-CRYPTO-PATENTS',
    'vendor/hash-wasm/BLAKE2B-NOTICE',
  ].map(read));

  const pin = JSON.parse(lockText);
  for (const [component, source] of [[pin.nobleCiphers, aead], [pin.hashWasm, argon]]) {
    if (createHash('sha256').update(source).digest('hex') !== component.bundleSha256) {
      throw new Error(`Vendored ${component.package} bundle SHA-256 mismatch`);
    }
  }

  // Use the upstream UMD module's exports branch without adding its namespace to the page.
  const kdf = `(() => {
    const exports = {};
    const module = { exports };
${argon}
    globalThis.pefexArgon2id = exports.argon2id;
  })();`;
  const disclaimer = disclaimerText.replace(/^# Disclaimer\r?\n/, '').trim();
  return { core, pack, stage, app, trust, trustUI, aead, kdf, disclaimer, notices: licenses.join('\n\n') };
}
