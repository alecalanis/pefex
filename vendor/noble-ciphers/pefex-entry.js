import { xchacha20poly1305 } from './chacha.js';

globalThis.pefexXChaCha = (seal, key, nonce, data, aad) => {
  const cipher = xchacha20poly1305(key, nonce, aad);
  return seal ? cipher.encrypt(data) : cipher.decrypt(data);
};
