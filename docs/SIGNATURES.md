# Optional detached signatures — profile 1

An optional signature authenticates exact file bytes against an independently trusted public key. It is not required for direct decryption. This is a PEFEX-specific detached signature profile, not a standardized signature file format and not Ed25519ph. It does not authenticate code safety or establish signer identity without a trusted fingerprint.

## Wire profile

The JSON object has exactly five fields: `v` integer 1; `alg` string `Ed25519-SHA512-PEFEX-v1`; `publicKey` canonical padded RFC 4648 base64 of the 32-byte raw RFC 8032 Ed25519 public key; `digest` lowercase 128-hex-character SHA-512 of exact signed file bytes; `signature` canonical padded base64 of 64-byte Ed25519 signature. No duplicate keys; reference writer order is as listed. The browser accepts compact/pretty canonical JSON with insignificant ASCII whitespace. Maximum record 4096 bytes; maximum file 128 MiB. No filename or timestamp semantics. Sign the actual bytes, not a text-normalized representation.

`D = SHA-512(fileBytes)`; `M = UTF8("PEFEX detached signature v1") || 0x00 || D`. Sign M with ordinary Ed25519. Verify both the digest field and signature over recomputed M. Fingerprint = lowercase hex SHA-256 of raw 32-byte public key. A valid signature whose fingerprint is missing or differs from the independently supplied expected fingerprint has **untrusted identity**; do not label it authenticated. A matching fingerprint must be obtained independently and authentically (known contact, trusted distribution, etc.). Classical Ed25519 is not post-quantum secure.

## Browser workflow

Open independently trusted clean PEFEX, select file, generate a session signing key, copy/share public fingerprint separately, sign and download JSON. The private key is non-extractable and not saved. Reload or generate a new key and the old signing identity is lost. For verification select file and signature and optionally supply the trusted fingerprint. The selected file is read as bytes only. No signing key is needed to verify. Browsers without native WebCrypto Ed25519 report an error; no silent algorithm substitution.

## Persistent CLI identity

Requires Python cryptography. No private key ships in the repository. Generate encrypted PKCS#8 PEM with a strong passphrase; Unix output permissions 0600, exclusive creation (no overwrite). Back up the key safely, share only the fingerprint/public key, use a separate authenticated distribution channel. CLI accepts arbitrary files up to 128 MiB, including clean release artifacts or checksum manifests.

```sh
python3 reference/signature.py generate signer.pem
python3 reference/signature.py sign signer.pem document.pefex.html document.sig.json
python3 reference/signature.py verify document.pefex.html document.sig.json --fingerprint YOUR_TRUSTED_HEX_FINGERPRINT
```

Verify exit status: 0 valid and trusted; 2 valid but no matching trusted fingerprint; 1 invalid/error. The Python and JS implementations cross-verify in both directions in automated tests. The browser UI remains untested end-to-end due to local environment policy. Signing does not prove that the signer endpoint or encryptor is uncompromised. No automatic trust store, revocation, key rotation or publisher identity has been deployed.
