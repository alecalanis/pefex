# Architecture — PEFEX v1

## Design goals

Portable encrypted file exchange: one ordinary `.pefex.html` attachment, browser-native execution, no runtime dependency on a server or central authority, arbitrary static hosting, independently verifiable full-file integrity, crypto agility for future documents, and self-distribution after authenticated decryption. Sender may choose one to five layers and common or independent credentials. Recipient needs no mandatory verifier or second program. Long-term functionality depends on browser/API support and must not be confused with permanent cryptographic security.

## Distribution forms

**Clean app (`pefex.html`):** static HTML with encryption UI, independent verifier, container generator, stage source templates, fixed embedded crypto assets and license notices. Deterministic output from source. It can generate new encrypted containers without a network or server. It is not necessarily trustworthy simply because it is self-contained.

**Container (`name.pefex.html`):** unencrypted minimal UI and bootstrap stage, shared format/crypto helpers, outer-layer public header, inert base64 ciphertext, and only the crypto runtime needed by that outer algorithm (WASM included if XChaCha). The common source includes shared helpers for both encryption and decryption, but the complete encryptor UI, packer and verifier are inside the encrypted archive. Algorithm-specific runtime for any later XChaCha stage is encrypted in the previous layer. Intermediate decryptors are separately embedded stage modules; the v1 modules reuse the common format engine. They are not independent reimplementations of the framing logic.

```
PEFEX HTML (outer script, minimal UI, inert ciphertext)
  PFX1 AES-256-GCM — outer header + authenticated chunks
    PFN1 { next-stage source, inner PFX1 bytes }
      PFX1 XChaCha20-Poly1305 — authenticated chunks
        ... optional further PFN1/PFX1 layers ...
          PFA1 { encrypted metadata, data, clean app, padding }
```

Each layer has a new 256-bit salt, independent derived 256-bit key, random nonce prefix and authenticated header. Layers are built from inside out and unlocked outside in. The algorithm is identified in each layer's authenticated header, but an inner header and stage are confidential until the previous layer opens. Public outer information includes the chosen outer algorithm, KDF parameters, number of layers, size and whether a keyfile is needed. Filename of the HTML itself is visible; the original filenames are encrypted.

## Runtime modules

| Module | Responsibility |
|---|---|
| `src/core.js` | Binary framing, limits, Web Crypto, WASM loading, AEAD chunks, archive compression, downloads, HTML/CSP generation. |
| `src/pack.js` | Deterministic app rendering; recursive layer packing; exact outer-template verification. |
| `src/app.js` | Profile selection, credentials, file input, creation and checksum UI, independent verifier. |
| `src/stage.js` | Credential entry, authenticate every chunk of a layer before processing; dispatch only the explicitly typed next-stage code; download original files and clean app. |
| `src/wasm/main.go` | Small JS/WASM bridge to the vendored x/crypto AEAD, not a new cipher. |
| `src/trust.js`, `src/trust-ui.js` | Independent byte-only browser recovery, optional detached signatures and migration; never execute selected container code. |
| `reference/signature.py` | Persistent encrypted-key detached signature CLI, independent verification. |
| `reference/decrypt.py` | Independent data-only parser/recovery; no sender-code execution. |

The build packages sources, license notices and gzip-compressed WASM. At runtime the XChaCha stage inflates the local WASM with the native DecompressionStream and instantiates it from memory. Nothing is fetched. The Go runtime is loaded from a local Blob; inner JavaScript is loaded from an authenticated Blob script, not `eval`. CSP uses a hash for the bootstrap and permits Blob scripts and WebAssembly. This is an execution policy for an honest generated page, not an external sandbox for attacker-modified HTML.

## Execution and trust boundaries

1. Optional independent verification of the **entire file** against a checksum obtained authentically and separately. Optional exact outer-template match against the verifier's own release. The verifier never executes selected input.
2. Browser opens sender-supplied HTML. User is warned to trust sender and application before entering secrets.
3. Structural and resource validation before KDF. Authenticate all chunks, then parse the plaintext frame.
4. For a non-final frame, check layer sequence and load the specific authenticated `PFN1` code field. Other bytes are not executable. AEAD proves possession of the layer credential, not trustworthy authorship of code.
5. Final frame: bounded decompression and validation, files as octet-stream downloads only. Clean app is a separate explicit export, not automatically executed. No automatic document rendering, archive extraction to arbitrary paths, or silent data modification.
6. A trusted clean app can verify later files without any dependency on the file being verified. A received app inherits the sender's trust level. Do not use an untrusted received verifier to establish trust in itself or a later file.

A separate optional recovery path inside a trusted clean app extracts PFX1 bytes, authenticates all layers with its own code, discards PFN1 scripts and embedded sender application, then offers only original file downloads and re-encryption. It preserves the direct no-extra-tool workflow for trusted senders. See SIGNATURES.md for optional detached signatures over exact HTML bytes.

## Security profiles

Standard: AES-256-GCM, one layer. High: AES-256-GCM outside, XChaCha20-Poly1305 inside. Custom: 1–5 layers of either algorithm, user-selected PBKDF2 cost, per-layer credentials optional. Reused credentials are used for distinct salted derivations; independent passwords are strongly preferable when independent compromise resistance is required. Random 192-bit password generation is available. Keyfiles supplement a passphrase; v1 does not offer keyfile-only mode.

## Scope and limitations

This version uses full in-memory buffers and caps original input at 32 MiB/256 files. Chunked AEAD bounds individual cryptographic operations and prevents unnoticed chunk changes, but is not yet true streaming I/O. Browser memory usage can substantially exceed input size. No browser compatibility claims beyond the design's modern API requirements until the end-to-end suite passes. Mobile mail viewers often do not execute local HTML.

The API supports algorithm dispatch but format v1 currently permits exactly two AEADs and one KDF. New suites require a reviewed spec revision and new embedded implementations. Existing documents remain independently decodable, but algorithm weaknesses cannot be retroactively patched. The expiry date is an authenticated advisory only; no clock trust or remote enforcement. Obfuscation was deliberately not included in this engineering preview. Do not conflate unreadable code with security.
