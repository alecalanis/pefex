# PEFEX binary and HTML container specification — draft v1

Status: experimental, subject to change before the first audited release. Keep version-1 readers for any test artifacts produced under this specification. File extension: `.pefex.html`. MIME: `text/html` for the outer wrapper; extracted file data is offered as `application/octet-stream`.

## Conventions and envelope

All integers in binary framing and nonce construction are unsigned 32-bit big-endian. `||` denotes concatenation; all byte lengths are octets. Header strings use strict UTF-8. Frame is `magic[4] || u32(headerBytes.length) || headerBytes || body`. Header is a JSON object encoded by ECMAScript `JSON.stringify` (compact, no extra whitespace, no duplicate keys). Reference readers must reject malformed, ambiguous or duplicate-key JSON. All known numeric fields are integers. The JavaScript reader also requires exact reserialization equality. Header length is 1–262,144 bytes; frame limit 96 MiB. No trailing bytes except explicit body fields. Do not parse JSON by evaluation.

Outer HTML contains exactly one inert element with the reference serialization `<script type="application/octet-stream" id="pefex-payload">BASE64</script>`. BASE64 is standard RFC 4648, padded, no whitespace. The full decoded element is the outer PFX1 frame. The wrapper is not authenticated by that frame. SHA-256 and SHA-512 of the final byte sequence, including all markup/scripts, are produced separately. The wrapper is intentionally not an interoperable code-signing standard; byte-for-byte outer template inspection recognizes only the verifier's own build. Non-executing readers must ignore all HTML code and extract only the exact data marker; if ambiguous, reject. Reference limit 128 MiB HTML.

## PFX1 — encrypted layer

Magic ASCII `PFX1`. JSON header in reference emitter order:

```json
{"v":1,"alg":"AES-256-GCM","kdf":"PBKDF2-SHA256","iter":600000,"index":1,"total":2,"reuse":false,"keyfile":false,"size":123456,"chunk":1048576,"salt":"<base64 32 random bytes>","nonce":"<base64 random prefix>"}
```

- `v`: exactly 1. `alg`: `AES-256-GCM` or `XChaCha20-Poly1305`. `kdf`: `PBKDF2-SHA256` (original format-1 profile) or `Argon2id` (format-1 extension introduced in app 0.2.1).
  - PBKDF2: `iter` is an integer from 600,000 to 2,000,000; no Argon2id-specific fields.
  - Argon2id: instead of `iter`, emit `kdfVersion`, `memoryKiB`, `passes`, `lanes` in that order. `kdfVersion` is exactly 19 (Argon2 v1.3); `memoryKiB` is 65,536–131,072 and divisible by `4 * lanes`; `passes` is 3–4; `lanes` is 1–4. All are integers. The writer defaults to 65,536 KiB, 3 passes and 4 lanes. Lane count is part of the KDF input; it does not require the browser implementation to use that many threads.
  - Readers must validate bounds and reject unsupported or mixed parameters before allocation or derivation. No silent KDF substitution.
- `index`: one-based, outer to inner, 1..5. `total`: index..5. Outer index must be 1. Inner sequence must increment by one, total must remain constant. `reuse`: boolean UI hint; outer false; when true the preceding credentials may be reused. It does not derive a key from the previous key. `keyfile`: boolean requiring an extra factor.
- `size`: total plaintext length, 1..95 MiB; `chunk`: exactly 1,048,576 bytes. `salt`: 32 random bytes per layer. `nonce`: random prefix of 8 bytes for AES-GCM or 20 for XChaCha.

### Credential processing

Let P be UTF-8 passphrase as entered, no Unicode normalization, 1..4096 bytes. Reference encryptor imposes at least 12 UTF-16 code units as a usability guard, not an entropy guarantee. For `keyfile=true`, let F be SHA-256 of exact file bytes; otherwise F is empty. Keyfile input UI accepts 1 byte to 16 MiB. Credential bytes:

```
UTF8("PEFEX-v1 credential\0") || u32(len(P)) || P || u32(len(F)) || F
```

Here `\0` is one zero octet, not two printable characters. Derive a 32-byte key using the credential bytes as the password and the decoded header salt. For `PBKDF2-SHA256`, use PBKDF2-HMAC-SHA-256 with `iter`. For `Argon2id`, use RFC 9106 Argon2id v1.3 with the specified memory (KiB), passes and lanes, with no optional Argon2 secret or associated data. The PEFEX keyfile contribution remains in the framed password, not an Argon2 secret parameter. Fresh salt per layer even with shared passphrase. No truncation or silent fallback. Keyfile must be available when flagged. High-entropy independent secret material is recommended.

### AEAD body

Let `prefix = magic || u32(headerBytes.length) || headerBytes` exactly as emitted. Number of chunks = ceil(size/chunk). For zero-based `i`, plaintext chunk length = min(chunk, size - i*chunk). Nonce = decoded random prefix || u32(i); AAD = prefix || u32(i). Use 256-bit key and 128-bit tag. Each chunk output is ciphertext of equal length followed immediately by its 16-byte tag, in order. No separate chunk-length fields; lengths derived from authenticated header. Total body bytes = size + 16 * count. Authenticate every chunk, reject truncated, extra, reordered, modified or wrong-credential data. Do not release any inner code or original file until the whole layer has authenticated. Never reuse salt/key/nonce combinations for new layers. AES-GCM uses a 96-bit nonce; XChaCha uses a 192-bit nonce.

## PFN1 — authenticated next-stage frame

Magic ASCII `PFN1`. JSON header `{"v":1,"codeSize":N}`. Body = `UTF8(nextStageJavaScript)[N] || next PFX1 frame`. N is 1..16 MiB and strictly less than body length. The next frame is checked for valid sequence before loading its stage. The only intended executable content is this explicit field. Reference JS stage installs a callback `globalThis.PEFEX_STAGE(C, layer, previous, expected)` and is loaded through a Blob script. Other implementations may ignore the stage field entirely and decode the PFX1 bytes directly. Code authenticity against a particular developer is **not** guaranteed by an AEAD tag. Do not treat this field as safe merely because it was encrypted.

## PFA1 — authenticated final archive

Magic ASCII `PFA1`. Reference header keys in order: `v`, `files`, `compression`, `plainSize`, `dataSize`, `appSize`, `pad`, `expiry`, `manifest`.

- `v`: 1. `files`: array of 1..256 `{ "name":string, "size":integer }` records in payload order. Flat basenames (no slash/backslash, control characters, bidi overrides or `.`/`..`); reference UI caps length at 255 UTF-16 code units. Duplicate basenames allowed; independent reader places each entry in separate numbered directory. Zero-byte files allowed. No path, timestamp, MIME or executable bit stored.
- `plainSize`: sum of file sizes, 0..32 MiB. `compression`: `none` or `gzip` (RFC 1952). Compress concatenated original file bytes only, before encryption, and use gzip only when smaller. `dataSize`: encoded file-data length. `appSize`: byte length of clean HTML (1..16 MiB). `pad`: 0..65535 bytes. If selected, random padding rounds `dataSize` up to a 65,536-byte boundary; it is not a robust length-hiding scheme. All three lengths must exactly sum to body length.
- `expiry`: null or ISO date `YYYY-MM-DD` (inclusive UTC day). Informational; no data alteration and no enforced denial. `manifest`: descriptive JSON; not an authority on actual algorithms. Inspect the authenticated layer headers for actual parameters.
- Body = data bytes || clean UTF-8 HTML application bytes || random padding. `none` data length must equal `plainSize`; `gzip` output must equal `plainSize` with bounded decompression. Split the decompressed bytes in manifest order. Never interpret original file content as script. Clean application is explicit export only; it is sender-supplied executable code.

## Forward compatibility

Unknown versions, algorithms, KDFs or frame types fail closed. New algorithms require precise interoperable specifications, vetted libraries and new test vectors. Preserve old decoders for migration. Embedded application versions are snapshots, not auto-updating runtimes. The optional detached signature profile is separately specified in SIGNATURES.md and does not change format 1. Pre-0.2.1 data-only readers reject the Argon2id extension. New readers continue to recover original PBKDF2 archives; the new writer can also explicitly select PBKDF2 for older data-only readers. A new self-contained wrapper carries the implementation each direct-use stage requires. Asymmetric/ML-KEM recipients and age integration are not part of format 1.
