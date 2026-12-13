# PEFEX — Portable Encrypted File Exchange

**Encrypt anywhere. Decrypt anywhere.** An experimental open, portable HTML encryption container. No backend, account, CDN, installation, or runtime network dependency. The recipient needs a compatible browser and the agreed credentials; independent verification is optional and strongly recommended before entering secrets into received HTML.

**Version 0.2.0 / format 1 — engineering preview, not production-approved.** No independent security audit. The automated cryptographic/format tests have passed, but browser end-to-end execution could not be completed in the build environment because its administrative URL policy blocks all local-file navigation. Test locally before relying on this release. Do not use valuable or highly sensitive originals as test data. Keep originals and credentials.

## Quick start

1. Save `dist/pefex.html` locally and open it in a current desktop browser. Static HTTPS hosting is also possible; never trust a hosted copy simply because it is hosted. Prefer a verified local copy.
2. Select one or more files (up to 32 MiB total), choose a filename and a security profile. Use a generated high-entropy passphrase; save it securely. Optionally add a high-entropy keyfile and separate credentials for layers.
3. Create and download `document.pefex.html`. The application calculates the SHA-256 and SHA-512 hashes over the **entire final HTML file**, not just the ciphertext. Save the checksum separately.
4. Send the HTML as a file, and transmit the checksum and credentials via an authenticated independent channel. If mail software blocks active HTML attachments, use an approved file-transfer channel; do not bypass organizational security controls.
5. The recipient can check the file with a previously trusted PEFEX verifier, `sha256sum`, or another independent hashing tool. The verifier also recognizes the exact outer HTML template of its own release. These checks are optional; unknown senders' HTML should not be executed.
6. For unknown code provenance, use **Recover without executing sender code** in a separately trusted clean copy, or the Python recovery CLI. Otherwise open the received file, enter credentials, and download the recovered files. Each inner stage is authenticated before its explicit application component runs. Original files are offered only as downloads. A clean PEFEX application can be exported after the final layer; open that copy to encrypt or verify future files.

## What is implemented

| Feature | Release 0.2.0 |
|---|---|
| Single self-contained HTML app, no runtime network | Implemented; browser E2E pending |
| Multi-file archive, encrypted names, optional gzip and padding | Implemented and core-tested |
| 1–5 nested AEAD layers | Implemented and core-tested |
| AES-256-GCM | Native Web Crypto |
| XChaCha20-Poly1305 | Vendored Go x/crypto, compiled to embedded WASM |
| KDF | PBKDF2-HMAC-SHA-256, 600,000–2,000,000 iterations |
| Common/independent passphrases and optional keyfiles | Implemented |
| Random passphrase generation | 192 bits from browser CSPRNG |
| Optional SHA-256/SHA-512 verifier and outer-template inspection | Implemented; UI E2E pending |
| Self-replication | Embedded clean app, byte-identical recovery tested |
| Advisory expiration | Warning, no silent data corruption, no offline enforcement claim |
| Independent non-executing recovery CLI | Implemented and cross-tested |
| Chunked authentication | 1 MiB chunks; not streaming-to-disk (whole-file memory cap) |
| Trusted data-only browser recovery and migration | Implemented; core tests pass, browser E2E pending |
| Optional Ed25519 detached signatures | Native browser session signer + persistent encrypted-key Python CLI; cross-tested |
| Argon2id, age, PQ recipient encryption, code obfuscation | Roadmap, not implemented |

## Developer workflow

No npm dependencies or network downloads are needed for the HTML build. Node.js 22+ is required for build/core tests. Python 3.10+ and `cryptography` plus system libsodium are needed for reference tests. Playwright and a Chromium executable are needed for the browser suite. The prebuilt Go WASM is checked in; to reproduce it use Go **1.23.2** with the vendored sources and `npm run build:wasm`. That toolchain is a reproducibility baseline, not a recommendation to ship obsolete dependencies; update and audit before release.

```sh
npm run build
npm test
npm run bench
npm run bench:trust
# after installing Playwright and Chromium in your development environment:
CHROMIUM=/usr/bin/chromium npm run test:browser
# optional reproducibility check of WASM:
npm run build:wasm
npm run build
```

The build is deterministic for the same source, WASM and Node/zlib version. Encrypted containers are intentionally **not deterministic**: salts, nonce prefixes and padding come from the CSPRNG. No secret is included in the repository except explicitly public test passphrases.

### Independent recovery without executing received HTML

In the clean app, select **Recover without executing sender code**, inspect the file, and enter the credentials for each layer. The reader ignores sender code and the embedded application. Recovered files can be selected for new encryption using the trusted copy. The old container is unchanged; choose new credentials and verify the replacement before deleting originals. Browser UI remains unverified end-to-end.

```sh
python3 reference/decrypt.py document.pefex.html recovered --sha256 <trusted-sha256>
```

This path requires Python and the listed crypto dependencies, but it never runs the embedded HTML, JavaScript or WASM. The output directory must be new. Files are written into separate numbered folders; the clean application is written separately, not executed. This is the preferred recovery path for unknown code provenance.

### Optional signatures

Sign or verify complete file bytes in the clean app. Browser signing keys are session-only. For persistent encrypted private keys, use `reference/signature.py`; see [docs/SIGNATURES.md](docs/SIGNATURES.md). A signature is optional and its public key fingerprint must be obtained independently to establish signer trust. No publisher release key has been established.

### Repository guide

- `src/`: format engine, container packer, browser UI, authenticated stage runner, Go WASM bridge.
- `vendor/`: pinned upstream Go crypto sources and runtime, precompiled WASM, licenses.
- `dist/pefex.html`: ready-to-try self-contained application.
- `docs/`: architecture, precise format specification, crypto rationale, threat model, security review, roadmap, handoff.
- `tests/`: Node core/security tests, independent Python tests, real Chromium E2E suite, test fixtures and actual logs.
- `benchmarks/`: runnable end-to-end core benchmark, raw results, interpretation.
- `reference/`: independent recovery implementation.
- `.github/workflows/ci.yml`: proposed automated checks (not executed on GitHub here).

Read [SECURITY.md](SECURITY.md) before use, and [docs/HANDOFF.md](docs/HANDOFF.md) before extending this code. PEFEX is a working project name; full trademark clearance is still outstanding. PEFEX-specific code: MIT; embedded Go components retain their upstream notices.
