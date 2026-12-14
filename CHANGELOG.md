# Changelog

## 0.2.3 — offline disclaimer and license

- Add footer links to a plain-language disclaimer and the full license notices in the standalone app and newly generated containers. They work offline.
- Clarify the suggested first use and trusted-copy decryption in the README. No crypto or format changes.

## 0.2.2 — simpler desktop workflows

- Open to file, password, and Encrypt. Put expert options, Decrypt, Verify, Signatures, and App export in separate keyboard-accessible tabs.
- Use radio-button segments for short choices and clear outcomes for decryption and checksum verification. A matching checksum is not proof of safe code or sender identity.
- Preserve the format and crypto defaults. Advanced options do not affect quick encryption.

## 0.2.1 — engineering preview

- Add a bounded Argon2id v1.3 KDF profile with offline embedded WASM; preserve format-1 PBKDF2 recovery and allow explicit PBKDF2 output for older readers.
- Replace the old Go XChaCha runtime with pinned Noble Ciphers; refresh provenance, licenses, SBOM, and distribution digest.
- Add a desktop browser CI matrix, real file-based regression tests, coverage-guided parser exercise, and independent Python mixed-KDF recovery.
- Independent audit, physical mobile compatibility and public signing are not complete.

## 0.2.0 — trusted recovery and signatures

- Added optional Ed25519 detached signing/verification, with authenticated fingerprint distinction and independent encrypted-key Python CLI.
- Added data-only recovery and migration from independently trusted HTML without executing any sender stage or app. Direct workflow and format 1 remain unchanged.
- Added canonical base64/date/header checks, targeted parser tests, safer reference filename output and reveal/clear credential controls.
- 25 passing core/reference tests, six real browser tests blocked by administrative policy; refreshed performance and process RSS benchmarks, reproducible build verified.
- Argon2id, dependency update, PQ recipients, true streaming, publisher trust roots and independent audit still open. Expiry remains advisory; no anti-debugging or hidden corruption.

## 0.1.0 — initial engineering preview

- Implemented static HTML generation, layered AEAD, encrypted app replication, independent verifier, archive metadata, keyfile and passphrase support, compression/padding, advisory expiry.
- Added non-executing Python recovery, core/security test vectors, browser E2E suite, benchmarks, deterministic build, licenses/SBOM and design documentation.
- PBKDF2 fallback and Go WASM used due to unavailable dependency downloads. Browser execution blocked by environment policy; no independent audit or production readiness claimed.
