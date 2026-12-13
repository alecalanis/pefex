# Changelog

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
