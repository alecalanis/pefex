# Project handoff — PEFEX 0.2.3

## Goal and constraints

PEFEX exchanges files as one self-contained HTML with no recipient installation, backend, account, network or mandatory verifier. Each recursive stage authenticates before its explicit code runs; original files never execute automatically. The complete clean application is encrypted and recoverable by explicit export. A trusted clean copy or Python reader can recover data without executing sender code. A checksum, AEAD tag, or authenticated sender identity is not proof of safe code. Preserve format-1 PBKDF2 recovery, frozen fixtures and offline builds.

## 0.2.3 disclaimer and licenses

- The standalone app and newly generated containers expose offline **Disclaimer** and **License** footer links. The build embeds the [disclaimer](../DISCLAIMER.md), [MIT License](../LICENSE), and vendor notices. The recovery format and cryptography are unchanged; existing files retain their original interface.
- See the [browser results](../tests/browser-results-0.2.3.txt), [core results](../tests/results-0.2.3.txt), and [deterministic rebuild](../tests/reproducibility-0.2.3.txt) for this build.

## 0.2.2 interface

- Default Encrypt tab asks only for files and a password. It uses AES-256-GCM and the existing default Argon2id profile. Advanced settings live in a separate tab and never change quick encryption.
- Decrypt is the data-only reader. Both it and the standalone container show clear results without executing original files. Verify distinguishes a checksum match, mismatch, and calculated-only result; a match is not proof of safety or identity.
- Short expert choices use native radio groups styled as buttons. Tabs work with arrows, Home and End. No runtime network, vendored dependency or format changes. All 30 offline browser checks passed (10 each on Chromium, Firefox, and WebKit), as did 28 Node/Python tests and the 10,000-input parser run. Two offline builds matched the recorded digest. See [0.2.2 desktop evidence](../tests/browser-results-0.2.2.txt) and [core evidence](../tests/results-0.2.2.txt). Narrow desktop viewport checks do not replace physical mobile testing.

## Crypto and compatibility baseline (0.2.1)

- Per-layer Argon2id v1.3 using pinned hash-wasm 4.12.0, default 64 MiB/3 passes/4 lanes, validated limits and no fallback. PBKDF2 is still explicitly selectable and old containers remain readable. The new extension is not readable by old data-only readers. See [the specification](./SPECIFICATION.md).
- Pinned Noble Ciphers 2.5.0 replaces the old Go XChaCha runtime without changing the wire algorithm. See [vendor provenance and notices](../vendor/README.md), the [crypto lock](../vendor/crypto-lock.json) and [SBOM](../SBOM.json). Git baseline 3738ef2 preserves the old build and historical logs.
- Offline local-file E2E: 8/8 each on Chromium 160.0.8195.19, Firefox 162.0 and WebKit 27.2 (Playwright 1.66.0 on Ubuntu 24.04.5). Verified authenticated layer transitions, wrong-password and keyfile retries, mixed KDFs, CSP blocking, download checks, migration re-open and detached signatures. Chromium's process sandbox was enabled. See [browser log](../tests/browser-results-0.2.1.txt). No physical mobile or hosted CI run.
- Core and Python checks cover independent XChaCha and Argon2id known answers, mixed-KDF and legacy recovery, malformed shared inputs, and cross-language detached signatures. A seeded coverage-guided JS parser run supplements the fixed tests. See [core log](../tests/results-0.2.1.txt).
- The build uses checked-in vendor inputs and no network. Run the developer workflow in [README](../README.md) with Node 22.16.0 to reproduce the recorded digest.
- The 32 MiB input cap remains intentional. Node process RSS reached 444–447 MiB on the 32 MiB workloads. Real desktop timings are also recorded; neither measurement establishes mobile support or browser peak memory. See [benchmarks](../benchmarks/README.md).

## GitHub Pages and CI

The [CI definition](../.github/workflows/ci.yml) covers the core and desktop browser matrix. In the first hosted runs, core, Firefox and WebKit passed on the reviewed commit, but Chromium could not find a usable sandbox. The Chromium job now targets Ubuntu 22.04 with sandboxing still enabled; confirm the runner change on the next hosted run. The same application digest and all 10 sandboxed Chromium tests passed locally after the workflow change.

The [Pages workflow](../.github/workflows/pages.yml) builds and verifies the standalone distribution from source. Publishing requires GitHub Pages configured for GitHub Actions and the repository variable `PEFEX_ENABLE_PAGES=true`. The initial Pages deployment succeeded, and the served HTML matched the local build byte for byte. Future preview deployments require successful checks for the same current main commit. The README links to the live app; see the [publishing instructions](../README.md#github-pages-publishing) for future deployments.

## Remaining release gates

These apply to production release or claims of production suitability; the live site is an engineering preview. Independent audit, mobile testing, signing and name clearance are still open.

| Priority | Task | Acceptance criteria |
|---|---|---|
| P0 | Real Android/iOS device tests | Record OS, browser and device model. Open a received HTML file offline, encrypt at default Argon2id cost, recover with both paths, retry credentials, export and reopen the embedded app, verify saved filenames and exact bytes. Measure latency and memory, including large inputs. Desktop WebKit does not establish iOS support. |
| P0 | Independent security/code review | Review credential framing, chunk AAD/nonce allocation, parser and KDF resource bounds, dynamic execution, trust UI, signatures and build provenance. Extend coverage-guided and cross-language fuzzing and publish remediation. The dependency provenance checks and author-side review do not qualify. |
| P1 | Public signing, security contact and support | Owner establishes an offline signing key, independently authenticated fingerprint, rotation and revocation. Sign a manifest over final HTML/SBOM/spec, verify it independently, and document supported devices and a private reporting channel. See [signature procedure](./SIGNATURES.md). Preliminary name screening is complete (PFX-16); formal clearance remains pending before public distribution. |
| P1 | Real streaming and larger files | Prototype bounded Blob slicing, incremental encoding and output with a portable fallback. Never release unauthenticated chunks or code. Add a compatibility spec and real browser peak-memory benchmarks before raising the cap. Chunked AEAD alone is not streaming I/O. |
| P1/P2 | Optional extensions | Persistent browser signer, hybrid PQ and multi-recipient envelopes, age or threshold interoperability, accessibility, localization and cancellation. Design as separate changes with explicit compatibility and tests. No anti-debugging, hidden corruption or enforced offline expiry. |
