# Roadmap and release gates

## 0.1.0 — initial engineering preview

Implemented: deterministic self-contained clean app and recursive encrypted wrapper, AES-GCM and XChaCha, PBKDF2, 1–5 layers, shared/independent credentials, optional keyfiles, archive gzip and padding, advisory expiration, SHA-256/SHA-512 verification, exact known outer template recognition, independently recoverable format, embedded clean application, code-only distribution with no runtime network dependencies, tests and core benchmarks. Not audited. Browser E2E blocked in the authoring environment.

## 0.2.0 — current engineering preview

Implemented optional detached Ed25519 signatures (session-only browser keys and persistent encrypted-key CLI), trusted browser recovery ignoring all sender scripts, migration, targeted parser hardening, legacy fixture tests and extended benchmarks. 25 core/reference tests passed; six real browser tests blocked before page load. Format remains 1. See HANDOFF.md for prioritized acceptance criteria.

## Next — browser validation and dependency security

1. Run provided Chromium E2E on a normal local machine (file URLs and offline), fix any issues. Add Firefox, WebKit and physical Android/iOS tests; test file attachment open/download behavior without bypassing security controls. Verify CSP and actual requests, inner-stage WASM initialization, multi-password retry, keyfile handling and large data behavior.
2. Replace the old Go snapshot with a reviewed current release or a small vetted, pinned JS/WASM AEAD. Obtain and embed a reviewed Argon2id library (e.g. pinned hash-wasm release) offline with provenance, licenses and SHA digest; do not introduce custom primitives. Specify `kdf`, per-layer memory/time/parallelism parameters, strict bounds, independent known-answer vectors, and migration. Existing v1 PBKDF2 containers must remain readable. Default to high-entropy generated secrets even with memory-hard KDF.
3. Harden parsers and error handling. Fuzz binary frames, JSON duplicates, unexpected metadata, stage transitions, gzip bombs, boundary sizes, Unicode names and resource constraints. Add property tests and an independent external review of chunk-AEAD construction. Review actual browser CSP and local file origin policies.
4. Improve UX: explicit generated-passphrase copy/save and reveal toggle, confirmation for keyfile/mode changes, progress/cancellation, device-appropriate KDF guidance, accessibility, localization. Preserve optional verifier. Validate the implemented trusted browser recovery and migration mode in actual browsers.

## 0.3 — compatibility and code provenance

- True streaming-to-disk/chunked reading where portable APIs allow; stable archive framing and memory benchmarks. Keep a portable fallback and document maximum sizes. Do not equate chunked AEAD with streaming I/O.
- Detached signatures are implemented; add signed release manifest and independently distributed publisher trust roots. Extend verifier to support known builds and signed releases. Signatures do not prove an endpoint is uncompromised.
- Re-encryption workflow implemented in trusted browser reader; validate on real browsers and keep known-good originals until verified. Cannot retroactively secure intercepted old copies.
- Evaluate standardized `age` integration as an alternative suite with its own parameters, not a claim that v1 payload is age-compatible. Consider replacing redundant stage source with independently validated stage templates while retaining code-in-container portability.
- Optional interoperable public-key recipients and hybrid ML-KEM key encapsulation with established libraries and documented key authentication. Do not use unaudited public-key composition. Multiple recipients/secret sharing are separately reviewed extensions.
- Obfuscation request recorded but not implemented. Ordinary release minification may be useful for size. Do not add anti-debugging tricks or hidden data corruption; these do not provide cryptographic security and reduce inspectability. Expiration stays advisory for offline documents. If actual time-limited access is needed, it is a separate architecture with a trusted external key-release service and loses offline autonomy.

## 1.0 — stable audited format

Independent security and crypto audit, current dependency and SBOM review, reproducible signed release, complete cross-browser compatibility matrix, long-term test vectors, accessibility review, clear security contact and vulnerability policy, trademark similarity clearance in target jurisdictions. Do not advertise a "high security" guarantee without evidence. Version format independently from app release; publish stable spec and recovery CLI.
