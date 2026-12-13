# Roadmap and release gates

## 0.1.0 — initial engineering preview

Implemented: deterministic self-contained clean app and recursive encrypted wrapper, AES-GCM and XChaCha, PBKDF2, 1–5 layers, shared/independent credentials, optional keyfiles, archive gzip and padding, advisory expiration, SHA-256/SHA-512 verification, exact known outer template recognition, independently recoverable format, embedded clean application, code-only distribution with no runtime network dependencies, tests and core benchmarks. Not audited. Browser E2E blocked in the authoring environment.

## 0.2.0 — trusted recovery and signatures

Implemented optional detached Ed25519 signatures (session-only browser keys and persistent encrypted-key CLI), trusted browser recovery ignoring all sender scripts, migration, targeted parser hardening, legacy fixture tests and extended benchmarks. 25 core/reference tests passed; six real browser tests blocked before page load. Format remains 1. See HANDOFF.md for prioritized acceptance criteria.

## 0.2.1 — desktop-validated engineering preview

Added default Argon2id with bounded parameters, pinned Noble Ciphers, desktop Chromium/Firefox/WebKit local-file end-to-end passes, CI definition, and coverage-guided parser tests. Original format-1 PBKDF2 recovery remains supported. Physical mobile measurements, a hosted CI run and an independent audit are outstanding. See the [handoff](./HANDOFF.md) for precise gates.

## 0.2.2 — simpler desktop workflows

Default Encrypt with only files and password, separate Advanced settings, keyboard-accessible tabs and segmented options, and clear decrypt/verify outcomes. No format or cryptography changes. All 30 offline desktop browser checks passed; see the [current handoff](./HANDOFF.md) for what remains before release.

## 0.3 — compatibility and code provenance

- True streaming-to-disk/chunked reading where portable APIs allow; stable archive framing and memory benchmarks. Keep a portable fallback and document maximum sizes. Do not equate chunked AEAD with streaming I/O.
- Detached signatures are implemented; add signed release manifest and independently distributed publisher trust roots. Extend verifier to support known builds and signed releases. Signatures do not prove an endpoint is uncompromised.
- Re-encryption and reopening passed offline desktop browser tests. Validate on physical mobile devices and keep known-good originals until migration is verified. Cannot retroactively secure intercepted old copies.
- Evaluate standardized `age` integration as an alternative suite with its own parameters, not a claim that v1 payload is age-compatible. Consider replacing redundant stage source with independently validated stage templates while retaining code-in-container portability.
- Optional interoperable public-key recipients and hybrid ML-KEM key encapsulation with established libraries and documented key authentication. Do not use unaudited public-key composition. Multiple recipients/secret sharing are separately reviewed extensions.
- Obfuscation request recorded but not implemented. Ordinary release minification may be useful for size. Do not add anti-debugging tricks or hidden data corruption; these do not provide cryptographic security and reduce inspectability. Expiration stays advisory for offline documents. If actual time-limited access is needed, it is a separate architecture with a trusted external key-release service and loses offline autonomy.

## 1.0 — stable audited format

Independent security and crypto audit, current dependency and SBOM review, reproducible signed release, complete cross-browser compatibility matrix, long-term test vectors, accessibility review, clear security contact and vulnerability policy, trademark similarity clearance in target jurisdictions. Do not advertise a "high security" guarantee without evidence. Version format independently from app release; publish stable spec and recovery CLI.
