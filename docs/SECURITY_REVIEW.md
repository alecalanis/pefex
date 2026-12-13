# Security review — engineering preview

This is an author-side design/code review, **not an independent audit or penetration-test certification**. The table records the 0.2.0 baseline, with the current status for PFX-16. The addenda cover subsequent changes and 0.2.2 evidence.

| ID | Severity / status | Finding | Action |
|---|---|---|---|
| PFX-01 | Critical trust boundary, inherent | Outer HTML can be changed to capture secrets before any internal check. | Optional trusted external SHA check before opening; exact template inspection; non-executing CLI for unknown code. Never claim self-verification. |
| PFX-02 | Critical trust boundary, inherent | Authenticated embedded stage can contain hostile code; AEAD is not an identity signature. | Clear warning and no automatic execution of original files; use independent recovery for untrusted sender; optional detached signatures, non-executing trusted browser reader; future vetted stage allowlists. |
| PFX-03 | High, open | Self-replication propagates malicious or obsolete versions. | Clean app explicit export, reproducible build, license/SBOM, update/migration workflow; detached signatures supported; signed publisher releases and independently distributed trust roots remain future gates. |
| PFX-04 | High, open | PBKDF2 is not memory-hard; original Argon2id plan not implemented. | 600k–2M bounds, random high-entropy passwords, independent factors. Integrate and benchmark vetted Argon2id before production. |
| PFX-05 | High, open | Vendored x/crypto and Go toolchain are old local snapshots; no current vulnerability scan. | Pin and document exact versions; review upstream advisories, update, re-run vectors and reproduce build before release. |
| PFX-06 | High, open | Real browser behavior and CSP enforcement not tested in this environment. | Run provided offline Playwright suite on normal development machine; add Firefox/Safari/mobile and CSP attack tests. |
| PFX-07 | Medium, mitigated/limited | Shared secret is guessable against easiest accessible layer. | Distinct salts/keys; independent credentials option; no claims of multiplicative security. |
| PFX-08 | Medium, mitigated/limited | Large/hostile input may cause memory exhaustion or decompression abuse. | Limits on files, frames, KDF, layers, scripts; bounded decompression; true streaming I/O and peak-memory benchmarks still needed. |
| PFX-09 | Medium, inherent | JS/WASM secret lifetime and zeroization not reliable. | Best-effort array clearing, no storage APIs; strings, runtime copies and allocator may retain secrets. Close page after use. |
| PFX-10 | Medium, mitigated | Chunk swapping/truncation, header modification, nonce/key reuse. | Fresh random salt/nonce prefix, counter, full-header and chunk AAD, strict sizes; tamper tests pass. No formal composition proof yet. |
| PFX-11 | Medium, mitigated/limited | Archive filenames may induce traversal/spoofing or duplicates. | Reject separators, dot names, control/bidi characters; downloads only; Python creates numbered directories. Python output maps Windows reserved/ADS names to a safe fallback; browser duplicate handling and filename behavior remain unverified. |
| PFX-12 | Medium, accepted | User can bypass expiry and retain plaintext. | Advisory date only; never silently corrupt authenticated data. No obfuscation/anti-debug code. |
| PFX-13 | Low/medium, limited | Padding hides only small changes; compression can leak size for attacker-controlled correlated inputs. | No interactive encryption oracle/network service; optional gzip and padding; document leakage, avoid promises of traffic hiding. |
| PFX-14 | Medium, open | CSP permits Blob scripts and WASM, necessary for authenticated dynamic stages; not a hard offline isolation guarantee. | No external sources or intentional networking; connect/form/frame restrictions; future external sandbox/network verification. |
| PFX-15 | Medium, open | Untrusted public header can choose expensive allowed KDF or malformed inputs. | Strict bounds, canonical JSON, 5-layer limit. More extensive adversarial fuzzing and time/memory limits needed. |
| PFX-16 | Low – preliminary screening completed, formal clearance pending | The screening does not establish trademark clearance. | Complete formal name clearance for the intended jurisdictions before public distribution. |

## Test evidence and release gates

Executed: NIST AES-GCM known-answer, XChaCha output verified against independent system libsodium, authenticated chunk roundtrips for both AEADs, wrong credentials and keyfiles, altered tags/header/chunk order/truncation, fresh salt and nonce, five-layer recovery, gzip/padding, byte-identical application export, exact outer-template check, malformed-frame smoke fuzzing, independent Python cross-decryption, deterministic same-toolchain rebuild. See actual test logs, not just this summary. Browser tests were attempted and blocked by administrative URL policy before application load; not counted as passes. Benchmarks measure Node core and WASM, not browser UI or mobile performance. No independent code review, formal verification, real-device tests or vulnerability scanner results are claimed.

The baseline release gates included resolving PFX-04/05/06, independent review of parsers, AEAD composition and the trust model, browser UI tests, expanded fuzzing, signed release provenance and migration tools. This baseline is suitable for development with synthetic data, not a production security claim.

## 0.2.0 review addendum

- PFX-17 (medium): Detached signature identity is only trusted with an independently authenticated expected key fingerprint. Browser keys are non-extractable and session-only; persistent encrypted-key CLI supports long-lived signers. No deployed publisher trust root or post-quantum signature.
- PFX-18 (medium, partially mitigated): New trusted recovery bypasses all sender executable fields, including authenticated hostile stages; core tests prove data recovery/migration. UI execution remains unverified. Migration does not retain old expiry or metadata policy; fresh configuration is required.
- PFX-08 resource evidence: separate-process lifetime RSS reached 529–548 MiB with 32 MiB inputs; this includes all benchmark operations, not isolated browser peak. Keep size limits; implement genuine bounded streaming before raising limits.
- Current test evidence: 18 Node and 7 Python tests passed, six browser methods blocked by managed local URL policy; see tests/results-0.2.txt and browser-results-0.2.txt. Old logs preserved as historical evidence. Same-toolchain HTML/WASM rebuild matched both digests. No independent audit or dependency vulnerability scan.

## 0.2.1 review addendum

- **PFX-04:** Argon2id is now the default. PBKDF2 compatibility still lacks memory hardness. Known-answer and interop tests pass; mobile performance validation remains open.
- **PFX-05:** The obsolete Go XChaCha runtime was replaced. The new crypto packages have pinned source and artifact hashes, verified provenance with documented limits, and a point-in-time OSV check. This does not establish an audit of exact releases or integration.
- **PFX-06 / PFX-14 / PFX-18:** Desktop offline file flows passed on Chromium, Firefox, and WebKit, including CSP-negative assertions and exact migrated output recovery. No physical mobile validation. CSP is still defense in depth, not isolation from hostile sender code.
- **PFX-08 / PFX-15:** Limits are enforced before KDF invocation, and bounded parser fuzzing was run. A hostile header can still request allowed expensive work. The app is not a streaming implementation and browser peak RSS is unmeasured.
- **Still required:** Independent assessment, physical-device results, owner-controlled release signing and authenticated fingerprint, monitored private disclosure channel and public release clearance. Desktop passes do not establish production suitability.

## 0.2.2 review addendum

This UI release does not change cryptography or format. Quick Encrypt always uses one AES-256-GCM layer with default Argon2id, regardless of Advanced choices. The clean app's Decrypt tab remains data-only. A green checksum match refers to byte equality with the supplied reference, not sender identity or file safety. [Offline browser evidence](../tests/browser-results-0.2.2.txt) covers these boundaries; desktop viewport emulation does not establish physical mobile support or independent review.
