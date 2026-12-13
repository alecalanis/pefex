# Testing

## Current 0.2.1 workflow

Run `npm run build && npm test` with Node 22+, Python 3.10+, cryptography, argon2-cffi and system libsodium. The Node suite generates synthetic fixtures used by direct Python tests. Run `npm run test:fuzz -- 10000` for the seeded, coverage-guided V8 parser exercise; it does not execute sender bytes or replace independent fuzzing. Shared malformed Argon2id headers are exercised in both readers. Argon2id known answers cover the PHC C reference test suite and an independent Python derivation at the default costs.

Install Playwright 1.66.0 and set `PEFEX_BROWSER` to chromium, firefox, or webkit before each `npm run test:browser`. Tests use offline contexts and local-file navigation with normal browser security controls. The desktop [browser log](./browser-results-0.2.1.txt), [core log](./results-0.2.1.txt), and [deterministic rebuild log](./reproducibility-0.2.1.txt) record observed results. Physical mobile testing is unperformed.

## Historical 0.1.0 and 0.2.0 evidence

- `node --test tests/test_core.mjs`: 9 top-level tests, each includes several assertions. Real native AES Web Crypto and real embedded Go WASM XChaCha. Node preloads the Go JS runtime but exercises compressed WASM initialization through core. No browser DOM execution. Tests check cryptographic known answers, malformed inputs, chunk/tamper rejection, app generation/recovery, independent template verification and script syntax. The 500 malformed-input loop is smoke fuzzing, not a comprehensive coverage-guided fuzzer.
- `python3 tests/test_reference.py`: three independent cross-implementation tests, including one five-layer fixture, exact restored application and wrong passphrase. Python cryptography uses native backend AES, XChaCha uses system libsodium. It never evaluates embedded code.
- `python3 tests/test_browser.py`: real local HTML with Chromium (set `CHROMIUM` path). Offline contexts, downloads, keyfiles, wrong passwords, app export and re-opening, two modes of credentials, outer XChaCha and tampered data. Test checks no HTTP(S)/WebSocket requests are observed and no page errors occur after actual execution. Attempted in the build environment but failed at `Page.goto` for each case due to managed URL policy, **not passed**. See `browser-results.txt`. Run on a normal development machine.
- `tests/reproducibility.txt`: exact matching digest after rebuilding both WASM and HTML with the pinned toolchain.

Fixtures (`fixtures/*.pefex.html`) are synthetic and use public passphrases: `correct horse battery staple` for odd/only layers, `another separate passphrase` for even layers. Do not reuse these secrets. Regenerated randomly by the core tests. `vectors.json` contains a public synthetic XChaCha known answer generated independently from system libsodium, zero key and nonce exclusively for testing.

## 0.2.0 evidence

`npm test` now runs 18 Node tests (`test_core.mjs`, `test_trust.mjs`) and 7 Python tests (`test_reference.py`, `test_signature.py`). See `results-0.2.txt`. Legacy fixtures under `fixtures/legacy/` are frozen 0.1.0 output and clean app. New tests include exact signature bytes and trust-state semantics, both directions of Python/JS verification, authenticated hostile stage ignored by safe reader, migration, targeted malformed PFX1/PFN1/PFA1, filename safety and strict signature JSON. Browser suite now has 6 tests; `browser-results-0.2.txt` records 6 errors before app load, no passes. Run on a normal machine with `PEFEX_BROWSER=chromium|firefox|webkit` and optionally `CHROMIUM=/path/to/chromium`; install the selected engines first. Actual Firefox/WebKit/mobile tests not completed. `reproducibility-0.2.txt` records matching WASM and HTML SHA-256 after rebuild.
