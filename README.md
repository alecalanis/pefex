# PEFEX — Portable Encrypted File Exchange

**TL;DR:** [Open PEFEX][pefex-app] in your browser, select files, enter a password, and click **Encrypt**. No account or installation needed. To use it offline, open **App → Download PEFEX** and save the standalone HTML.

[pefex-app]: #online-preview

**Version 0.2.2 / format 1 — engineering preview, not production-approved.** Offline desktop end-to-end tests passed on Chromium, Firefox, and WebKit. Physical mobile compatibility and an independent security audit are still outstanding. Keep originals and credentials; test with disposable data.

## Online preview

The GitHub Pages preview is not published yet. [Build and open the standalone app locally](#quick-start) to try it now.

## Quick start

1. Run `npm run build` to generate `dist/pefex.html` locally and open it in a current desktop browser. Static HTTPS hosting is also possible; never trust a hosted copy simply because it is hosted. Prefer a verified local copy.
2. On **Encrypt**, select one or more files (up to 32 MiB total), set a strong password, and click **Encrypt**. For a generated password, custom filename, extra layers, or a keyfile, use **Advanced**. Advanced settings do not change the quick Encrypt defaults.
3. Download the encrypted `.pefex.html` file. The application calculates the SHA-256 and SHA-512 hashes over the **entire final HTML file**, not just the ciphertext. Expand **Checksums for independent verification** to download them separately. The wrapper filename is public and a single-file download may reuse the original basename. If the name is sensitive, use a neutral name in **Advanced** or rename the downloaded wrapper.
4. Send the HTML as a file, and transmit the checksum and credentials via an authenticated independent channel. If mail software blocks active HTML attachments, use an approved file-transfer channel; do not bypass organizational security controls.
5. The recipient can check the file in the **Verify** tab of a previously trusted PEFEX copy, `sha256sum`, or another independent hashing tool. The verifier also recognizes the exact outer HTML template of its own release. These checks are optional; unknown senders' HTML should not be executed.
6. For unknown code provenance, use the **Decrypt** tab in a separately trusted clean copy, or the Python recovery CLI. Otherwise open the received file, enter credentials, and download the recovered files. Each inner stage is authenticated before its explicit application component runs. Original files are offered only as downloads. A clean PEFEX application can be exported after the final layer; open that copy to encrypt or verify future files.

## What is implemented

| Feature | Release 0.2.2 |
|---|---|
| Single self-contained HTML app, no runtime network | Implemented; desktop E2E passed |
| Multi-file archive, encrypted names, optional gzip and padding | Implemented and core-tested |
| 1–5 nested AEAD layers | Implemented and core-tested |
| AES-256-GCM | Native Web Crypto |
| XChaCha20-Poly1305 | Vendored Noble Ciphers |
| KDF | Argon2id v1.3 by default (64 MiB/3 passes/4 lanes); PBKDF2-SHA256 compatibility |
| Common/independent passphrases and optional keyfiles | Implemented |
| Random passphrase generation | 192 bits from browser CSPRNG |
| Optional SHA-256/SHA-512 verifier and outer-template inspection | Implemented; desktop E2E passed |
| Self-replication | Embedded clean app, byte-identical recovery tested |
| Advisory expiration | Warning, no silent data corruption, no offline enforcement claim |
| Independent non-executing recovery CLI | Implemented and cross-tested |
| Chunked authentication | 1 MiB chunks; not streaming-to-disk (whole-file memory cap) |
| Trusted data-only browser recovery and migration | Implemented; desktop E2E passed |
| Optional Ed25519 detached signatures | Native browser session signer + persistent encrypted-key Python CLI; cross-tested |
| age and PQ recipient encryption | Roadmap, not implemented |

## Developer workflow

No npm install or network access is needed for the HTML build. Use Node.js 22+ (22.16.0 for the recorded digest). Python 3.10+, `cryptography`, `argon2-cffi` and system libsodium are needed for reference tests. For browser tests, install Playwright 1.66.0 and its three engines with their host dependencies.

```sh
npm run build
(cd dist && sha256sum --check SHA256SUMS)
npm test
npm run test:fuzz -- 10000
PEFEX_BROWSER=chromium npm run test:browser
PEFEX_BROWSER=firefox npm run test:browser
PEFEX_BROWSER=webkit npm run test:browser
npm run bench
npm run bench:trust
```

The build is deterministic from the same source and vendored components. Encrypted containers are intentionally **not deterministic**: salts, nonce prefixes and padding come from the CSPRNG. No secret is included in the repository except explicitly public test passphrases.

### GitHub Pages publishing

The [Publish PEFEX to GitHub Pages workflow](.github/workflows/pages.yml) builds the standalone app, checks the recorded SHA-256, and deploys only the app and its checksum. It can publish from `main` after Pages is configured and explicitly enabled. No app build is committed to Git. Keep publishing disabled while the [public release gates](docs/HANDOFF.md#remaining-release-gates) are outstanding.

1. In the GitHub repository, choose **Settings → Pages → Build and deployment → Source → GitHub Actions**. See [GitHub's Pages setup guide](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site).
2. Under **Settings → Secrets and variables → Actions → Variables**, set the repository variable `PEFEX_ENABLE_PAGES` to `true`. Run the Pages workflow from `main` or push to `main`.
3. Open the deployed `pefex.html` at the Pages URL reported by the workflow. Check that the **App** tab downloads an offline copy and that the served bytes match the recorded SHA-256. Then replace the `[pefex-app]` link target at the top of this README with the confirmed HTTPS app URL and remove the unpublished notice.

Only enter credentials into a copy you trust. A checksum served alongside the app checks the bytes against that reference; it does not independently authenticate the publisher.

### Independent recovery without executing received HTML

In the clean app, open **Decrypt**, select the encrypted file, and enter the credentials for each layer. The reader ignores sender code and the embedded application. Choose **Encrypt these files again** to load the recovered files into the quick **Encrypt** tab. The old container is unchanged; choose new credentials and verify the replacement before deleting originals.

```sh
python3 reference/decrypt.py document.pefex.html recovered --sha256 <trusted-sha256>
```

This path requires Python and the listed crypto dependencies, but it never runs the embedded HTML, JavaScript or WASM. The output directory must be new. Files are written into separate numbered folders; the clean application is written separately, not executed. This is the preferred recovery path for unknown code provenance.

### Optional signatures

Sign or verify complete file bytes in the clean app. Browser signing keys are session-only. For persistent encrypted private keys, use `reference/signature.py`; see [docs/SIGNATURES.md](docs/SIGNATURES.md). A signature is optional and its public key fingerprint must be obtained independently to establish signer trust. No publisher release key has been established.

### Repository guide

- `src/`: format engine, container packer, browser UI, authenticated stage runner.
- `vendor/`: pinned browser crypto sources/bundles, integrity metadata, and licenses.
- `dist/pefex.html`: self-contained application generated by the build.
- `docs/`: architecture, precise format specification, crypto rationale, threat model, security review, roadmap, handoff.
- `tests/`: Node core/security tests, independent Python tests, real Chromium, Firefox and WebKit E2E suite, test fixtures and actual logs.
- `benchmarks/`: runnable end-to-end core benchmark, raw results, interpretation.
- `reference/`: independent recovery implementation.
- `.github/workflows/ci.yml`: proposed automated checks (not executed on GitHub here).

Read [SECURITY.md](SECURITY.md) before use, and [docs/HANDOFF.md](docs/HANDOFF.md) before extending this code. PEFEX is a working project name. Preliminary screening is complete; [formal trademark clearance remains pending](docs/SECURITY_REVIEW.md). PEFEX-specific code: MIT; embedded dependencies retain their upstream notices.
