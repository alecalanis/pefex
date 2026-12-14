# PEFEX — Portable Encrypted File Exchange

**TL;DR:** [Open PEFEX][pefex-app] to encrypt and share files as a single HTML file that can be decrypted offline, with no account or installation needed.

If you're new to PEFEX, try a round trip with a file you can replace: encrypt it, then use **Decrypt** to recover it. The [disclaimer](DISCLAIMER.md) and [security notes](SECURITY.md) explain what this public preview protects, how to handle received files, and what hasn't been tested yet.

[pefex-app]: https://alecalanis.github.io/pefex/pefex.html

## Quick start

1. [Open PEFEX][pefex-app] in a desktop browser. For offline use, select **App → Download PEFEX** and open the saved HTML. To build your own copy, run `npm run build` and open `dist/pefex.html`.
2. On **Encrypt**, select one or more files (up to 32 MiB total), set a strong password, and click **Encrypt**. For a generated password, custom filename, extra layers, or a keyfile, use **Advanced**. Advanced settings do not change the quick Encrypt defaults.
3. Click **Download encrypted file** to save the `.pefex.html` file. For optional verification, expand **Checksums for independent verification** to save hashes of the entire HTML file. The wrapper filename is public and may reuse the original basename. If the name is sensitive, choose a neutral name in **Advanced** or rename the downloaded file.
4. Share the encrypted HTML as a file. Send the password, keyfile if used, and any checksum separately via a channel you and the recipient trust. Keep your original and password somewhere safe: there is no password reset.
5. To receive a file, select **Decrypt** in a PEFEX copy you already trust, choose the received file, and enter the password. This reads the attachment as data without running its code. If you got a checksum separately through a trusted channel, you can compare it in **Verify**. A match confirms the file matches that checksum, not who sent it or whether its code is safe.
6. If you trust the sender and how the file was made, you can also open the received HTML directly to decrypt it. An app exported from that file is still sender-supplied code; for future encryption or verification, use a copy you obtained independently.

## What is implemented

PEFEX 0.2.3 is a public engineering preview using format 1. The [desktop browser test results](tests/browser-results-0.2.3.txt) cover Chromium, Firefox, and WebKit. Independent audit and physical mobile validation remain open.

| Feature | Release 0.2.3 |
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

The [Publish PEFEX to GitHub Pages workflow](.github/workflows/pages.yml) builds the standalone app, checks the recorded SHA-256, and deploys only the app and its checksum. It publishes the current `main` commit only after the PEFEX checks for that commit pass and Pages is explicitly enabled. No app build is committed to Git. Publishing the preview does not satisfy the [production release gates](docs/HANDOFF.md#remaining-release-gates).

1. In the GitHub repository, choose **Settings → Pages → Build and deployment → Source → GitHub Actions**. See [GitHub's Pages setup guide](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site).
2. Under **Settings → Secrets and variables → Actions → Variables**, set the repository variable `PEFEX_ENABLE_PAGES` to `true`. Push to `main` to trigger the checks; a successful run then triggers Pages.
3. Open the deployed `pefex.html` at the Pages URL reported by the workflow. Check that the **App** tab downloads an offline copy and that the served bytes match the recorded SHA-256. If the site moves, update the `[pefex-app]` link target at the top of this README to the new HTTPS app URL.

Only enter credentials into a copy you trust. A checksum served alongside the app checks the bytes against that reference; it does not independently authenticate the publisher.

### Independent recovery without executing received HTML

In the clean app, open **Decrypt**, select the encrypted file, and enter the credentials for each layer. The reader ignores sender code and the embedded application. Choose **Encrypt these files again** to load the recovered files into the quick **Encrypt** tab. The old container is unchanged; choose new credentials and verify the replacement before deleting originals.

```sh
python3 reference/decrypt.py document.pefex.html recovered --sha256 <trusted-sha256>
```

This path requires Python and the listed crypto dependencies, but it never runs the embedded HTML, JavaScript or WASM. The output directory must be new. Files are written into separate numbered folders; the clean application is written separately, not executed. This is the preferred recovery path for unknown code provenance.

### Optional signatures

Use **Signatures** in the clean app to sign or verify the complete file bytes. Browser signing keys are session-only. For persistent encrypted private keys, use `reference/signature.py`; see the [signature guide](docs/SIGNATURES.md). A signature is optional and its public key fingerprint must be obtained independently to establish signer trust. No publisher release key has been established.

### Repository guide

- `src/`: format engine, container packer, browser UI, authenticated stage runner.
- `vendor/`: pinned browser crypto sources/bundles, integrity metadata, and licenses.
- `dist/pefex.html`: self-contained application generated by the build.
- `docs/`: architecture, precise format specification, crypto rationale, threat model, security review, roadmap, handoff.
- `tests/`: Node core/security tests, independent Python tests, real Chromium, Firefox and WebKit E2E suite, test fixtures and actual logs.
- `benchmarks/`: runnable end-to-end core benchmark, raw results, interpretation.
- `reference/`: independent recovery implementation.
- `.github/workflows/ci.yml`: core and desktop browser checks; Pages requires a successful run for the same commit.

See the [project handoff](docs/HANDOFF.md) before extending the code. PEFEX is a working project name. Preliminary screening is complete; [formal trademark clearance remains pending](docs/SECURITY_REVIEW.md). PEFEX-specific code is available under the [MIT License](LICENSE); embedded dependencies retain their upstream notices.
