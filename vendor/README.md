# Vendored browser cryptography

The build is offline. It embeds the two pinned bundles below and checks their
SHA-256 digests against [crypto-lock.json](./crypto-lock.json). Node and esbuild
are development tools, not recipient dependencies. No upstream package manager
or remote loader runs when opening the HTML.

| Component | Origin and contents | License |
| --- | --- | --- |
| hash-wasm 4.12.0 | Unmodified `dist/argon2.umd.min.js` from the official npm release; contains Argon2 and its BLAKE2b WASM dependency. Source: [v4.12.0](https://github.com/Daninet/hash-wasm/tree/v4.12.0). | [MIT](./hash-wasm/LICENSE), [Go crypto BSD-3-Clause](./hash-wasm/GO-CRYPTO-LICENSE) and [patent notice](./hash-wasm/GO-CRYPTO-PATENTS) for the Argon2 implementation lineage, [CC0 1.0 option](./hash-wasm/BLAKE2B-NOTICE) for the BLAKE2b reference implementation. |
| @noble/ciphers 2.5.0 | Four unmodified npm modules (`chacha.js`, `_arx.js`, `_poly1305.js`, `utils.js`) and a small PEFEX adapter compiled into a standalone browser script. Source: [2.5.0](https://github.com/paulmillr/noble-ciphers/tree/2.5.0). | [MIT](./noble-ciphers/LICENSE). |

## Verification and reproduction

The pinned npm archives' SHA-512 SRI and registry signatures were checked against
registry metadata. The hash-wasm archive's `gitHead` matched the upstream tag;
its registry signature verifies mathematically but the registry key is now
expired, so npm's current-time signature check rejects it. For noble-ciphers,
`npm audit signatures` (npm 11.6.2) verified both the registry signature and
the provenance attestation. Its stated artifact digest and source revision
matched the archive and GitHub's verified tag. These checks are not independent
review of the shipped implementations. OSV returned no entries for the exact
versions on 2026-12-13; this is a point-in-time database check, not a vulnerability
guarantee.

To reproduce the noble-ciphers bundle, use esbuild 0.25.12 from the repository
root with the checked-in modules and adapter:

```sh
esbuild vendor/noble-ciphers/pefex-entry.js --bundle --platform=browser \
  --target=es2020 --format=iife --legal-comments=none \
  --outfile=vendor/noble-ciphers/pefex-xchacha.js
```

The hash-wasm bundle is pinned as the published NPM bytes (not recompiled from
C here). To recover the exact vendor copy, verify the archive using the lock
metadata, then extract `package/dist/argon2.umd.min.js`. `npm run build` embeds
the vendored code and its notices. The old Go XChaCha bridge is retained in the
0.2.0 Git baseline, not in this build's runtime.

## Cryptographic limits

Noble's XChaCha20-Poly1305 API preserves the old wire algorithm. The maintainers
report independent review of noble-ciphers **v1.0.0**, not independent review of
the exact v2.5.0 bundle or of PEFEX integration. JS execution cannot guarantee
constant-time behavior or precise secret lifetime. The library clears its own
AEAD scratch buffers; PEFEX clears the mutable material it owns. Hash-wasm
creates a fresh WASM Argon2 allocation for each call and does not expose a
memory wipe. Its API takes a lane count but computes lanes without browser
threads; the browser can pause during the derivation. It has no Argon2 associated
data option. Validation of PEFEX's no-associated-data profile uses the
independent native implementation and the [PHC reference fixtures](https://github.com/P-H-C/phc-winner-argon2/blob/20190702/src/test.c)
rather than the RFC 9106 example with nonempty Argon2 associated data.
