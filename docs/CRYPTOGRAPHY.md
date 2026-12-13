# Cryptographic engineering notes

## Suite choices and why

AES-256-GCM uses native Web Crypto. It is an AEAD mode with a 128-bit tag. The independent alternative is XChaCha20-Poly1305, from the Go distribution's vendored `golang.org/x/crypto` version `v0.23.1-0.20240603234054-0b431c7de36a`, compiled to WebAssembly using Go 1.23.2. The bridge only marshals byte arrays and calls `NewX`, `Seal` and `Open`. No original AES, ChaCha, Poly1305 or PBKDF2 implementation. The Go snapshot is old; update and review upstream advisories and toolchain dependencies before any production release. The Go standard distribution supplies the source and build runtime used here; this is not a claim that the precise combination has been independently audited.

The package registry was unavailable, so Argon2id and small JavaScript XChaCha dependencies could not be retrieved or verified. Rather than introduce hand-written cryptographic primitives, v1 uses PBKDF2-HMAC-SHA-256 from Web Crypto, with 600,000 iterations default and a 2,000,000 ceiling. This is a material deviation from the original Argon2id design; PBKDF2 lacks memory hardness. High-entropy passwords are more important than simply stacking layers. A random generated 192-bit value is preferable to a predictable human password. An ordinary file used as a keyfile may have little entropy or be public. For separate factor protection, use independent random keyfile material, keep it safe and transfer separately.

For shared passwords, each layer derives a separate key using a new 32-byte salt. This prevents simple key reuse across ciphers. It does not multiply the effective password entropy: an attacker can verify guesses against the outer AEAD. Independent passwords and keyfiles can protect later layers even if an earlier credential is known. A cascade can hedge a cipher/implementation failure under appropriate assumptions, but is not an established quantified security level and shares format, runtime and KDF code. Never market it as "twice AES-256" or guaranteed resistant to unknown cryptanalysis.

Chunk nonces use random per-layer prefix and monotonically increasing counter; AES-GCM prefixes are 64 bits, but independent salts and derived keys reduce inter-layer nonce collision concerns. Every chunk authenticates the exact serialized header and its chunk index. The layer length and sequence are authenticated. All plaintext is held until full layer authentication succeeds. Native `crypto.getRandomValues` is used for salts, nonce prefixes, random credentials and padding. No Math.random. Best-effort zeroing of raw key byte arrays cannot guarantee erasure in JavaScript, WASM or browser memory.

## Quantum threat model

AES-256 and 256-bit ChaCha20 retain substantial theoretical security margin against known generic quantum search, but this is not a proof of absolute quantum safety. Weak passphrases remain weak. SHA-256/SHA-512 are standard hash choices; effective collision/preimage properties depend on threat model. The project currently uses only password/keyfile-based symmetric encryption: its payload confidentiality does not depend on a public-key component to be broken by Shor's algorithm. Optional detached Ed25519 signatures added in 0.2.0 are classical and not quantum-resistant; see SIGNATURES.md. Post-quantum recipient encryption (ML-KEM hybrid) and signatures require separate, vetted implementations and authenticated key distribution. PQ public-key algorithms do not make weak passwords stronger.

## Standards and upstream reference material

- NIST SP 800-38D, GCM: https://csrc.nist.gov/pubs/sp/800/38/d/final
- RFC 8018, PBKDF2: https://www.rfc-editor.org/rfc/rfc8018
- RFC 8439, ChaCha20/Poly1305: https://www.rfc-editor.org/rfc/rfc8439
- XChaCha construction (IETF draft, not an RFC): https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/
- RFC 9106, Argon2 (future work): https://www.rfc-editor.org/rfc/rfc9106
- Web Crypto API: https://www.w3.org/TR/WebCryptoAPI/
- Go x/crypto source: https://go.googlesource.com/crypto/
- NIST FIPS 203, ML-KEM (future work): https://csrc.nist.gov/pubs/fips/203/final

These are design references, not a compliance certificate. Review current standards and dependency advisories before publishing. The repository has no current online vulnerability scan due to the unavailable package network.
