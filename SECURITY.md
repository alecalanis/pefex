# Security policy

PEFEX 0.2.3 is a **public engineering preview**, not a production release. It has not been independently audited. Offline end-to-end tests passed in desktop Chromium, Firefox, and WebKit; physical mobile devices are untested. Do not use it to protect irreplaceable or highly sensitive data. Test with disposable data and maintain backups.

## Trust rules

- A received HTML file is an executable program from the sender. A trusted identity does not prove that the sender's encryptor or machine is uncompromised.
- Verify the full-file checksum with an independently obtained trusted tool before opening HTML when practical. Obtain the checksum authentically and separately. Matching bytes prove only that they match the reference, not sender identity or absence of malware. Verification is optional. The recommended recipient flow is non-executing recovery in the **Decrypt** tab of an independently trusted copy or in the reference CLI. Directly opening an attachment is a fallback only for trusted provenance. Optional Ed25519 signatures authenticate exact bytes only against an independently trusted key fingerprint; no guarantee of code safety.
- The verifier's exact outer-template recognition does not verify any encrypted inner code. The built-in CSP is defense in depth against mistakes in honest code; a malicious sender can replace it or use permitted browser capabilities. Running offline reduces immediate network exposure but is not a security sandbox and cannot guarantee no persistence/exfiltration later.
- Never open received app copies for future encryption unless you trust their provenance. The clean copy is not automatically executed. A compromised encryptor may generate valid ciphertext and matching checksums while leaking data or weakening security.
- Use high-entropy unique passphrases; share independent secret factors separately. No password recovery mechanism exists. Multiple layers using one weak password are still weak.
- No enforceable offline expiry; no deliberate silent corruption, anti-debugging, or destructive behavior. Authenticated original data is always recovered unchanged. Obfuscation is not implemented.

## Reporting

No public project issue tracker or security contact has been established. Do not publish working exploit details against deployed systems without coordinated disclosure. When preparing a public repository, create a monitored private vulnerability-reporting channel and policy before releasing binaries. Report affected version, digest, reproducible steps with synthetic data, impact and environment; never attach private secrets.

## Known limitations and remediation

See [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/HANDOFF.md](docs/HANDOFF.md). Remaining release gates include physical-device validation, independent code and cryptographic review, and independently authenticated release signatures. Desktop checks, bounds testing, and migration regression tests do not replace those gates.
