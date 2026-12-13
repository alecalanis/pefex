# Threat model

Assets: original contents and names, confidential metadata, passphrases/keyfiles, crypto keys, and the integrity/provenance of embedded applications. Public metadata: outer HTML filename and size, outer layer header, public KDF and nonce/salt, chosen number of layers. Padding is coarse and not traffic-analysis protection. HTML wrapper and outer code are public. No account or infrastructure exists to revoke a file or recover a password.

| Adversary / condition | Expected protection | Residual risk |
|---|---|---|
| Passive interception or stolen container | AEAD and secret KDF material; independent nested keys | Offline guessing; weak passwords/keyfiles; future crypto breaks |
| Modification of ciphertext or layer header | AEAD header/index binding, size and sequence checks | Attackers with credentials can create new authenticated data |
| Modification of unencrypted HTML | Optional independently authenticated full-file digest; exact-template inspection | Opening before verification gives attacker code execution in browser context |
| Malicious authenticated sender / compromised encryptor | Non-executing trusted browser recovery or independent CLI avoids sender code | Direct workflow trusts sender's code; digest alone does not help |
| Compromised hosted build or supply chain | Reproducible local build, pinned assets, optional trusted verifier | Detached Ed25519 supported, no signed releases/trust root yet; compromised compiler or trusted reference remains a risk |
| Algorithm-specific cryptanalytic failure | Diversity in High/custom layers | Shared KDF/runtime and credential risks; no quantified cascade proof |
| Guessing shared credentials | High-entropy passphrase, Argon2id by default, optional extra secret | PBKDF2 compatibility mode is not memory-hard; exposed layers still allow offline guessing |
| Guessing independent credentials | Later layers remain separately protected | Correlated passwords and stolen devices defeat independence |
| Malicious HTML/JS/PDF in original files | Original bytes only offered as download, no automatic preview | User can later open dangerous file; OS filename rules differ |
| Malicious authenticated inner code | Explicit code field, full-layer authentication, optional trusted reference extraction | Code is still arbitrary sender-controlled script; can access input secret and page APIs |
| Browser exploitation, extension, OS malware | Ordinary browser sandbox against some system access | No protection against privileged endpoint compromise, screen capture, memory scraping |
| Resource exhaustion | Input limits, KDF bounds, frame/length limits, bounded decompression | Whole-buffer RAM amplification; hostile runtime code can ignore limits |
| Local time alteration or recipient retaining plaintext | None, expiry informational | Fully offline recipient has code, ciphertext and credentials; revocation impossible |

## Security goals vs non-goals

Confidentiality and authenticity of each AEAD layer against an attacker without credentials; portable recovery; optional full-file integrity verification; bounded parsing; no deliberate network transfer or silent data corruption. Non-goals: DRM, remote revocation, executable malware detection, anonymous sender proof, traffic hiding, forward secrecy after secret compromise, password recovery, protection from malicious browser/OS. Not an audited high-security format until evidence supports that claim.
