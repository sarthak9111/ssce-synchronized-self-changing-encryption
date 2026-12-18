# SSCE — Synchronized Self-Changing Encryption

**Author and creator: Sarthak Sawant**

SSCE is an offline research prototype for synchronized period-based key derivation from a pre-provisioned shared secret. It encrypts files with AES-256-GCM and derives per-envelope wrapping keys with HKDF-SHA-256. The project includes a Tkinter desktop interface and can operate locally after setup.

## Windows app

Download the unsigned Windows desktop build from the [GitHub pre-release](https://github.com/sarthak9111/ssce-synchronized-self-changing-encryption/releases/tag/prototype-2026-12-18). Release assets include SSCE.exe, its SHA-256 checksum, and a complete project bundle with source, tests, evidence, and documentation. Verify the checksum before use. Windows SmartScreen may warn because the executable is unsigned.

## Source and package

Python source modules and tests are available at the repository root. [Download the source package](SSCE_SOURCE_PACKAGE.zip) for the threat model, tests, demo files, and NIST screenshots. The full project bundle is also attached to the pre-release.

## Verification record

The local execution record reports 13 passing tests with Python 3.12.16 and cryptography 51.0.0. A synthetic sample round-trip matched byte-for-byte; wrong-secret and modified-ciphertext attempts were rejected. These are functional checks, not a security proof or an independent audit.

## Online cracker assessment

No external website received an SSCE ciphertext. A generic online cracker cannot meaningfully validate an arbitrary AES-256-GCM envelope. Hashcat is a local password-recovery tool; its documentation covers offline hashes and specific recognized encrypted formats, not arbitrary SSCE ciphertext. Uploading an envelope to an unrelated service would expose it without providing a meaningful security result. See the Hashcat [FAQ](https://hashcat.net/faq/) and [supported modes](https://hashcat.net/hashcat/).

## Security scope

This is a research prototype, not a production security product. The complete application has no independent security audit or formal proof. Time-derived rotation is not forward secrecy. The initial shared secret must be provisioned securely. ML-KEM is not implemented, so there is no post-quantum key-establishment claim. Do not use this as the sole protection for important files. The sources below provide algorithm-level context; they do not prove SSCE is safer than RSA or ECC overall.

## Author and license

See [AUTHOR.md](AUTHOR.md), [CITATION.cff](CITATION.cff), and the [MIT license](LICENSE).

## Primary references

- [NIST FIPS 197: AES](https://csrc.nist.gov/pubs/fips/197/final)
- [NIST Post-Quantum Cryptography FAQ: AES and Grover](https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs)
- [NIST IR 8547: post-quantum transition guidance](https://csrc.nist.gov/pubs/ir/8547/final)
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
