# SSCE — Synchronized Self-Changing Encryption

**Author and creator: Sarthak Sawant**

SSCE is an offline research prototype for deterministic, period-based key derivation from a pre-provisioned shared secret. It encrypts files with AES-256-GCM and derives per-envelope wrapping keys with HKDF-SHA-256. The project includes a Tkinter desktop interface and can operate locally after setup.

## Source and package

The Python source modules and tests are available at the repository root. [Download the complete source package](SSCE_SOURCE_PACKAGE.zip) for documentation, threat model, tests, demo files, and NIST source screenshots.

A prebuilt Windows `.exe` is not included in this web upload because GitHub's browser upload stalled on the 15 MB binary. Build it from source using `build_windows.ps1` and `requirements-build.txt`.

## Verification record

The project test record reports 13 passing tests under Python 3.12.16 with `cryptography` 51.0.0. A synthetic sample round-trip passed; wrong-secret and tampered-ciphertext attempts were rejected. See `EXECUTION_STATUS.md` in the source package for details.

## Security scope

This is a research prototype, **not a production security product**. The complete application has not received an independent security audit or formal proof. Time-derived rotation is not forward secrecy. The initial shared secret must be provisioned securely. ML-KEM is not implemented, so there is no post-quantum key-establishment claim. Review the threat model and limitations in the source package before use.

## Author and license

See [AUTHOR.md](AUTHOR.md), [CITATION.cff](CITATION.cff), and [MIT License](LICENSE).

## Primary references

- [NIST FIPS 197: AES](https://csrc.nist.gov/pubs/fips/197/final)
- [NIST Post-Quantum Cryptography FAQ: AES and Grover](https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs)
- [NIST IR 8547: Post-quantum transition guidance](https://csrc.nist.gov/pubs/ir/8547/final)
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)

These references support algorithm-level context; they do not prove that the SSCE app is safer than RSA/ECC overall.
