# Changelog

## 0.2.0 (2026-12-09)

- Lean 4 proofs in `lean/`, kernel-checked in CI: registry numbering, stability and rotation rules; domain separation and binding of the commitment; low-s normalization of ECDSA signatures. An audit in CI fails on `sorry`, `native_decide` or any axiom beyond Lean's standard three.
- Tests that tie the Lean model to the TypeScript: shared constants, and identical results on the worked registry examples.

## 0.1.0 (2026-12-09)

First public release of the Quantum Passport core.

- Derivation v1: post-quantum keys from a wallet signature on Solana (Ed25519; optional hardened mode) and from a signature plus passphrase on Ethereum and Bitcoin (ECDSA).
- ML-DSA-44 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205) key generation from per-scheme HKDF seeds.
- Domain-separated SHA-256 Merkle commitment and the `QPASS1` registry memo.
- Registration formats for Solana (SPL Memo and Noop), Ethereum (calldata) and Bitcoin (OP_RETURN), with keyless registry beacons.
- Registry rules and readers for all three chains, from public chain data.
- Encrypted backup file format (scrypt and AES-256-GCM).
- Exposure grading rules behind the scanner's A to F grades.
- `qpass` command-line verifier.
- Known-answer test vectors for five test wallets, and 88 tests.
