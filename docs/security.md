# Security model

This page states what Quantum Passport protects against, what it relies on, and what it does not do. The byte-level design is in [specification.md](specification.md).

## The threat

Solana, Ethereum and Bitcoin secure accounts with elliptic-curve signatures: Ed25519 on Solana, secp256k1 (ECDSA and Schnorr) on Ethereum and Bitcoin. Shor's algorithm, run on a large enough quantum computer, would recover a private key from its public key. No public quantum computer can do this today.

Public keys are already exposed:

- every Solana address *is* an Ed25519 public key;
- an Ethereum account reveals its public key with its first outgoing transaction;
- a Bitcoin address reveals its public key when it is spent from, and Taproot outputs carry it from the start.

When a network adds post-quantum accounts, holders will need a way to show that a post-quantum key belongs to them, decided while their classic signature is still trustworthy. Quantum Passport creates that key and a public, timestamped commitment to it in advance.

## What a passport provides

- **Two post-quantum key pairs** from two NIST standards with independent assumptions: ML-DSA-44 (FIPS 204, module lattices) and SLH-DSA-SHA2-128s (FIPS 205, hash functions only).
- **An on-chain commitment** to both public keys, signed by the wallet while its classic signature still proves ownership. The transaction, its block and its time stay in chain history.
- **Reproducible keys.** The keys are recreated from the wallet (plus the passphrase on Ethereum and Bitcoin) or from an encrypted backup file, and checked against the on-chain commitment.
- **No custody.** Secret keys are derived on the user's device and never sent anywhere. There is no custom program or contract to trust on any chain.

## Why the signature is a post-quantum secret on Solana

An Ed25519 signature is `(R, S)` with `R = r·B` and `r = SHA-512(prefix || message)`, where `prefix` is the second half of `SHA-512(seed)`. The public key reveals only the scalar from the first half. An attacker who breaks Ed25519 recovers that scalar, which is enough to forge new signatures, but not `prefix`. Without `prefix` they cannot compute the `r` the wallet would use, so they cannot reproduce the wallet's signature on the derivation message, which was never published. The signature is therefore usable as secret key material against a quantum attacker, provided the user never discloses it.

## Why Ethereum and Bitcoin need a passphrase

ECDSA nonces under RFC 6979 are computed from the private key and the message. Anyone who recovers the private key can recompute the exact signature, so the signature alone is not a secret against a quantum attacker. A passphrase is mixed in after scrypt stretching (N = 2^16, r = 8, p = 4). The signature still binds the keys to the wallet, so a stolen passphrase on its own is useless today. The app offers a generated 100-bit passphrase.

Solana users can add the same protection with the optional hardened mode, so that a phished derivation signature alone is not enough to rebuild their keys.

## What the user must protect

- **The derivation signature.** On Solana in standard mode it is the only secret behind the keys. The message itself warns: "Any site that gets this signature could recreate those keys." Sign it only on the official app, or in a wallet console on your own machine when verifying with `qpass`.
- **The passphrase** on Ethereum and Bitcoin, or in Solana hardened mode. It cannot be reset.
- **The backup file and its password**, if one was created. The file is AES-256-GCM encrypted under a scrypt-stretched password and is tamper-evident.

## Limitations

- **It does not make a wallet quantum-proof.** Funds remain controlled by the classic key until a network adds post-quantum accounts and the holder moves to them. Each network decides when and how it switches.
- **No network recognizes the commitment yet.** Solana's stated target for a post-quantum key registry is 31 March 2027, a target rather than a guarantee, and its specification is not yet published. The commitment is shaped to match what that registry is expected to hold. Ethereum and Bitcoin have no post-quantum account type yet.
- **The registry treats the latest commitment as current.** After a classic key is broken, its new owner could publish a new commitment from that wallet. What stays provable is that the original commitment was signed at its block and time; the registry does not by itself prevent a later commitment.
- **Not independently audited.** Neither is `@noble/post-quantum`, which provides the ML-DSA and SLH-DSA implementations. The derivation is covered by known-answer vectors and 94 tests, and the registry rules, the commitment encoding and signature normalization by [Lean proofs](../lean). None of this is a substitute for an audit.
- **The website is not in this repository.** The keys the app registered can be checked independently: `qpass derive --check` recreates them from your signature with this code and compares them with the chain.
- **Determinism depends on the wallet.** Wallets that do not sign deterministically cannot recreate keys from a signature; they fall back to random keys that only the backup file can restore.

## Dependencies

| Package | Used for |
| --- | --- |
| `@noble/post-quantum` | ML-DSA-44 and SLH-DSA-SHA2-128s key generation, signing and verification |
| `@noble/hashes` | SHA-256, SHA-512, Keccak-256, HKDF, scrypt |
| `@noble/curves` | Ed25519 and secp256k1 signature verification and public-key recovery |
| `@solana/web3.js` | building the Solana registration transaction and deriving the beacon address |
| `bs58`, `buffer` | base58 encoding, and `Buffer` in browsers |

AES-256-GCM uses the platform's Web Crypto API.
