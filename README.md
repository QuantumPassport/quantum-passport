<p align="center">
  <img src=".github/assets/banner.jpg" alt="Quantum Passport: your passport to the post-quantum era" width="100%">
</p>

<h1 align="center">Quantum Passport</h1>

<p align="center">
  <b>Post-quantum keys for Solana, Ethereum and Bitcoin wallets, committed on-chain and verifiable by anyone.</b><br>
  ML-DSA-44 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205), derived from your wallet's own signature.
</p>

<p align="center">
  <a href="https://github.com/QuantumPassport/quantum-passport/actions/workflows/ci.yml"><img src="https://github.com/QuantumPassport/quantum-passport/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2f2a3a?style=flat-square" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/NIST-FIPS%20204%20%C2%B7%20FIPS%20205-2f2a3a?style=flat-square" alt="NIST FIPS 204 and FIPS 205">
  <img src="https://img.shields.io/badge/chains-SOL%20%C2%B7%20ETH%20%C2%B7%20BTC-2f2a3a?style=flat-square" alt="Solana, Ethereum, Bitcoin">
  <a href="lean"><img src="https://img.shields.io/badge/proofs-Lean%204%20%C2%B7%20kernel--checked-2f2a3a?style=flat-square" alt="Proofs: Lean 4, kernel-checked"></a>
  <img src="https://img.shields.io/badge/node-%E2%89%A520-2f2a3a?style=flat-square" alt="Node 20 or later">
</p>

<p align="center">
  <a href="https://quantpass.wtf">Website</a> ·
  <a href="docs/specification.md">Specification</a> ·
  <a href="docs/security.md">Security model</a> ·
  <a href="docs/verify.md">Verify a passport</a> ·
  <a href="lean">Lean proofs</a> ·
  <a href="https://x.com/QuantumPassport">X</a>
</p>

---

Quantum Passport binds a Solana, Ethereum or Bitcoin wallet to two NIST post-quantum key pairs and registers a 32-byte commitment to them on-chain, while the wallet's classic signature can still prove who owns it.

This repository is the open-source core: the code that derives the keys, computes the commitment, defines the on-chain record and numbers passports from public chain data. It is the same code the app at [quantpass.wtf](https://quantpass.wtf) runs, and it ships with **`qpass`**, a command-line verifier that checks all of it without trusting the website. The app's interface is not part of this repository.

## How it works

```mermaid
flowchart LR
  W["Wallet signs the<br/>derivation message<br/>(twice, must match)"] --> M["HKDF-SHA256<br/>32-byte master secret"]
  P["Passphrase<br/>(required on ETH and BTC)"] -. scrypt .-> M
  M --> K1["ML-DSA-44<br/>FIPS 204 · lattice"]
  M --> K2["SLH-DSA-SHA2-128s<br/>FIPS 205 · hash-based"]
  K1 --> R["Merkle root<br/>32 bytes"]
  K2 --> R
  R --> T["One transaction<br/>QPASS1#124;commit#124;ks1#124;root"]
  T --> N["Passport number<br/>from public chain data"]
```

1. **Sign.** The wallet signs a fixed, versioned, human-readable message. It is not a transaction and moves nothing. The app asks for the signature twice and continues only if both are identical, which proves the wallet signs deterministically and can recreate the same keys later.
2. **Derive.** HKDF-SHA256 turns the signature into a 32-byte master secret, on your device. From it come a seed for each scheme and two key pairs: **ML-DSA-44** (FIPS 204, module lattices) and **SLH-DSA-SHA2-128s** (FIPS 205, stateless hash-based). The two rest on independent mathematical assumptions; NIST describes SLH-DSA as a backup in case ML-DSA proves vulnerable.
3. **Commit.** Both public keys are hashed into one domain-separated SHA-256 Merkle root: 32 bytes, shaped like the commitment Solana's planned post-quantum key registry is expected to hold (its specification is not yet published).
4. **Register.** One ordinary transaction from the same wallet publishes `QPASS1|commit|ks<n>|<root>`. There is no custom program or contract on any chain:

   | Chain | Record | Registry beacon (nobody holds its key) |
   | --- | --- | --- |
   | Solana | SPL Memo signed by the wallet, plus an SPL Noop that references the beacon read-only | `9oeFnKLp3VQVJwuc1kn4vh6dfVxSPKUV4YmLkYgdzB7Q` (program-derived address) |
   | Ethereum | 0-ETH transaction, memo as calldata | `0x1d76Cf70Fd0DF3FE763ba2ba527e13f7b0DaAB37` (hash of a public string) |
   | Bitcoin | OP_RETURN memo plus 546 sats to the beacon | `bc1q3yxu2fsra90gaxf7fw0kdzuju5qz59n8ash7u9ckwfmfrykqmecqk8sk8k` (provably unspendable) |

5. **Number.** A wallet's first valid commitment on a chain assigns its passport number, in chain order. Later commitments rotate to a new key set under the same number; `QPASS1|revoke` marks it revoked. Anyone can recompute the whole registry from the beacon's public history.

**Why the signature can be a secret.** On Solana, an Ed25519 signature depends on a nonce prefix derived from the half of the seed that no public key reveals. A quantum attacker who recovers the private scalar from the public key still cannot reproduce a signature on a message the wallet never published, so the signature works as a post-quantum secret. On Ethereum and Bitcoin, ECDSA nonces (RFC 6979) come from the private key itself, so a passphrase, stretched with scrypt, is the second secret. Details: [docs/security.md](docs/security.md).

## Quick start

Requires Node.js 20 or later.

```bash
git clone https://github.com/QuantumPassport/quantum-passport.git
cd quantum-passport
npm install
npm test
```

The suite runs 94 tests: derivation on all three chains, key generation, the commitment, the encrypted backup format, the beacons, the registry readers and numbering rules, signature handling, exposure grading, the frozen [known-answer vectors](test-vectors/v1.json), and the link between the code and the [Lean proofs](lean).

## Verify it yourself

`qpass` runs locally. Only the registry commands use the network, and only to read public chain data.

```bash
npm run qpass -- beacons                  # re-derive the three beacons and show nobody holds their keys
npm run qpass -- message <wallet>         # print the exact message a wallet signs
npm run qpass -- registry sol             # read and number the Solana registry (also: eth, btc)
npm run qpass -- passport <address>       # look up one address's passport
npm run qpass -- derive <wallet> --signature <sig> --check
                                          # recreate the keys from your signature and compare with the chain
```

Recreating a test wallet's keys from its published signature (the full signature is in [`test-vectors/v1.json`](test-vectors/v1.json)):

```text
$ npm run qpass -- derive 9C6hybhQ6Aycep9jaUnP6uL9ZYvDjUp1aSkFWPUFJtpj --signature 7f919c6f…6e6de02
Quantum Passport key derivation (runs on this machine, nothing is sent)
  Chain              Solana
  Wallet             9C6hybhQ6Aycep9jaUnP6uL9ZYvDjUp1aSkFWPUFJtpj
  Key set            1
  Signature          signed by this wallet ✓
  Mode               standard (signature only)
  ML-DSA-44          FIPS 204 public key, 1,312 bytes, sha256 6edef432e5376403…
  SLH-DSA-SHA2-128s  FIPS 205 public key, 32 bytes, sha256 5ac1e76002717364…
  Commitment         BPH4NJUirwQDt8jj14yWsSqzjBe9GKFy4oXBCudXvvVJ
  Fingerprint        9A49 CDD0 AB86 14B2
  Memo               QPASS1|commit|ks1|BPH4NJUirwQDt8jj14yWsSqzjBe9GKFy4oXBCudXvvVJ
  Test-sign          ML-DSA-44 signature (2,420 bytes) verified ✓
```

With `--check`, `qpass` then reads the registry and prints **MATCH** when the keys recreated on your machine are the keys your passport committed to on-chain. The step-by-step guide, including how to get the signature from Phantom, MetaMask, Sparrow or Electrum, is in [docs/verify.md](docs/verify.md).

> [!WARNING]
> Your derivation signature is a secret. On Solana in standard mode it is the *only* secret behind your post-quantum keys. Run `qpass` on your own machine, and never paste the signature into a website.

## Use it as a library

```bash
npm install github:QuantumPassport/quantum-passport
```

```ts
import {
  derivationMessageFor,
  deriveMasterFromSignature,
  generatePassportKeys,
  passportCommitment,
  getSolanaPassport,
} from "quantum-passport";

const message = derivationMessageFor("sol", wallet, 1);           // what the wallet signs
const master = await deriveMasterFromSignature({ signature, wallet, keySet: 1 });
const keys = await generatePassportKeys(master, 1);               // ML-DSA-44 + SLH-DSA-SHA2-128s
const { rootB58 } = passportCommitment(keys);                     // 32-byte commitment, base58

const passport = await getSolanaPassport(wallet);                 // read from public chain data
console.log(passport?.root === rootB58 ? "match" : "no match");
```

The full API is exported from [`src/index.ts`](src/index.ts). It runs in Node.js 20+ and in modern browsers.

## Repository layout

```text
src/
  pq/          derivation (Ed25519 and ECDSA paths), schemes, commitment, encrypted backup
  solana/      program ids, registry beacon, the registration transaction, JSON-RPC client
  ethereum/    EIP-55 addresses, EIP-191 recovery, registry beacon and calldata
  bitcoin/     address detection, bech32, signed messages, beacon and OP_RETURN parsing
  registry/    numbering rules shared by all chains, and a reader for each chain
  grading/     the exposure grading rules behind the scanner's A to F grades
  signatures.ts  wallet signature formats, verification and the determinism check
  cli.ts       the qpass verifier
  vectors/     known-answer vector computation
test-vectors/  frozen derivation vectors (v1)
lean/          Lean 4 proofs: registry rules, commitment binding, low-s normalization
docs/          specification, security model, verification guide
```

## Test vectors

[`test-vectors/v1.json`](test-vectors/v1.json) records every intermediate value (message, signature, master secret, scheme seeds, public keys, leaves, root and memo) for five published test wallets: Solana standard, Solana key set 2, Solana hardened, Ethereum and Bitcoin. Independent implementations can check themselves against it byte for byte. The test suite recomputes all five on every run, so any change to the derivation fails CI.

The derivation is frozen per version. Changing one byte of the message or of a parameter would change every holder's keys, so changes ship as a new derivation version, never as an edit. The v1 message text predates the project's current wording and stays as it is for that reason.

## Formal proofs

[`lean/`](lean) holds Lean 4 proofs of the rules this repository implements. Lean's kernel checks all of them on every CI run.

- **Registry.** Passport numbers are `1, 2, …, n` in the order of each wallet's first commit, no wallet holds two, and a number never changes: later transactions, key rotations and revocations never renumber anyone. A wallet's latest commit is its current one, and revocations alone never create a passport.
- **Commitment.** Leaf and node inputs are domain-separated and injective, so two different pairs of public keys can share a root only if SHA-256 has a collision.
- **Signatures.** Low-s normalization gives both encodings of an Ethereum or Bitcoin signature the same keys, and no other signature the same input.

The proofs are about a Lean model of the TypeScript, not the TypeScript itself. [`src/lean-model.test.ts`](src/lean-model.test.ts) checks that the model's constants are the code's and that both give the same results on the same registry histories. No `sorry`, no `native_decide`, and no axioms beyond Lean's standard three: [`lean/scripts/axioms.lean`](lean/scripts/axioms.lean) enforces it in CI. What is and is not covered is listed in [lean/README.md](lean/README.md).

## Status

- **Live on mainnet** on Solana, Ethereum and Bitcoin through [quantpass.wtf](https://quantpass.wtf).
- **Not independently audited**, and neither is `@noble/post-quantum`, which provides the ML-DSA and SLH-DSA implementations. The [Lean proofs](lean) cover the registry rules, the commitment encoding and signature normalization, not the cryptographic libraries.
- **It does not make a wallet quantum-proof.** Funds stay controlled by the wallet's classic key until a network adds post-quantum accounts. Each network decides when it switches. Solana's stated target for its post-quantum key registry is 31 March 2027, a target rather than a guarantee, and its specification is not yet published. Ethereum and Bitcoin have no post-quantum account type yet.
- Read [docs/security.md](docs/security.md) for what the design protects against and what it does not.

## Security

Please report vulnerabilities privately through [GitHub's private vulnerability reporting](https://github.com/QuantumPassport/quantum-passport/security/advisories/new). See [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). Copyright 2026 Quantum Passport.
