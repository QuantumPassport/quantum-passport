# Quantum Passport specification (derivation v1)

This document describes, byte for byte, how a passport's post-quantum keys are derived, how they are committed to, how the commitment is written on each chain, and how the registry is computed from public data. The reference implementation is in [`src/`](../src); every value below can be checked against [`test-vectors/v1.json`](../test-vectors/v1.json).

Notation: `||` is concatenation, `utf8(s)` is the UTF-8 encoding of `s`, `HKDF(ikm, salt, info, L)` is HKDF-SHA256 (RFC 5869), and `scrypt(P, S, N, r, p, L)` is RFC 7914. Strings in `code` are ASCII.

## 1. Derivation message

The wallet signs a fixed message. Lines are joined with `\n` (LF), with no trailing newline. `<wallet>` is the address exactly as the wallet reports it, `<n>` is the key set (1 for a first passport) and the version is `1`.

**Solana** (`derivationMessage` in [`src/pq/derive.ts`](../src/pq/derive.ts)):

```text
Quantum Passport - post-quantum key derivation

Sign this only on the official Quantum Passport app.
Your signature is used to create your post-quantum backup keys.
Any site that gets this signature could recreate those keys.

This is not a transaction. It is free and moves no funds.

Wallet: <wallet>
Key set: <n>
Version: 1
```

**Ethereum and Bitcoin** (`derivationMessageFor`), where `<chain>` is `Ethereum` or `Bitcoin`:

```text
Quantum Passport - post-quantum key derivation

Sign this only on the official Quantum Passport app.
This signature and your passphrase together create
your post-quantum backup keys.

This is not a transaction. It is free and moves no funds.

Chain: <chain>
Wallet: <wallet>
Key set: <n>
Version: 1
```

The message is printable ASCII so hardware wallets can display it. It is frozen: any change ships as a new version.

## 2. From wallet signature to derivation input

| Chain | Wallet call | Raw signature | Derivation input |
| --- | --- | --- | --- |
| Solana | `signMessage(utf8(message))` | 64-byte Ed25519 signature (RFC 8032) | the signature as is |
| Ethereum | `personal_sign` (EIP-191) | 65 bytes: `r \|\| s \|\| v` | `r \|\| s'` |
| Bitcoin | "Bitcoin Signed Message", compact ECDSA | 65 bytes: `header \|\| r \|\| s` (base64 in most wallets) | `r \|\| s'` |

`s'` is `s` moved to the lower half of the secp256k1 order: if `s > n/2` then `s' = n - s`. Wallets that differ only in how they encode `s`, `v` or the header byte therefore derive the same keys. [`lean/QuantumPassport/LowS.lean`](../lean/QuantumPassport/LowS.lean) proves that `s` and `n - s` give the same `s'`, and that no other valid `s` does. Signatures that are not 65-byte recoverable ECDSA (smart-contract wallets, BIP-322 witnesses) are not supported.

The app requests the signature twice and continues only if both are byte-identical. Ed25519 is deterministic by construction and RFC 6979 makes ECDSA deterministic, so a mismatch means the wallet cannot recreate the same keys later.

## 3. Master secret

`MASTER_SALT = utf8("quantum-passport/v1/master-salt")`. The master secret is 32 bytes.

**Solana, standard mode**

```text
master = HKDF(ikm = signature,
              salt = MASTER_SALT,
              info = utf8("master|<wallet>|ks<n>|standard"),
              L = 32)
```

**Solana, hardened mode** (optional passphrase, at least 8 characters after NFKC normalization)

```text
pk     = scrypt(utf8(NFKC(passphrase)), utf8("quantum-passport/v1/passphrase/<wallet>"), N = 2^16, r = 8, p = 1, L = 32)
master = HKDF(ikm = signature || pk, salt = MASTER_SALT, info = utf8("master|<wallet>|ks<n>|hardened"), L = 32)
```

**Ethereum and Bitcoin** (passphrase required, at least 12 characters after NFKC normalization; `<c>` is `eth` or `btc`)

```text
st     = scrypt(utf8(NFKC(passphrase)), utf8("quantum-passport/v1/passphrase/<c>/<wallet>"), N = 2^16, r = 8, p = 4, L = 32)
master = HKDF(ikm = (r || s') || st, salt = MASTER_SALT, info = utf8("master|<c>|<wallet>|ks<n>|passphrase"), L = 32)
```

The app can generate a 100-bit passphrase: 20 random symbols from the Crockford base32 alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, shown in five groups of four.

Wallets that do not sign deterministically (some MPC wallets) can use a random 32-byte master instead. Those keys can only be restored from the encrypted backup file (section 9).

## 4. Key generation

Each scheme gets its own seed from the master secret (empty HKDF salt):

| Scheme id | Scheme | Standard | Seed | Public key | Signature |
| --- | --- | --- | --- | --- | --- |
| 1 | ML-DSA-44 | FIPS 204 | `HKDF(master, -, utf8("quantum-passport/v1/mldsa44/ks<n>"), 32)` | 1,312 bytes | 2,420 bytes |
| 2 | SLH-DSA-SHA2-128s | FIPS 205 | `HKDF(master, -, utf8("quantum-passport/v1/slhdsa128s/ks<n>"), 48)` | 32 bytes | 7,856 bytes |

Key pairs come from the standards' seeded key generation as implemented by [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum): `ml_dsa44.keygen(seed32)` and `slh_dsa_sha2_128s.keygen(seed48)`, where the 48-byte SLH-DSA seed is `SK.seed || SK.prf || PK.seed`. Scheme id 3 is reserved for Falcon-512 (FN-DSA, FIPS 206) once that standard is final and its seeded key generation is reproducible across implementations.

## 5. Commitment

```text
leaf(id, pk)  = SHA-256( utf8("QPASS-LEAF-v1") || u8(id) || u16be(len(pk)) || pk )
node(a, b)    = SHA-256( utf8("QPASS-NODE-v1") || a || b )
root          = node( leaf(1, pk_mldsa44), leaf(2, pk_slhdsa128s) )
```

The Merkle tree is binary and an odd node is carried up unchanged, so further schemes can be added without changing the leaf format. [`lean/QuantumPassport/Commitment.lean`](../lean/QuantumPassport/Commitment.lean) proves that leaf and node inputs are domain-separated and injective, so two different pairs of public keys share a root only if SHA-256 has a collision. The root is 32 bytes and is written in base58 (Bitcoin alphabet). The fingerprint shown to users is the first 8 bytes in upper-case hex, in groups of four.

## 6. Registry memo

```text
commit = "QPASS1|commit|ks" <n> "|" <base58 root>      n: 1 to 3 digits, at least 1
revoke = "QPASS1|revoke"
```

Parsers look for the first match of `QPASS1\|(commit\|ks(\d{1,3})\|([1-9A-HJ-NP-Za-km-z]{32,44})|revoke)` not followed by `|` or a word character, so the formatted memo field Solana RPCs return (for example `[60] QPASS1|commit|…`) is accepted.

## 7. Registration

Each chain uses one ordinary transaction from the wallet itself. No custom program or contract is involved anywhere.

**Solana**: a v0 transaction with:

1. `ComputeBudget.SetComputeUnitLimit(60,000)`, plus `SetComputeUnitPrice(100,000 micro-lamports)` on mainnet;
2. an SPL Memo instruction (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`) whose data is the memo, with the wallet as a read-only signer;
3. an SPL Noop instruction (`noopb9bkMVfRPU8AsbpTUg8AQkHtKwMYZiFUjNRtMmV`) with data `QPASS1` that references the beacon read-only.

The beacon `9oeFnKLp3VQVJwuc1kn4vh6dfVxSPKUV4YmLkYgdzB7Q` is the program-derived address of the Memo program for the seeds `"quantum-passport"`, `"registry"`, `"v1"`. It is off the Ed25519 curve, so no private key exists for it. Nothing is transferred, and nothing is writable except the fee payer.

**Ethereum**: a transaction of 0 ETH to `0x1d76Cf70Fd0DF3FE763ba2ba527e13f7b0DaAB37` whose calldata is the memo's UTF-8 bytes. The beacon is the last 20 bytes of `keccak256(utf8("quantum-passport/registry/v1"))`: a hash of a public string, not of a public key, so controlling it would take a 2^160 search.

**Bitcoin**: a transaction with an OP_RETURN output carrying the memo and a 546-sat output to `bc1q3yxu2fsra90gaxf7fw0kdzuju5qz59n8ash7u9ckwfmfrykqmecqk8sk8k`, the P2WSH address of the witness script `OP_RETURN <"quantum-passport/registry/v1">`. Spending a P2WSH output means executing its witness script, and this one fails immediately, so the output is provably unspendable.

## 8. Registry rules

The registry of each chain is computed from the history of its beacon. A transaction counts when:

| Chain | Valid when | Holder |
| --- | --- | --- |
| Solana | succeeded; its fee payer signed it; it has a parsed SPL Memo with a valid memo; it references the beacon read-only and not as a signer | fee payer |
| Ethereum | mined with status `ok`; sent to the beacon; its calldata is a valid memo (UTF-8, NUL and whitespace trimmed) | sender, EIP-55 checksummed |
| Bitcoin | confirmed; pays the beacon; has an OP_RETURN output whose pushes form a valid memo | address spent by the first input |

Valid transactions are applied in chain order (Solana: slot; Ethereum: block number, then position in the block; Bitcoin: height, block time, then txid):

- a holder's first `commit` assigns the next passport number on that chain, starting at 1;
- a later `commit` replaces the root and key set (rotation), counts up `commits`, and clears a revocation;
- `revoke` marks the passport revoked, and is ignored before any commit.

The registry treats a holder's latest commitment as current. Earlier commitments, with their blocks and times, remain in chain history.

[`lean/QuantumPassport/Registry.lean`](../lean/QuantumPassport/Registry.lean) proves these rules' consequences: numbers are `1, 2, …, n` in order of first commit, no holder has two passports, a number never changes, a holder's latest commit is current, and revocations alone create nothing.

## 9. Proof of possession and backup file

**Proof of possession.** After key generation the app signs `utf8("quantum-passport/v1/proof-of-possession|<wallet>|<base58 root>")` with ML-DSA-44 and verifies it, showing the committed keys work. The signature is stored in the backup file, not on-chain.

**Backup file** (`quantum-passport-backup`, version 1). A JSON file that holds the public keys, the commitment and the encrypted 32-byte master secret:

```text
key        = scrypt(utf8(NFKC(password)), salt16, N = 2^16, r = 8, p = 2, L = 32)      password: at least 10 characters
aad        = utf8("quantum-passport-backup|1|<wallet>|<n>|<base58 root>")             + "|<chain>" for eth and btc
ciphertext = AES-256-GCM(key, iv12, plaintext = master, additional data = aad)
```

Binding the wallet, key set and commitment as additional data means a file edited to point at another wallet or commitment fails to decrypt. Readers accept scrypt `N` from 2^14 to 2^17, `r = 8` and `p` from 1 to 4.

## 10. Versioning

Every string above that contains `v1`, and the message's `Version: 1`, belongs to derivation version 1. A change to any of them, or to a parameter, would change every holder's keys, so it can only ship as a new version alongside v1, never as an edit. `test-vectors/v1.json` freezes the v1 outputs and the test suite recomputes them on every run.
