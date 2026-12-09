# Lean proofs

Machine-checked proofs, in [Lean 4](https://lean-lang.org), of the rules the rest of this repository implements: how passports are numbered, what the on-chain commitment binds, and why every encoding of an Ethereum or Bitcoin signature gives the same keys.

Lean's kernel checks every proof on every build. The package uses Lean 4 core only (no Mathlib), contains no `sorry` and no `native_decide`, and declares no axioms: every theorem depends only on Lean's three standard axioms (`propext`, `Quot.sound`, `Classical.choice`). [`scripts/axioms.lean`](scripts/axioms.lean) checks this in CI and fails the build otherwise.

## What is proved

### Registry rules: [`QuantumPassport/Registry.lean`](QuantumPassport/Registry.lean)

A model of `aggregateCommitEvents` in [`src/registry/aggregate.ts`](../src/registry/aggregate.ts) ([specification §8](../docs/specification.md#8-registry-rules)), for any type of holder addresses and roots.

| Theorem | Statement |
| --- | --- |
| `numbers_eq` | Passport numbers are exactly `1, 2, …, n`, in issue order. |
| `number_eq_index` | The entry at position `i` is passport number `i + 1`. |
| `holders_eq_firstCommitters` | Holders are numbered in the order of their first commit. |
| `holders_nodup`, `entry_unique` | No holder has two passports. |
| `keys_prefix`, `number_stable` | **Same number, new keys.** Every (number, holder) pair survives any further transactions in the same position: rotations, revocations and other holders' passports never renumber anyone. |
| `holder_committed` | A passport exists only for a holder that made a commit. Revocations alone never create one. |
| `committed_holder` | Every holder that made a commit has a passport. |
| `latest_commit_current` | A holder's latest commit is their current root and key set, and clears any revocation. |
| `latest_revoke` | A revoke after a commit, with no later commit, marks the passport revoked. |
| `step_other`, `foldl_other` | Transactions from other holders never touch a holder's entry. |

### Commitment: [`QuantumPassport/Commitment.lean`](QuantumPassport/Commitment.lean)

A model of the domain-separated Merkle commitment in [`src/pq/commitment.ts`](../src/pq/commitment.ts) ([specification §5](../docs/specification.md#5-commitment)). SHA-256 is modelled as an arbitrary function `H` with 32-byte outputs, so these results hold for any such hash function.

| Theorem | Statement |
| --- | --- |
| `leafInput_ne_nodeInput` | No byte string is both a leaf input and a node input (`QPASS-LEAF-v1` against `QPASS-NODE-v1`). |
| `leafInput_injective` | A leaf input determines its scheme id and public key. |
| `leafInput_ne_of_scheme_ne`, `passport_leaves_distinct` | Different scheme ids never give the same leaf input, so one scheme's key can't pose as the other's. |
| `nodeInput_injective` | A node input over 32-byte children determines both children. |
| `leaf_eq_node_collision` | A leaf hash equals a node hash only through a collision of `H`. |
| `root_binding` | **Binding.** Two different pairs of public keys share a passport root only if `H` has a collision. With SHA-256, finding a second pair of keys for a published root is as hard as finding a SHA-256 collision. |

### Signature normalization: [`QuantumPassport/LowS.lean`](QuantumPassport/LowS.lean)

A model of `normalizeEcdsaRS` in [`src/pq/derive.ts`](../src/pq/derive.ts) ([specification §2](../docs/specification.md#2-from-wallet-signature-to-derivation-input)), with the exact secp256k1 group order.

| Theorem | Statement |
| --- | --- |
| `normalize_neg` | The two encodings of one signature, `s` and `n - s`, normalize to the same value. |
| `normalize_eq_iff` | Two valid `s` values normalize to the same value exactly when they are equal or each other's negation, so no other signature collides. |
| `normalize_le_half`, `normalize_valid` | The result is always in the lower half of the group order, and never zero. |
| `normalize_idem` | Normalizing twice changes nothing. |

### Worked examples: [`QuantumPassport/Examples.lean`](QuantumPassport/Examples.lean)

Short registry histories evaluated by the kernel, including a revoke before any commit, a rotation, a revocation and a restore. [`src/lean-model.test.ts`](../src/lean-model.test.ts) runs the same histories through the TypeScript and expects the same results.

## What is not proved

- **These are proofs about a model of the code, not about the TypeScript itself.** The models follow the code line for line, and [`src/lean-model.test.ts`](../src/lean-model.test.ts) checks that their constants (the commitment tags, the scheme ids, the secp256k1 order) are the code's constants and that both give the same registry results. A mismatch fails CI.
- **The cryptography is assumed, not proved.** SHA-256 is an abstract function here, and ML-DSA-44, SLH-DSA-SHA2-128s, HKDF, scrypt, Ed25519 and ECDSA come from the `@noble` libraries, which are not formally verified. The key derivation itself is covered by the known-answer vectors in [`test-vectors/v1.json`](../test-vectors/v1.json).
- **Reading chain data is not modelled.** The proofs start from a list of verified registry transactions in chain order; checking each transaction (§8's validity rules) is done by the readers in [`src/registry/`](../src/registry) and covered by their tests.

## Build

Install Lean with [elan](https://github.com/leanprover/elan). The toolchain is pinned in [`lean-toolchain`](lean-toolchain) (`leanprover/lean4:v4.36.0`).

```bash
cd lean
lake build                          # kernel-checks every proof
lake env lean scripts/axioms.lean   # fails on sorry, native_decide or extra axioms
```

To use the definitions from another Lean project, add to its `lakefile.toml`:

```toml
[[require]]
name = "QuantumPassport"
git = "https://github.com/QuantumPassport/quantum-passport"
rev = "main"
subDir = "lean"
```
