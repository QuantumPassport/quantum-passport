# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, before any public disclosure, through
[GitHub's private vulnerability reporting](https://github.com/QuantumPassport/quantum-passport/security/advisories/new).

Include the affected component, steps to reproduce and the impact.

## Scope

- Key derivation, schemes and commitment: `src/pq/derive.ts`, `src/pq/schemes.ts`, `src/pq/commitment.ts`
- Encrypted backup format: `src/pq/backup.ts`
- Wallet signature handling: `src/signatures.ts`, `src/ethereum/eip191.ts`, `src/bitcoin/message.ts`
- Registration transaction and beacons: `src/solana/transaction.ts`, `src/solana/constants.ts`, `src/ethereum/beacon.ts`, `src/bitcoin/beacon.ts`
- Registry rules and readers: `src/registry/`

Reports that would change derived keys are especially valuable: the v1 derivation is frozen, so a flaw there is fixed by shipping a new derivation version.

## Audit status

Not independently audited. The post-quantum schemes come from `@noble/post-quantum`, which has not been independently audited either. See [docs/security.md](docs/security.md) for the security model and its limitations.
