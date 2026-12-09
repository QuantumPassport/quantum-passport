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

## Signed commits

Commits and tags on `main` are signed with this SSH key, and GitHub marks them **Verified**. Signing started with the commit that added this section; the two commits before it (`357bf69` and `4835e05`) are unsigned.

```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO0Osq907G1sIMCmDMr1IDWS81L7AX9nYaVT8ledmiwI
SHA256:a40q68ziKdf8Uutm5eMSHUxHwvcsZVs5RsSGbIDOQXI
```

To check signatures with git alone, from the repository root:

```bash
git -c gpg.ssh.allowedSignersFile=.github/allowed_signers verify-commit HEAD
git -c gpg.ssh.allowedSignersFile=.github/allowed_signers log --show-signature -5
```

## Audit status

Not independently audited. The post-quantum schemes come from `@noble/post-quantum`, which has not been independently audited either. See [docs/security.md](docs/security.md) for the security model and its limitations.
