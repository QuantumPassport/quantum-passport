# Contributing

Issues and pull requests are welcome. For anything security-related, use the private channel in [SECURITY.md](SECURITY.md) instead of a public issue.

## Development

```bash
npm install
npm run typecheck
npm test
npm run build
```

Node.js 20 or later. Every change must keep the type check and the full test suite green; CI runs both on Node 22 and 24.

## The derivation is frozen

`test-vectors/v1.json` pins every intermediate value of derivation v1. If a change makes those vectors fail, it changes every existing holder's keys and cannot be merged as it is. Changes to the derivation ship as a new version alongside v1, with new vectors, and never as an edit to v1.

## Guidelines

- Keep the core free of network access, except the registry readers in `src/registry/`.
- Add tests with every behaviour change; known-answer values are preferred over round trips.
- Describe claims precisely in docs and comments: name the standard, the parameter and the exact behaviour.
- Never commit secrets, private keys of real wallets, or API keys.

By contributing you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
