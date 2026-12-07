# Contributing

Thanks for looking at PQ-Verify. Security reports go through
[SECURITY.md](SECURITY.md), not public issues.

## Set up and check

Requirements: Node.js 22+, Go 1.24+, Python 3, Foundry 1.4.4.

```sh
make setup
make verify           # must pass before a pull request
make verify-package   # if you touch src/, package.json or contracts/
```

`make verify-extended` adds static analysis, ML-DSA, memory profiling and the
OpenZeppelin example; it needs `make setup-mldsa` and
`python3 -m pip install -r config/static-analysis-requirements.txt`.

## Ground rules

- **Cryptographic changes** to `contracts/crypto/` need new or updated RFC,
  differential or examiner evidence, and a note in `CHANGELOG.md`.
- **Do not edit historical evidence.** Files in `evidence/` record specific runs;
  add a new file instead (see `docs/EVIDENCE.md`).
- **Keep claims honest.** Do not describe anything as audited, production-ready or
  supported without evidence; update `docs/EVIDENCE.md` when a claim changes.
- **Never commit key material.** Signing state lives in ignored `.secrets/`
  directories. `forge fmt` and the existing TypeScript style apply.
- Commits should be small and describe the reason for the change.
