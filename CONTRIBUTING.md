# Contributing to log-forensics-cli

Contributions, bug reports, and parser improvements are welcome.

## Design Bar

- **Zero external dependencies**: Only Node.js built-in modules (`node:fs`, `node:zlib`, `node:readline`, etc.).
- **Node 20+ ESM**: Clean `.mjs` modules with no build step required.
- **Verified behavior**: Every new parser format, query operator, or statistical detector must include deterministic tests in `test/run.mjs`.

## Running Tests

```bash
npm test
```

## Pull Requests

1. Fork the repository and create a focused branch.
2. Keep diffs small and well-scoped.
3. Ensure `npm test` passes with zero warnings or failures before opening a PR.
