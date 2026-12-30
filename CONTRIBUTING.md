# Contributing to ssh-atlas

Thank you for contributing to `ssh-atlas` (MIT License)!

## Development Rules

1. Follow [`AGENTS.md`](AGENTS.md) and our AI-SDLC traceability chain in [`docs/aisdlc/`](docs/aisdlc/).
2. Keep `#![forbid(unsafe_code)]` intact and add **no AGPL/GPL dependencies** (`cargo deny check licenses`).
3. Never interpolate untrusted paths, unit names, or host aliases into raw shell strings — use strict allowlists or positional POSIX argv (`"$1"`).
4. Never commit `.env`, SSH keys, `*.db*`, or `audit.jsonl`.

## Local Verification

```powershell
# Rust core workspace
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace

# VS Code / Open VSX adapter
cd adapters\vscode-open-vsx
npm install
npm run typecheck
npm run build
```

## PR Checklist

- Linked `TASK-*` / `REQ-*` / `TC-*` / `SEC-*` IDs in PR description
- Unit tests covering happy, boundary, and fail-closed/negative paths
- Security review on any changes touching `transport`, `probe`, `preflight`, `contract`, `redact`, `approval`, or `mcp`
