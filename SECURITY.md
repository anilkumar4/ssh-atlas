# Security Policy — ssh-atlas

Thank you for helping keep `ssh-atlas` and Linux infrastructure safe.

## Reporting a Vulnerability

- **Do NOT open a public GitHub issue** for security vulnerabilities (especially command injection, prompt-injection escapes, secret-redaction bypasses, host-key bypasses, or privilege-escalation bugs).
- Report privately via **GitHub Security Advisories** on the repository or email the maintainer privately with:
  - Affected crate/file and version/commit SHA
  - Minimal reproduction steps (using **fake/synthetic** keys and hosts only)
  - Expected vs actual security boundary behavior

## Security Guarantees & Threat Model

Full STRIDE / OWASP / MCP threat model: [`docs/aisdlc/05_security_and_compliance.md`](docs/aisdlc/05_security_and_compliance.md).

Core invariants:
- Zero private keys or passwords in `mcp_config.json`, CLI flags (`--password` rejected), logs, or LLM context.
- `StrictHostKeyChecking=yes` default (`HOST_KEY_MISMATCH` fails closed).
- `#![forbid(unsafe_code)]` across the entire Rust workspace.
- Typed MCP tools with `<untrusted_remote_data>` boundaries and streaming secret redaction.
- Hash-chained local JSONL audit ledger (`audit.jsonl`).
