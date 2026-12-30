# ssh-atlas — Project Engineering Rules

- **Stack:** Rust (edition 2024, `russh` + `tokio` + `rmcp`) core workspace + thin TypeScript VS Code / Open VSX adapter (`adapters/vscode-open-vsx/`).
- **License:** MIT — all dependencies must remain MIT/Apache-2.0/BSD/ISC compatible (no AGPL/GPL; enforced via `cargo deny`).
- **Source of Truth:** `docs/aisdlc/00..07_*.md` (`REQ-*` → `ADR-*` → `US-*` → `TASK-*` → `TC-*` → `SEC-*` → `INFRA-*` → `SLO-*`).
- **Security Invariants (`SEC-001..SEC-010`):**
  1. **Zero secrets in MCP config, CLI flags, logs, or LLM context.** Use OS keychain / `ssh-agent` / Win32 Named Pipe / FIDO2 only.
  2. **Fail-closed contracts:** Malformed `.ssh-atlas/*.yaml` denies all remote mutations.
  3. **No raw shell string interpolation:** Pass untrusted names/paths strictly as POSIX positional argv (`"$1"`) or strict allowlist-validated tokens.
  4. **Untrusted remote output boundary:** Wrap all remote file/log/container outputs returned to MCP inside `<untrusted_remote_data>` after streaming secret redaction.
  5. **Host key verification:** Always enforce `StrictHostKeyChecking=yes` by default.
  6. **`#![forbid(unsafe_code)]`** in `ssh-atlas-core`, `ssh-atlas-contract`, `ssh-atlas-redact`, `ssh-atlas-audit`, and `ssh-atlas-mcp`.
- **Verification Commands (Windows PowerShell 5.1 — no `&&`/`||`):**
  - `cargo fmt --check`
  - `cargo clippy --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `python C:\Users\ANIL\.gemini\config\skills\aisdlc-flow-orchestrator\scripts\validate_traceability.py docs/aisdlc --strict`
