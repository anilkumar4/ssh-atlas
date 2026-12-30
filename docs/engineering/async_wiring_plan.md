# Optional Future Async Architecture Notes

> **Status:** **Deferred / Opt-In Only.** The active `ssh-atlas` policy enforces **zero external Rust crates** in `Cargo.lock` (`scripts/run_qa_checks.ps1`, `.github/workflows/ci.yml`). Do **not** add crates below without explicit maintainer approval to amend `AGENTS.md`.

## 1. Crate Additions (Run Once Rust Is Installed)

Verify latest MIT/Apache-2.0 compatible versions on crates.io and keep `cargo deny check licenses advisories` green:

| Layer | Recommended Crates | Wired Into |
| :--- | :--- | :--- |
| Async Runtime & Win32 Named Pipes | `tokio` (rt-multi-thread, io-util, net, process, time, signal) | `ssh-atlas-ipc`, `ssh-atlas` |
| Native SSH Multiplexing | `russh`, `russh-keys`, `russh-sftp` | `ssh-atlas-transport`, `ssh-atlas-probe` |
| Serialization | `serde`, `serde_json` | `ssh-atlas-ipc`, `ssh-atlas-mcp`, `ssh-atlas-audit` |
| Official Rust MCP SDK | `rmcp` | `ssh-atlas-mcp` |
| Structured Logging | `tracing`, `tracing-subscriber` | `ssh-atlas` |

## 2. Exact Integration Seams (Zero Business-Logic Rewrites)

1. **`ssh-atlas-ipc` Daemon Loop (`ADR-004`, `SEC-008`):**
   - Unix: `tokio::net::UnixListener` inside `~/.ssh-atlas/` (`0700` dir, `0600` socket).
   - Windows: `tokio::net::windows::named_pipe::ServerOptions` restricted to current-user SID.
   - Validate every incoming header with `ssh_atlas_ipc::validate_frame()`.
2. **`ssh-atlas-transport` Hybrid Router (`ADR-003`, `SEC-006`):**
   - Route `TransportHint::NativeMux` → pooled `russh::client::Handle` (single TCP transport, parallel SFTP/exec channels — fixes Windows FIDO2 touch fatigue!).
   - Route `TransportHint::OpenSshStdio` → `tokio::process::Command::new("ssh")` stdio bridge for `ProxyCommand`, `Match exec`, `cloudflared`, `aws ssm`, `tsh`, or OpenSSH 10 PQC override.
   - Always invoke `ssh_atlas_transport::verify_host_key()` before opening channels.
3. **Mutation Pipeline (`REQ-004..REQ-007`, `REQ-010`, `REQ-011`):**
   - `contract.evaluate_write()` → `snapshot.check_optimistic_lock()` → `snapshot.capture()` → `approval.request()` / `consume()` → `probe::build_same_dir_stage_argv()` → `preflight::detect_validator()` → `DeadManSwitch::arm()` → atomic `mv` → fresh probe → `DeadManSwitch::resolve()` → `audit.append()`.
4. **MCP Stdio Server (`REQ-009`, `SEC-001`, `SEC-002`):**
   - Register all 18 `TOOL_CATALOG` entries via `rmcp`, gate every call with `check_tool_allowed()`, redact every remote response via `wrap_untrusted_remote_data()`, and forward over the local IPC endpoint to `ssh-atlasd`.
5. **Optional Future Remote Matrix (`TC-02..TC-18`):**
   - Docker SSH testbed is intentionally omitted from the repo for now; reintroduce only if live multi-distro container E2E becomes necessary.
