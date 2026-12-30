# Changelog

## 0.5.0 — 2026-12-30
- Fixed subprocess pipe deadlock (concurrent stdin/stdout/stderr threads), raw-byte `read-raw` (2 MiB cap), and `vscode.Uri.from()` for remote paths with spaces/`#`/`?`/`%`.
- Enforced fail-closed `.ssh-atlas/policy.yaml` validation on ALL MCP tools, `RequireGate` approval checks on `probe write`, fixed `--sudo` staging in root-owned directories, SELinux context preservation, and dead-man's switch arm/disarm on lockout-sensitive files.
- Implemented all 18 typed MCP tools with structural RFC 8259 JSON-RPC 2.0 parser, accurate JSON Schemas, single-use diff-hash-bound `ApprovalBroker`, persisted content-addressed snapshots (`snapshot list|show`, `probe rollback`), and LCS unified diffs.
- Added cross-process locked O(1) tail-seek audit ledger, `\uXXXX` escape round-trip fix, `audit tail|export`, and local zero-TCP IPC daemon (`daemon start|status|restart|stop`).
- Expanded secret redaction (`ASIA*`, `gho_`/`ghu_`/`ghs_`/`ghr_`, `xoxp-`/`xoxa-`/`xoxr-`/`xoxs-`, `npm_`, `pypi-`, URL credentials, YAML/JSON secrets, case-insensitive delimiter neutralization) + `SLO-004` recall corpus test.
- Fixed OpenSSH `Include` expansion, `Host *` inheritance, `Match exec` scoping, `.ssh-atlas/policy.yaml` `/etc/sudoers.d/**`, and `apachectl -t` preflight validator.
- Added `node --test` unit tests, Rust CLI/MCP integration tests, real Docker SSH E2E testbed (`test/testbed/`), and GitHub Actions release workflow.

## 0.4.0 — 2026-12-30
- OS-adaptive `units` & `ports` probes (Linux `systemd`/`ss`, Alpine `OpenRC`/`netstat`, macOS `launchctl`/`lsof`, Windows `Get-Service`/`Get-NetTCPConnection`).
- GUI Local Port Forwarding Manager (Start, Stop, Open in Browser).
- MobaXterm-style **MultiExec** multi-host broadcast with Prod modal confirmation & audit logging.
- PuTTY **`.ppk` key converter** helper (`puttygen` integration).
- Native **RDP (`mstsc`)** & **SSH X11 (`-X`)** launchers.

## 0.3.0 — 2026-12-30
- Env-grouped saved sessions (`Prod` / `Staging` / `Dev` / `Other`) + bastion hop edges.
- **Connect to Host...**, **Add New SSH Host...**, and **Install SSH Key** (password-first setup, zero stored passwords).
- Real `Ctrl+S` safe remote editing via `sshatlas://` `FileSystemProvider` with optimistic SHA-256 drift lock, same-directory staging, preflight validation, atomic swap, and audit logging.
- Hardened `scp` Upload / Download + remote OS/init auto-detection (`systemd`, `OpenRC`, minimal Linux, macOS, BSD, Windows OpenSSH).
- Live stdio MCP server (`ssh-atlas mcp serve`) with 18 typed tools, secret redaction, `<untrusted_remote_data>` delimiters, and tamper-evident JSONL audit ledger.
- Zero-warning VSIX packaging (`.vscodeignore`, `LICENSE`, `repository`) and expanded secret-redaction rules.

## 0.2.0 — 2026-12-30
- Live `ssh-atlas probe` CLI + interactive Antigravity/VS Code sidebar views.

## 0.1.0 — 2026-12-30
- Initial 14-crate MIT Rust core workspace, AI-SDLC traceability suite, and release binary.
