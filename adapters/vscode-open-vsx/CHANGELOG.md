# Changelog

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
