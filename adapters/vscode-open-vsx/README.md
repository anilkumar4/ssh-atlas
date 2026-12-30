# SSH Atlas — Universal Remote SSH Explorer & MCP (`v0.5.0`)

Agentless-first Remote SSH Explorer, Linux Admin X-Ray, and contract-gated MCP companion powered by the local `ssh-atlas` Rust binary.

Works natively across **Antigravity, VS Code, Cursor, Windsurf, VSCodium, Kiro, and Trae** — zero Microsoft proprietary remote API dependency, zero remote `vscode-server` bloat.

## Features
- **Hosts & Sessions:** Auto-grouped (`Prod` / `Staging` / `Dev`), **Connect to Host...**, **Add New SSH Host...**, **Install SSH Key** (`StrictHostKeyChecking=yes`, zero stored passwords), and bastion hop edges (with `Include` & `Host *` support).
- **Server X-Ray:** Cached OS auto-detection, browsable **Files**, **Services / Units + `journald` logs**, **Docker / Podman**, and **Listening Sockets** across Linux, Alpine, macOS, BSD, and Windows.
- **Safe `Ctrl+S` Remote Editing (`sshatlas://`):** Uses `vscode.Uri.from()` (handles spaces/`#`/`?`/`%`), raw-byte reads (2 MiB safe cap, zero UTF-8 lossy corruption), cached `stat()`, contract `read_only` + `RequireGate` enforcement, SHA-256 drift lock, local rollback snapshots, same-dir `sudo` staging + SELinux preservation, preflight validation (`nginx -t`, `apachectl -t`, `sshd -t`, `visudo -cf`, etc.), dead-man's switch, and locked audit logging.
- **Convenience Tools:** GUI Local Port Forwarding Manager (with auto cleanup on terminal close), **MultiExec** broadcast (fail-closed Prod confirmation), **`.ppk` key converter**, native **RDP (`mstsc`)**, **SSH X11 (`-X`)**, and hardened `scp` Upload/Download.
- **Contracts & Audit:** Live `.ssh-atlas/policy.yaml` status, preflight plan checker, hash-chained audit ledger verification, and zero-secret MCP config generator.

## Setup
1. Build or download the `ssh-atlas` Rust binary.
2. Set **`sshAtlas.binaryPath`** in Settings if `ssh-atlas` is not on your `PATH`.
3. Click the **SSH Atlas** icon in the Activity Bar and click **Connect to Host...** or **Add New SSH Host...**.

## License
MIT
