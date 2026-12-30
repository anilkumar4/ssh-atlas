# SSH Atlas — Universal Remote SSH Explorer & MCP (`v0.3.0`)

Agentless-first Remote SSH Explorer, Linux Admin X-Ray, and contract-gated MCP companion powered by the local `ssh-atlas` Rust binary.

Works natively across **Antigravity, VS Code, Cursor, Windsurf, VSCodium, Kiro, and Trae** — zero Microsoft proprietary remote API dependency, zero remote `vscode-server` bloat.

## Features
- **Hosts & Sessions:** Auto-grouped (`Prod` / `Staging` / `Dev`), **Connect to Host...**, **Add New SSH Host...**, **Install SSH Key** (password-first setup with zero stored passwords), and bastion hop edges.
- **Server X-Ray:** Remote OS auto-detection, browsable **Files**, **Services / Units + `journald` logs**, **Docker / Podman**, and **Listening Sockets (`ss -tulpnH`)**.
- **Safe `Ctrl+S` Remote Editing (`sshatlas://`):** Opens remote files right in your editor; saving runs contract `read_only` checks, optional SHA-256 drift check, same-dir staging, preflight validation (`nginx -t`, `sshd -t`, `visudo -cf`, etc.), atomic swap, and audit logging.
- **Upload & Download:** Hardened non-interactive `scp` transfers with strict host-key verification.
- **Contracts & Audit:** Live `.ssh-atlas/policy.yaml` status, preflight plan checker, hash-chained audit ledger verification, and zero-secret MCP config generator.

## Setup
1. Build or download the `ssh-atlas` Rust binary.
2. Set **`sshAtlas.binaryPath`** in Settings if `ssh-atlas` is not on your `PATH`.
3. Click the **SSH Atlas** icon in the Activity Bar and click **Connect to Host...** or **Add New SSH Host...**.

## License
MIT
