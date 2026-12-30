# ssh-atlas

**Universal, agentless-first Remote SSH Explorer, Linux Admin X-Ray, and Contract-Gated MCP Server (`v0.3.0`).**

> MIT Licensed · **Rust** core (`#![forbid(unsafe_code)]`, ~1.5 MB static binary) · Works natively in **Antigravity, VS Code, Cursor, Windsurf, VSCodium, Kiro, Trae** (Open VSX), plus **Claude Code, Codex, Gemini CLI, Zed, and JetBrains**.

## What Makes `ssh-atlas` Unique

- **PuTTY & MobaXterm Simplicity + Zero Bloat:** Saved sessions auto-grouped into **Prod / Staging / Dev**, 1-click **SSH Terminal**, **Add New SSH Host** wizard, **Install SSH Key** helper for password-first servers (stores **zero plaintext passwords**), and **Upload / Download** over hardened `scp`.
- **Safe `Ctrl+S` Remote Editing (`sshatlas://`):** Click any remote file to edit right inside Antigravity/VS Code — pressing `Ctrl+S` runs contract `read_only` checks, optional optimistic SHA-256 drift lock, same-directory `mktemp` staging, **auto-detected preflight validators** (`nginx -t`, `visudo -cf`, `sshd -t`, `systemd-analyze verify`, `caddy validate`, `haproxy -c`, `docker compose config -q`), atomic swap (`--sudo` supported), and writes an fsynced SHA-256 hash-chained audit entry.
- **OS-Adaptive Server X-Ray (0 Bytes Installed Remotely):** Auto-detects Linux (`systemd`), Alpine (`OpenRC`), minimal `BusyBox`, macOS (`launchd`), BSD, and Windows OpenSSH. Live trees for **Files**, **Systemd Units + `journald`**, **Docker/Podman**, and **Listening Sockets (`ss -tulpnH`)**.
- **Remote Intent Contracts (`.ssh-atlas/*.yaml`):** Tiered YAML v2 schema (`policy.yaml`, `prod.yaml`, `dev.yaml`) inspired by [`intent-contract-vs-ext`](https://github.com/anilkumar4/intent-contract-vs-ext).
- **Zero-Secret Typed MCP Server (`ssh-atlas mcp serve`):** Real stdio JSON-RPC 2.0 server (`protocolVersion: "2024-11-05"`) with 18 typed tools, raw `shell_exec_safe` disabled in `prod`/`staging`, streaming secret redaction, `<untrusted_remote_data>` boundaries, and tamper-evident on-disk JSONL audit ledger.

## Quick Start

### 1. Build & Verify
```powershell
cd C:\Users\ANIL\Downloads\Antigravity-CLI-PLAY\ssh-atlas
cargo build --release --bin ssh-atlas
.\scripts\run_qa_checks.ps1
```

### 2. Connect MCP in Antigravity / Cursor / Claude Code
Add to `.agents/mcp_config.json` (per-project) or `~/.gemini/config/mcp_config.json` (global):
```json
{
  "mcpServers": {
    "ssh-atlas": {
      "command": "C:\\Users\\ANIL\\Downloads\\Antigravity-CLI-PLAY\\ssh-atlas\\target\\release\\ssh-atlas.exe",
      "args": ["mcp", "serve", "--workspace", "."]
    }
  }
}
```

### 3. Install Sidebar Extension (Antigravity / VS Code / Open VSX Forks)
```powershell
cd adapters\vscode-open-vsx
npm install
npm run build
npx @vscode/vsce package --allow-missing-repository
```
In Antigravity IDE / VS Code: **Extensions (`Ctrl+Shift+X`) → `⋯` → Install from VSIX... → `ssh-atlas-0.3.0.vsix`**, then set **`sshAtlas.binaryPath`** to `target\release\ssh-atlas.exe`.

### 4. Useful CLI Commands
```powershell
ssh-atlas doctor                                         # Local runtime & Win32 pipe diagnostics
ssh-atlas host list                                      # Saved SSH hosts + bastion edges
ssh-atlas host graph                                     # ProxyJump topology edges
ssh-atlas contract check .ssh-atlas/policy.yaml          # Validate YAML v2 contract
ssh-atlas preflight detect /etc/nginx/nginx.conf         # Inspect validator & lockout risk
ssh-atlas probe detect <host>                            # Auto-detect remote OS / init system
ssh-atlas probe fs <host> /etc                           # Agentless directory listing
ssh-atlas fleet diff web-01=sha1 web-02=sha1 web-03=sha2 # Multi-host config drift check
ssh-atlas audit verify .ssh-atlas\.state\audit.jsonl     # Verify hash-chained audit ledger
```

## Documentation Index
- Deep Market & Technical Research: [`docs/research/00_deep_market_and_technical_research.md`](docs/research/00_deep_market_and_technical_research.md)
- AI-SDLC Traceability Suite (`REQ` → `ADR` → `US` → `TASK` → `TC` → `SEC` → `INFRA` → `SLO`): [`docs/aisdlc/`](docs/aisdlc/)
- Live `tokio`/`russh`/`rmcp` Async Roadmap: [`docs/engineering/async_wiring_plan.md`](docs/engineering/async_wiring_plan.md)
- Security Policy: [`SECURITY.md`](SECURITY.md) · Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md) · License: [`LICENSE`](LICENSE) (MIT)
