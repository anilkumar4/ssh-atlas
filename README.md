# ssh-atlas

**Universal, agentless-first Remote SSH Explorer, Linux Admin X-Ray, and Contract-Gated MCP Server (`v0.5.0`).**

> MIT Licensed · **Rust** core (`#![forbid(unsafe_code)]`, zero external crate bloat) · Works natively in **Antigravity, VS Code, Cursor, Windsurf, VSCodium, Kiro, and Trae** (Open VSX), plus **Claude Code, Codex, Gemini CLI, Zed, and JetBrains**.

## What Makes `ssh-atlas` Unique

- **PuTTY & MobaXterm Simplicity + Zero Bloat:** Saved sessions auto-grouped into **Prod / Staging / Dev**, 1-click **SSH Terminal**, **Add New SSH Host** wizard (with duplicate/cycle checks & `Include`/`Host *` expansion), **Install SSH Key** helper (`StrictHostKeyChecking=yes`, zero plaintext passwords), **GUI Port Forwarding Manager** (Start/Stop/Open in Browser), **MultiExec** broadcast (Prod confirmation + redacted audit), **`.ppk` key converter**, native **RDP (`mstsc`)**, **SSH X11 (`-X`)**, and **Upload / Download** over hardened `scp`.
- **Safe `Ctrl+S` Remote Editing (`sshatlas://`):** Click any remote file to edit right inside Antigravity/VS Code with raw-byte reads (no UTF-8 lossy corruption, safe 2 MiB edit cap), cached `stat()` metadata, contract `read_only` + `RequireGate` enforcement, optimistic SHA-256 drift lock, local content-addressed rollback snapshots (`snapshot list|show`, `probe rollback`), same-directory `mktemp` staging (`--sudo` + mode/owner/SELinux preservation), **auto-detected preflight validators** (`nginx -t`, `apachectl -t`, `visudo -cf`, `sshd -t`, `systemd-analyze verify`, `caddy validate`, `haproxy -c`, `docker compose config -q`), dead-man's switch arm/disarm for lockout-sensitive files, and locked fsynced SHA-256 hash-chained audit logging.
- **OS-Adaptive Server X-Ray (0 Bytes Installed Remotely):** Auto-detects (and caches) Linux (`systemd`), Alpine (`OpenRC`), minimal `BusyBox`, macOS (`launchd`), BSD, and Windows OpenSSH. Live trees for **Files**, **Services / Units + `journald`**, **Docker/Podman**, and **Listening Sockets (`ss`/`netstat`/`lsof`/`Get-NetTCPConnection`)**.
- **Remote Intent Contracts (`.ssh-atlas/*.yaml`):** Tiered YAML v2 schema (`policy.yaml`, `prod.yaml`, `dev.yaml`) with `extends` inheritance (children cannot weaken parent key-read blocks), inline comments, traversal normalization, and `.env`/`*.key`/`.aws/credentials`/SSH key read blocking.
- **Zero-Secret Typed MCP Server (`ssh-atlas mcp serve`):** Structural RFC 8259 JSON-RPC 2.0 stdio server (`protocolVersion: "2024-11-05"`) implementing **all 18 typed tools** with accurate JSON Schemas, fail-closed policy enforcement on every tool, `shell_exec_safe` disabled in `prod`/`staging`, single-use diff-hash-bound HITL `ApprovalBroker`, expanded secret redaction (`>=99%` corpus recall, URL/YAML/JSON/env/PEM/JWT/AWS/GitHub/Slack/npm/PyPI), case-insensitive `<untrusted_remote_data>` boundaries, and cross-process locked audit JSONL.
- **Local IPC Daemon (`ssh-atlas daemon`):** Zero-TCP Unix Domain Socket listener (`0700` dir / `0600` socket) on Linux/macOS and PID/endpoint lifecycle management (`start|status|restart|stop`).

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
npm ci
npm run typecheck
npm test
npm run build
npx @vscode/vsce package --no-dependencies
```
In Antigravity IDE / VS Code: **Extensions (`Ctrl+Shift+X`) → `⋯` → Install from VSIX... → `ssh-atlas-0.5.0.vsix`**, then set **`sshAtlas.binaryPath`** to `target\release\ssh-atlas.exe`.

### 4. Useful CLI Commands
```powershell
ssh-atlas doctor                                         # Local runtime, config & audit diagnostics
ssh-atlas daemon [start|status|restart|stop]             # Local zero-TCP IPC daemon lifecycle
ssh-atlas host [list|graph|add]                          # Hosts (Include + Host *), bastion graph
ssh-atlas contract check .ssh-atlas/policy.yaml          # Validate YAML v2 contract (with extends)
ssh-atlas preflight detect /etc/nginx/nginx.conf         # Inspect validator & lockout risk
ssh-atlas probe detect <host>                            # Auto-detect & cache remote OS / init system
ssh-atlas probe fs <host> /etc                           # Agentless directory listing
ssh-atlas probe list-detailed <host> /etc/nginx          # Permissions, uid/gid, size, symlinks
ssh-atlas probe rollback <host> <snapshot_id> [--sudo]   # Restore exact SHA-256 snapshot
ssh-atlas snapshot [list|show <snapshot_id>]             # Inspect local rollback snapshots
ssh-atlas forward <host> 8080:127.0.0.1:80               # Print hardened local tunnel command
ssh-atlas multiexec dev-1,dev-2 -- uptime                # Contract-gated broadcast (Prod blocked)
ssh-atlas key convert-ppk key.ppk ~/.ssh/id_converted    # Convert PuTTY .ppk (no silent overwrite)
ssh-atlas fleet diff web-01=sha1 web-02=sha1 web-03=sha2 # Multi-host config drift check
ssh-atlas audit verify                                   # Verify hash-chained audit ledger
ssh-atlas audit tail --host prod-01 --last 10            # Tail recent host audit records
ssh-atlas audit export --since 2026-12-30T00:00:00Z      # Export audit records by ISO timestamp
```

### 5. Docker SSH E2E Testbed
```bash
bash test/testbed/run_e2e.sh
```
Runs ephemeral keypair tests against Alpine `musl`, Ubuntu 24.04 (`nginx -t` preflight + `sudo` atomic swap + rollback), and a hardened `noexec` / `AllowTcpForwarding no` bastion.

## Documentation Index
- Deep Market & Technical Research: [`docs/research/00_deep_market_and_technical_research.md`](docs/research/00_deep_market_and_technical_research.md)
- AI-SDLC Traceability Suite (`REQ` → `ADR` → `US` → `TASK` → `TC` → `SEC` → `INFRA` → `SLO`): [`docs/aisdlc/`](docs/aisdlc/)
- Live Async Evolution Roadmap: [`docs/engineering/async_wiring_plan.md`](docs/engineering/async_wiring_plan.md)
- Security Policy: [`SECURITY.md`](SECURITY.md) · Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md) · License: [`LICENSE`](LICENSE) (MIT)
