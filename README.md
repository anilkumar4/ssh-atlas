![SSH Atlas](adapters/vscode-open-vsx/media/banner.jpg)

# SSH Atlas

**Agentless Remote SSH Explorer, Server X-Ray, Visual Vitals, Remote Git SCM, Opt-In Dev Mode, safe Ctrl+S editing & contract-gated MCP (`v0.9.0`, zero external crates).**

[![Release](https://img.shields.io/badge/release-v0.9.0-06B6D4?style=flat-square)](https://github.com/anilkumar4/ssh-atlas/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/anilkumar4/ssh-atlas/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/anilkumar4/ssh-atlas/actions/workflows/ci.yml)
[![VS Code Marketplace Installs](https://img.shields.io/visual-studio-marketplace/i/anilkumar4.ssh-atlas?style=flat-square&label=VS%20Code%20Installs)](https://marketplace.visualstudio.com/items?itemName=anilkumar4.ssh-atlas)
[![Open VSX Downloads](https://img.shields.io/open-vsx/dt/anilkumar4/ssh-atlas?style=flat-square&label=Open%20VSX%20Downloads)](https://open-vsx.org/extension/anilkumar4/ssh-atlas)
[![GitHub Stars](https://img.shields.io/github/stars/anilkumar4/ssh-atlas?style=flat-square)](https://github.com/anilkumar4/ssh-atlas/stargazers)
[![License: MIT](https://img.shields.io/badge/license-MIT-10B981?style=flat-square)](LICENSE)
![Zero External Crates](https://img.shields.io/badge/crates.io_deps-0-10B981?style=flat-square)
![Unsafe Code Forbidden](https://img.shields.io/badge/unsafe_code-forbid-0F172A?style=flat-square)
![MCP Tools](https://img.shields.io/badge/MCP_tools-20_typed-22D3EE?style=flat-square)

---

> MIT Licensed · **Zero-external-crate Rust** core (`#![forbid(unsafe_code)]`, `Cargo.lock` has `0` external crates) · Works natively in **Antigravity, VS Code, Cursor, Windsurf, VSCodium, Kiro, and Trae** (Open VSX), plus **Claude Code, Codex, Gemini CLI, Zed, and JetBrains**.

## Highlights

- **PuTTY & MobaXterm Simplicity + Zero Bloat:** Saved sessions auto-grouped into **Prod / Staging / Dev**, 1-click **SSH Terminal**, **Add New SSH Host** wizard (duplicate/cycle checks & `Include`/`Host *` expansion), **Install SSH Key** helper (`StrictHostKeyChecking=yes`, zero plaintext passwords), **GUI Port Forwarding Manager** (Start/Stop/Open in Browser), **MultiExec** broadcast (Prod confirmation + redacted audit), **`.ppk` key converter**, native **RDP (`mstsc`)**, **SSH X11 (`-X`)**, and **Upload / Download** over hardened `scp`.
- **Safe `Ctrl+S` Remote Editing (`sshatlas://`):** Raw-byte reads (no UTF-8 lossy corruption, safe 2 MiB edit cap), cached `stat()` metadata, contract `read_only` + modal Prod confirmation (`--approve-prod`), optimistic SHA-256 drift lock, atomic local rollback snapshots (`snapshot list|show`, `probe rollback`), same-directory `mktemp` staging (`--sudo` + mode/owner/SELinux preservation), **auto-detected preflight validators** (`nginx -t`, `apachectl -t`, `visudo -cf`, `sshd -t`, `systemd-analyze verify`, `systemd` drop-in INI check, `logrotate -d`, `iptables-restore --test` / `ip6tables-restore --test`, `sysctl` check, `caddy validate`, `haproxy -c`, `docker compose config -q`), dead-man's switch arm/disarm (`</dev/null`), and locked fsynced SHA-256 hash-chained audit logging.
- **OS-Adaptive Server X-Ray (0 Bytes Installed Remotely):** Auto-detects (and caches) Linux (`systemd`), Alpine (`OpenRC`), minimal `BusyBox`, macOS (`launchd`), BSD, and Windows OpenSSH. Live trees for **Files**, **Host Vitals (RAM/swap/disk, `sysctl`, SSH `oom_score_adj`, `earlyoom`, `logrotate.timer`, `/var/log/btmp`)**, **Services / Units + `journald` (`-k`, `-b -1`)**, **Systemd Timers**, **Docker/Podman**, **Listening Sockets**, and **Firewall & WireGuard (`iptables` + `wg show` public status)**.
- **Remote Intent Contracts (`.ssh-atlas/*.yaml`):** Tiered YAML v2 schema (`policy.yaml`, `prod.yaml`, `dev.yaml`) with `extends` inheritance (confined to contract dir; children cannot weaken parent key-read blocks), inline comments, traversal normalization, and `.env`/`*.key`/`.aws/credentials`/`.pgpass`/`/etc/gshadow`/`/etc/wireguard/**` read blocking.
- **Zero-Secret Typed MCP Server (`ssh-atlas mcp serve`):** Structural RFC 8259 JSON-RPC 2.0 stdio server (`protocolVersion: "2024-11-05"`) implementing **all 20 typed tools** (including `host_vitals` and `net_inspect`) with accurate JSON Schemas, fail-closed policy enforcement on every tool, `shell_exec_safe` disabled in `prod`/`staging`, **GUI HITL Approval Inbox** in the sidebar (`ssh-atlas approval [list|request|approve|reject]`), expanded secret redaction (`>=99%` corpus recall), case-insensitive `<untrusted_remote_data>` boundaries, and cross-process locked audit JSONL.
- **Visual Host Vitals & In-Memory Drift Diff:** CSP-locked zero-script **Host Vitals Dashboard** webview (RAM/swap/disk meters, SSH `oom_score_adj`, `earlyoom`, `logrotate.timer`, `/var/log/btmp`, public WireGuard status), **in-memory native `vscode.diff` on `DRIFT_CONFLICT`** (zero temp files on disk), and **1-click `.agents/mcp_config.json` setup**.
- **Zero-Daemon Workspace Bridge & Full Remote Git SCM (`v0.9.0`):** Native **Remote Git SCM** panel (`vscode.scm`, Stage / Unstage / Discard / Commit via `stdin` / Pull `--ff-only` / Push / in-memory `vscode.diff` via `sshatlas-diff:` — zero proposed APIs, zero remote daemon), **Remote Debug Attach Wizard** (SSH `-L 127.0.0.1` tunnel + `.vscode/launch.json` for `debugpy`, `node --inspect`, `dlv`, `gdbserver`), **Remote Build / Test Task Runner**, and opt-in **Dev Mode** (`code-server` / `openvscode-server`, `127.0.0.1`-only, `0600` token via `stdin`, `>= 2048 MiB` RAM/disk guard).
- **Local IPC Daemon (`ssh-atlas daemon`):** Zero-TCP Unix Domain Socket listener (`0700` dir / `0600` socket, bounded reads) on Linux/macOS and live-PID endpoint lifecycle (`start|status|restart|stop`).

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
In Antigravity IDE / VS Code: install from **VS Code Marketplace** / **Open VSX**, or **Extensions (`Ctrl+Shift+X`) → `⋯` → Install from VSIX... → `ssh-atlas-win32-x64-v0.9.0.vsix`**. Platform VSIXes bundle the matching `ssh-atlas` binary automatically (override via **`sshAtlas.binaryPath`** only if desired).

### 4. Useful CLI Commands
```powershell
ssh-atlas doctor                                         # Runtime, OpenSSH, config & audit diagnostics
ssh-atlas daemon [start|status|restart|stop]             # Local zero-TCP IPC daemon lifecycle
ssh-atlas host [list|graph|add]                          # Hosts (Include + Host *), bastion graph
ssh-atlas contract check .ssh-atlas/policy.yaml          # Validate YAML v2 contract (with extends)
ssh-atlas preflight detect /etc/nginx/nginx.conf         # Inspect validator & lockout risk
ssh-atlas approval [list|request|approve|reject]         # Single-use HITL approval tickets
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
ssh-atlas audit export --since 24h                       # Export audit records (ISO or 30m/24h/7d)
```

### 5. Zero-External-Crates Guarantee
`ssh-atlas` keeps **zero external Rust crates** in `Cargo.lock` (enforced in both `scripts/run_qa_checks.ps1` and `.github/workflows/ci.yml`).

## Documentation Index
- Deep Market & Technical Research: [`docs/research/00_deep_market_and_technical_research.md`](docs/research/00_deep_market_and_technical_research.md)
- AI-SDLC Traceability Suite (`REQ` → `ADR` → `US` → `TASK` → `TC` → `SEC` → `INFRA` → `SLO`): [`docs/aisdlc/`](docs/aisdlc/)
- Optional Future Async Architecture Notes: [`docs/engineering/async_wiring_plan.md`](docs/engineering/async_wiring_plan.md)
- Host & Client Compatibility Matrix: [`COMPATIBILITY.md`](COMPATIBILITY.md)
- MCP Registry Metadata: [`server.json`](server.json)
- Security Policy: [`SECURITY.md`](SECURITY.md) · Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md) · License: [`LICENSE`](LICENSE) (MIT)
