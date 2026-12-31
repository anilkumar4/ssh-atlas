![SSH Atlas](https://raw.githubusercontent.com/anilkumar4/ssh-atlas/main/adapters/vscode-open-vsx/media/banner.jpg)

# SSH Atlas

**Agentless Remote SSH Explorer, Server X-Ray, safe Ctrl+S editing & contract-gated MCP (zero external crates).**

[![Version](https://img.shields.io/badge/version-0.6.1-06B6D4?style=flat-square)](https://github.com/anilkumar4/ssh-atlas/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-10B981?style=flat-square)](https://github.com/anilkumar4/ssh-atlas/blob/main/LICENSE)
![Zero External Crates](https://img.shields.io/badge/crates.io_deps-0-10B981?style=flat-square)
![Unsafe Code Forbidden](https://img.shields.io/badge/unsafe_code-forbid-0F172A?style=flat-square)
![Open VSX Compatible](https://img.shields.io/badge/Open_VSX-compatible-22D3EE?style=flat-square)

---

Works natively across **Antigravity, VS Code, Cursor, Windsurf, VSCodium, Kiro, and Trae** — zero Microsoft proprietary remote API dependency, zero remote `vscode-server` bloat.

## Features

| Category | What You Get |
| :--- | :--- |
| **Hosts & Sessions** | Auto-grouped into **Prod / Staging / Dev / Other**, **Connect to Host...**, **Add New SSH Host...** (duplicate & cycle checks, `Include` + `Host *` support), **Install SSH Key** (`StrictHostKeyChecking=yes`, zero stored passwords), and visual bastion hop edges. |
| **Server X-Ray** | Cached remote OS/init auto-detection across Linux (`systemd`), Alpine (`OpenRC`), minimal `BusyBox`, macOS (`launchd`), BSD, and Windows OpenSSH. Live trees for **Files**, **Host Vitals (RAM/swap/disk, `sysctl`, SSH OOM score, `earlyoom`, `logrotate.timer`, `/var/log/btmp`)**, **Services / Units + `journald` (`-k`, `-b -1`)**, **Systemd Timers**, **Docker / Podman**, **Listening Sockets**, and **Firewall & WireGuard** (`wg show` public status). |
| **Safe `Ctrl+S` Editing (`sshatlas://`)** | URI-safe `vscode.Uri.from()` paths, raw-buffer reads (2 MiB safe cap, zero UTF-8 lossy corruption), cached `stat()`, contract `read_only` + modal Prod confirmation (`--approve-prod`), optimistic SHA-256 drift lock, local rollback snapshots, same-dir `--sudo` staging with SELinux preservation, preflight validators (`nginx -t`, `apachectl -t`, `sshd -t`, `visudo -cf`, `systemd-analyze verify`, drop-in INI, `logrotate -d`, `iptables-restore --test`, `sysctl`, `caddy validate`, `haproxy -c`, `docker compose config -q`), and dead-man's switch protection. |
| **SysAdmin Toolkit** | GUI **Local Port Forwarding Manager** (Start, Stop, Open in Browser, auto-cleanup on terminal close), **MultiExec** broadcast (fail-closed Prod modal confirmation), **PuTTY `.ppk` converter**, native **RDP (`mstsc`)**, **SSH X11 (`-X`)**, and hardened `scp` **Upload / Download**. |
| **Contracts, Audit & MCP** | Tiered `.ssh-atlas/*.yaml` v2 contract validation (`extends` inheritance, `/etc/wireguard/**` read-blocked), tamper-evident hash-chained JSONL audit verification (`audit verify`), single-use diff-hash-bound HITL approvals, and zero-secret MCP config generator (**20 typed tools**, secret redaction, `<untrusted_remote_data>` boundaries). |

## Security Guarantees
- **Zero secrets stored:** No passwords or private keys in extension settings, `mcp_config.json`, CLI flags, or logs.
- **Fail-closed host verification:** Always enforces `StrictHostKeyChecking=yes` by default.
- **Safe command construction:** No raw shell string interpolation — strict allowlists and POSIX positional argv (`"$1"`).
- **Zero external Rust crates:** `Cargo.lock` contains `0` external crates (`#![forbid(unsafe_code)]`).

## Quick Setup
1. Install **SSH Atlas** from the **VS Code Marketplace** or **Open VSX** — platform builds bundle the matching `ssh-atlas` Rust binary automatically (no manual download needed).
2. *(Optional)* Set **`sshAtlas.binaryPath`** in Settings only if you want to override the bundled binary with a custom build.
3. Open the **SSH Atlas** icon in the Activity Bar and click **Connect to Host...** or **Add New SSH Host...**.

## Requirements & Compatibility
- Local `ssh` / `scp` client (OpenSSH)
- Optional: `puttygen` (for `.ppk` key conversion)
- VS Code / Open VSX engine `^1.95.0`

## License
[MIT](https://github.com/anilkumar4/ssh-atlas/blob/main/LICENSE)
