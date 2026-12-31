![SSH Atlas](https://raw.githubusercontent.com/anilkumar4/ssh-atlas/main/adapters/vscode-open-vsx/media/banner.jpg)

# SSH Atlas

**Agentless Remote SSH Explorer, Server X-Ray, safe Ctrl+S editing & contract-gated MCP (zero external crates).**

[![Version](https://img.shields.io/badge/version-0.9.0-06B6D4?style=flat-square)](https://github.com/anilkumar4/ssh-atlas/releases)
[![VS Code Marketplace Installs](https://img.shields.io/visual-studio-marketplace/i/anilkumar4.ssh-atlas?style=flat-square&label=VS%20Code%20Installs)](https://marketplace.visualstudio.com/items?itemName=anilkumar4.ssh-atlas)
[![Open VSX Downloads](https://img.shields.io/open-vsx/dt/anilkumar4/ssh-atlas?style=flat-square&label=Open%20VSX%20Downloads)](https://open-vsx.org/extension/anilkumar4/ssh-atlas)
[![GitHub Stars](https://img.shields.io/github/stars/anilkumar4/ssh-atlas?style=flat-square)](https://github.com/anilkumar4/ssh-atlas/stargazers)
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
| **Server X-Ray** | Cached remote OS/init auto-detection across Linux (`systemd`), Alpine (`OpenRC`), minimal `BusyBox`, macOS (`launchd`), BSD, and Windows OpenSSH. Includes a CSP-locked **Visual Host Vitals Dashboard** (zero JS, RAM/swap/disk bars, `sysctl`, SSH `oom_score_adj`, `earlyoom`, `logrotate.timer`, `/var/log/btmp`, kernel OOM count) plus live trees for **Files**, **Services / Units + `journald` (`-k`, `-b -1`)**, **Systemd Timers**, **Docker / Podman**, **Listening Sockets**, and **Firewall & WireGuard** (`wg show` public status). |
| **Safe `Ctrl+S` Editing (`sshatlas://`)** | URI-safe `vscode.Uri.from()` paths, raw-buffer reads (2 MiB safe cap, zero UTF-8 lossy corruption), cached `stat()`, contract `read_only` + modal Prod confirmation (`--approve-prod`), optimistic SHA-256 drift lock with **in-memory native `vscode.diff` on `DRIFT_CONFLICT`**, local rollback snapshots, same-dir `--sudo` staging with SELinux preservation, 13 preflight validators (`nginx -t`, `apachectl -t`, `sshd -t`, `visudo -cf`, `systemd-analyze verify`, drop-in INI, `logrotate -d`, `iptables-restore --test`, `ip6tables-restore --test`, `sysctl`, `caddy validate`, `haproxy -c`, `docker compose config -q`), and dead-man's switch protection. |
| **SysAdmin, Remote Git SCM & Dev Mode** | Native **Remote Git SCM Panel** (Stage / Unstage / Discard / Commit via `stdin` / Pull `--ff-only` / Push / in-memory `vscode.diff`), **Opt-In Dev Mode** (`code-server` / `openvscode-server`, `127.0.0.1`-only, `0600` token via `stdin`, `>= 2048 MiB` RAM/disk guard), **Remote Debug Attach Wizard** (`debugpy`, `node --inspect`, `dlv`, `gdbserver`), **Remote Build / Test Task Runner**, GUI **Local Port Forwarding Manager**, **MultiExec** broadcast (Prod modal confirmation), **PuTTY `.ppk` converter**, native **RDP (`mstsc`)**, **SSH X11 (`-X`)**, and hardened `scp` **Upload / Download**. |
| **Contracts, Audit & MCP** | Tiered `.ssh-atlas/*.yaml` v2 contract validation (`extends` inheritance, `/etc/wireguard/**` read-blocked), **GUI HITL Approval Inbox** (inline Approve/Reject bound to SHA-256 diff hash), tamper-evident hash-chained JSONL audit verification (`audit verify`), and **1-click zero-secret `.agents/mcp_config.json` setup** (**20 typed tools**, secret redaction, `<untrusted_remote_data>` boundaries). |

## Why SSH Atlas vs. Alternatives

| Capability | SSH Atlas (MIT) | VS Code Remote-SSH | MobaXterm / Termius | SFTP / SSHFS Ext | Generic SSH MCP |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Works on VS Code **&** forks (Cursor, Windsurf, Antigravity, VSCodium) | ✅ | ❌ | N/A | ✅ | N/A |
| **0 bytes installed** on remote host (Alpine, `noexec`, `952Mi` VMs) | ✅ | ❌ (100s MB) | ✅ | ✅ | ✅ |
| `Ctrl+S` safe `sudo` save + **13 preflight validators** | ✅ | ❌ | ❌ | ❌ | ❌ |
| **Dead-man's switch** auto-revert (`sshd`, `sudoers`, firewall) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Native drift diff + visual **Host Vitals & OOM Dashboard** | ✅ | ❌ | Paid / Partial | ❌ | ❌ |
| **Zero-secret MCP** (20 typed tools + HITL Approval Inbox) | ✅ | ❌ | ❌ | ❌ | Rare / Raw shell |
| **`0` external Rust crates** + `#![forbid(unsafe_code)]` | ✅ | ❌ | Closed | JS deps | Mixed |

*Transport note:* SSH Atlas delegates connections to your hardened local OpenSSH binary (`BatchMode=yes`, `StrictHostKeyChecking=yes`, `ForwardAgent=no`) and inherits your system OpenSSH's FIDO2/PQC support rather than embedding a third-party SSH stack.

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
