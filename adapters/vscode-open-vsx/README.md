<p align="center">
  <img src="media/banner.jpg" alt="SSH Atlas — Agentless Remote SSH Explorer, Server X-Ray & Contract-Gated MCP" width="100%" />
</p>

<h1 align="center">SSH Atlas</h1>

<p align="center">
  <strong>Agentless Remote SSH Explorer, Server X-Ray, safe Ctrl+S editing &amp; contract-gated MCP (zero external crates).</strong>
</p>

<p align="center">
  <a href="https://github.com/anilkumar4/ssh-atlas/releases"><img alt="Version" src="https://img.shields.io/badge/version-0.5.0-06B6D4?style=flat-square" /></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-10B981?style=flat-square" /></a>
  <img alt="Zero External Crates" src="https://img.shields.io/badge/crates.io_deps-0-10B981?style=flat-square" />
  <img alt="Unsafe Code Forbidden" src="https://img.shields.io/badge/unsafe_code-forbid-0F172A?style=flat-square" />
  <img alt="Open VSX Compatible" src="https://img.shields.io/badge/Open_VSX-compatible-22D3EE?style=flat-square" />
</p>

---

Works natively across **Antigravity, VS Code, Cursor, Windsurf, VSCodium, Kiro, and Trae** — zero Microsoft proprietary remote API dependency, zero remote `vscode-server` bloat.

## Features

| Category | What You Get |
| :--- | :--- |
| **Hosts & Sessions** | Auto-grouped into **Prod / Staging / Dev / Other**, **Connect to Host...**, **Add New SSH Host...** (duplicate & cycle checks, `Include` + `Host *` support), **Install SSH Key** (`StrictHostKeyChecking=yes`, zero stored passwords), and visual bastion hop edges. |
| **Server X-Ray** | Cached remote OS/init auto-detection across Linux (`systemd`), Alpine (`OpenRC`), minimal `BusyBox`, macOS (`launchd`), BSD, and Windows OpenSSH. Live trees for **Files**, **Services / Units + `journald`**, **Docker / Podman**, and **Listening Sockets**. |
| **Safe `Ctrl+S` Editing (`sshatlas://`)** | URI-safe `vscode.Uri.from()` paths, raw-buffer reads (2 MiB safe cap, zero UTF-8 lossy corruption), cached `stat()`, contract `read_only` + modal Prod confirmation (`--approve-prod`), optimistic SHA-256 drift lock, local rollback snapshots, same-dir `--sudo` staging with SELinux preservation, preflight validators (`nginx -t`, `apachectl -t`, `sshd -t`, `visudo -cf`, `systemd-analyze verify`, `caddy validate`, `haproxy -c`, `docker compose config -q`), and dead-man's switch protection. |
| **SysAdmin Toolkit** | GUI **Local Port Forwarding Manager** (Start, Stop, Open in Browser, auto-cleanup on terminal close), **MultiExec** broadcast (fail-closed Prod modal confirmation), **PuTTY `.ppk` converter**, native **RDP (`mstsc`)**, **SSH X11 (`-X`)**, and hardened `scp` **Upload / Download**. |
| **Contracts, Audit & MCP** | Tiered `.ssh-atlas/*.yaml` v2 contract validation (`extends` inheritance), tamper-evident hash-chained JSONL audit verification (`audit verify`), single-use diff-hash-bound HITL approvals, and zero-secret MCP config generator (**18 typed tools**, secret redaction, `<untrusted_remote_data>` boundaries). |

## Security Guarantees
- **Zero secrets stored:** No passwords or private keys in extension settings, `mcp_config.json`, CLI flags, or logs.
- **Fail-closed host verification:** Always enforces `StrictHostKeyChecking=yes` by default.
- **Safe command construction:** No raw shell string interpolation — strict allowlists and POSIX positional argv (`"$1"`).
- **Zero external Rust crates:** `Cargo.lock` contains `0` external crates (`#![forbid(unsafe_code)]`).

## Quick Setup
1. Install or build the `ssh-atlas` Rust binary (`cargo build --release --bin ssh-atlas` or download from [GitHub Releases](https://github.com/anilkumar4/ssh-atlas/releases)).
2. Set **`sshAtlas.binaryPath`** in Settings if `ssh-atlas` is not already on your `PATH`.
3. Open the **SSH Atlas** icon in the Activity Bar and click **Connect to Host...** or **Add New SSH Host...**.

## Requirements & Compatibility
- Local `ssh` / `scp` client (OpenSSH)
- Optional: `puttygen` (for `.ppk` key conversion)
- VS Code / Open VSX engine `^1.95.0`

## License
[MIT](LICENSE)
