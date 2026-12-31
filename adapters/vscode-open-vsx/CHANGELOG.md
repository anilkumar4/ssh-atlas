# Changelog

## 0.9.1 — 2026-12-31
- **CI/CD & Packaging Hardening:** Upgraded GitHub Actions workflows to Node 24-ready versions (`actions/checkout@v7`, `actions/setup-node@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `softprops/action-gh-release@v3`), added `server.json` version-parity validation to `release.yml`, and excluded `media/demo-*.png|gif` from `.vsix` bundles.
- **Live Verification Update (`COMPATIBILITY.md`):** Confirmed all `Remote Git SCM` operations end-to-end (`status`, `diff`, `diff-staged`, `show head/index`, `stage`, `unstage`, `discard`, `commit` via `stdin`, `push`, `pull --ff-only`, and `log`) plus `Dev Mode` low-RAM hard-block (`775 MiB < 2048 MiB`) on Ubuntu `24.04` (`952 MiB` OCI micro VM).

## 0.9.0 — 2026-12-31
- **Full Remote Git SCM Panel (Zero Proposed APIs, Zero Remote Node Daemon):**
  - Native public `vscode.scm.createSourceControl` panel (`ssh-atlas-git`) with **Staged Changes** and **Changes** groups, inline **Stage (`+`)**, **Unstage (`-`)**, and **Discard** (modal destructive confirm) buttons, **Commit** input box streamed over SSH `stdin` (`git commit -F -`, zero CLI quoting), **Pull (`--ff-only`)**, **Push** (modal confirm on `Prod`/unclassified & `Staging`), and **Recent 15 Commits** log viewer.
  - Clicking any file opens a native side-by-side **in-memory `vscode.diff`** (`HEAD` ↔ `index` or `index` ↔ working tree via `sshatlas-diff:` — zero temp files written to disk).
  - New Rust CLI subcommands: `probe git-diff-staged`, `git-show <head|index>`, `git-stage`, `git-unstage`, `git-discard`, `git-commit`, `git-push`, and `git-pull` (contract read-block & approval-gate enforced, audit-logged).
- **Phase 1B Opt-In Dev Mode Launcher (`sshAtlas.devMode` — `code-server` / `openvscode-server`):**
  - Nonce-locked CSP webview form with live RAM/disk pre-flight guard from `probe vitals` (`MemAvailable < 2048 MiB` or free disk `< 2048 MiB` hard-blocks `Prod`/unclassified hosts and warns with explicit override on non-`Prod`).
  - Strictly binds to `127.0.0.1` over an SSH `-L` tunnel tracked in `Contracts & Audit`, streams ephemeral 32-byte auth tokens exclusively via SSH `stdin` into `0600` files inside `~/.local/share/ssh-atlas/devmode/` (zero CLI `--password` / `--connection-token` flags), validates PID command line before `stop`, and supports clean `uninstall` back to `0` bytes remote.

## 0.8.0 — 2026-12-31
- **Phase 1A Workspace Bridge (Zero Proposed APIs, Zero Remote Node Daemon):**
  - **Remote Debug Attach Wizard (`sshAtlas.attachDebugger`):** Hardened SSH `-L 127.0.0.1` tunnel + `.vscode/launch.json` generator/merger for **Python (`debugpy`)**, **Node.js (`--inspect`)**, **Go (`dlv`)**, and **C/C++/Rust (`gdbserver`)**.
  - **Remote Git Status, Log & Diff (`sshAtlas.remoteGit` + `probe git-status|git-log|git-diff`):** Strictly read-only, `--no-ext-diff`, `--no-color`, path/option-injection guarded, contract read-block enforced, and secret-redacted.
  - **Remote Build / Test Task Runner (`sshAtlas.runRemoteTask`):** POSIX-quoted working directory, Prod modal confirmation, dedicated SSH terminal.
- **Single-Screen "Add New SSH Host" Form Webview (`sshAtlas.addHost`):** Replaces 6 sequential `InputBox` popups with one nonce-locked CSP form featuring a `ProxyJump` dropdown, native `IdentityFile` Browse picker (path only, zero passwords), live `~/.ssh/config` preview, inline validation (preserving inputs on error), and post-save X-Ray / Install SSH Key toggles.
- **Track 2 Ecosystem Foundations:**
  - Added Official MCP Registry manifest (`server.json`, schema `2025-12-11`), `COMPATIBILITY.md`, GitHub Issue Templates (`feature_request.md`, `host_compatibility.md`), and live VS Code Marketplace / Open VSX / GitHub Stars / CI badges in READMEs.

## 0.7.0 — 2026-12-31
- **GUI HITL Approval Inbox (`Contracts & Audit`):** Lists persisted `Pending` approval tickets (`appr_*`) with SHA-256 diff-hash tooltip and inline **Approve** (modal confirmation) / **Reject** actions.
- **Native Side-by-Side Diff on `DRIFT_CONFLICT`:** Safe `Ctrl+S` saves that detect out-of-band remote edits now offer **Open Diff**, launching `vscode.diff` via an in-memory read-only `sshatlas-diff:` provider (zero temp files written to disk).
- **Visual Host Vitals Dashboard (CSP-locked, zero-script):** Added `SSH Atlas: Open Host Vitals Dashboard` webview with `default-src 'none'`, HTML escaping, color-coded RAM/swap/root disk meters, `ssh.service` / live `sshd` `oom_score_adj`, `kernel.panic`, `earlyoom`, `logrotate.timer`, `/var/log/btmp`, kernel OOM count, and public WireGuard/firewall metadata.
- **1-Click Zero-Secret MCP Setup:** `Setup Zero-Secret MCP Config...` can now write `.agents/mcp_config.json` directly (with modal overwrite confirmation) or preview in Output Channel.
- **Marketplace positioning polish:** Added honest "Why SSH Atlas vs. Alternatives" comparison table to READMEs.

## 0.6.1 — 2026-12-31
- Switched VS Code Marketplace publishing in `.github/workflows/release.yml` to **zero-PAT OIDC Trusted Publishing** (`@vscode/vsce@^4 --oidc`, least-privilege `id-token: write`).
- Shipped all 4 platform-specific bundled VSIXes (`win32-x64`, `linux-x64`, `darwin-arm64`, `darwin-x64`) cleanly to both **VS Code Marketplace** and **Open VSX Registry** (patch bump following initial manual `win32-x64` `0.6.0` portal upload).

## 0.6.0 — 2026-12-31
- **Zero-setup platform VSIX bundles:** Bundled the matching `ssh-atlas` Rust binary per platform (`win32-x64`, `linux-x64`, `darwin-arm64`, `darwin-x64`), added `resolveBinaryPath()` fallback (explicit `sshAtlas.binaryPath` override → bundled `bin/ssh-atlas[.exe]` → `PATH`), and surfaced a clear `ENOENT` hint.
- **Dual-store CI/CD release pipeline:** Added strict tag/`Cargo.toml`/`package.json`/`CHANGELOG.md` version check, `npm audit --omit=dev`, per-platform VSIX packaging, and automated publishing to **VS Code Marketplace** (`@vscode/vsce`) and **Open VSX Registry** (`ovsx`).
- **Marketplace polish:** Updated `categories` to `["AI", "Visualization", "Other"]` and excluded `media/banner.jpg` from `.vsix` (loaded via GitHub raw URL).
- **20 typed MCP tools (+2 read-only SRE tools):** Added `host_vitals` (RAM/swap/disk, `sysctl`, live SSH `oom_score_adj`, `earlyoom`/`systemd-oomd`/`logrotate.timer`, `/var/log/btmp` size, kernel OOM count) and `net_inspect` (`ip_forward`, `iptables`, `wg show` public metadata only — zero private/preshared keys).
- **Richer `host_list` & denial hints:** Fixed `host_list` (CLI + MCP) to include `env`, `user`, `transport`, and host-key posture; `shell_exec_safe` denials in `Prod`/`Staging` now point to typed read-only tools or HITL approval.
- **Systemd timers, snap, drop-ins & kernel/boot journals:** Added `service_status` `mode` (`units|timers|show|snap`), `journal_tail` `kernel_only` (`-k`) & `boot_offset` (`-b -1`), CLI `probe vitals|net|timers|unit-show|snap-services`, and `Server X-Ray` sections for **Host Vitals**, **Systemd Timers**, and **Firewall & WireGuard**.
- **Expanded preflight validators & policy hardening:** Added `logrotate -d`, `iptables-restore --test` / `ip6tables-restore --test` (dead-man's switch lockout-sensitive), `systemd` drop-in INI check (`/etc/systemd/system/*.d/*.conf`), and `sysctl` syntax check; added `/etc/wireguard/**` to default `read_only` and `/etc/iptables/**`, `/etc/logrotate.d/**`, `/etc/sysctl.d/**` to `require_sudo_preflight`.

## 0.5.0 — 2026-12-30
- Fixed subprocess pipe deadlock (concurrent stdin/stdout/stderr threads), raw-byte `read-raw` (2 MiB cap), and `vscode.Uri.from()` for remote paths with spaces/`#`/`?`/`%`.
- Enforced fail-closed `.ssh-atlas/policy.yaml` validation on ALL MCP tools, `RequireGate` approval checks on `probe write`, fixed `--sudo` staging in root-owned directories, SELinux context preservation, and dead-man's switch arm/disarm on lockout-sensitive files.
- Implemented all 18 typed MCP tools with structural RFC 8259 JSON-RPC 2.0 parser, accurate JSON Schemas, single-use diff-hash-bound `ApprovalBroker`, persisted content-addressed snapshots (`snapshot list|show`, `probe rollback`), and LCS unified diffs.
- Added cross-process locked O(1) tail-seek audit ledger, `\uXXXX` escape round-trip fix, `audit tail|export`, and local zero-TCP IPC daemon (`daemon start|status|restart|stop`).
- Expanded secret redaction (`ASIA*`, `gho_`/`ghu_`/`ghs_`/`ghr_`, `xoxp-`/`xoxa-`/`xoxr-`/`xoxs-`, `npm_`, `pypi-`, URL credentials, YAML/JSON secrets, case-insensitive delimiter neutralization) + `SLO-004` recall corpus test.
- Fixed OpenSSH `Include` expansion, `Host *` inheritance, `Match exec` scoping, `.ssh-atlas/policy.yaml` `/etc/sudoers.d/**`, and `apachectl -t` preflight validator.
- Added `node --test` unit tests, Rust CLI/MCP integration tests, zero-external-crates CI/QA guards, and GitHub Actions release workflow.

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
