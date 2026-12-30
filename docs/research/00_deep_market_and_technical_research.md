# Deep Market, Competitive & Technical Research: Universal Remote SSH Explorer + MCP (`ssh-atlas` [Working Name])

> **Date:** 2026-12-30  
> **Research Scope:** Cross-IDE Remote SSH Explorers, VS Code forks & Marketplace licensing, SSH MCP servers, Linux SysAdmin daily workflows, enterprise bastion/air-gap constraints, OpenSSH 9.8–10.0+ PQC/FIDO2, Windows `ControlMaster` limitations, and architectural reuse of `anilkumar4/intent-contract-vs-ext`.

---

## 1. Executive Thesis

Modern remote infrastructure tooling is fractured across **three incompatible silos**:
1. **Heavy Remote IDEs** (VS Code Remote-SSH, Cursor, Windsurf, JetBrains Gateway) — optimized for coding inside a remote Node/JVM server daemon, legally or technically locked to one editor, bloated on remote hosts, and fragile under enterprise hardening.
2. **Legacy SSH/SFTP Clients & Terminals** (MobaXterm, Termius, Tabby, Wave, WinSCP, `Natizyskunk.sftp`, `vscode-sshfs`) — great for quick file pokes or X11/terminals, terrible at IDE workflows, config safety, diffing, `sudo` editing, drift detection, and AI agent integration.
3. **Naive SSH MCP Servers** (`tufantunc/ssh-mcp`, `classfang/ssh-mcp-server`, ad-hoc scripts) — bolted onto a single AI agent via plaintext `mcp_config.json` credentials, often exposing raw shell execution (`exec("...")`) with weak prompt-injection defenses, zero preflight validation (`nginx -t`, `visudo -c`), no atomic rollback, and no visual IDE explorer.

**The Whitespace Opportunity:**  
Combine the **local-core + MCP + declarative YAML contract** architecture proven in [`anilkumar4/intent-contract-vs-ext`](https://github.com/anilkumar4/intent-contract-vs-ext) with an **agentless-first universal SSH engine** and a **Linux Admin X-Ray Explorer**. One local Rust/Go or Node-bundled daemon + CLI + MCP server powers **every IDE** (VS Code, Cursor, Windsurf, Antigravity, Kiro, Trae, VSCodium, JetBrains, Neovim, Zed) and **every AI agent** (Claude Code, Codex, Gemini CLI, etc.) safely.

---

## 2. Competitive Landscape Matrix

### 2.1 IDE Remote-SSH & Editor Extensions

| Tool / Extension | Architecture | Cross-IDE? | Agentless / Zero Remote Install? | Alpine / Old `glibc` / `noexec` | Windows Multiplexing | `sudo` Safe Edit + Preflight | Config Drift / Rollback | MCP Native | Key Pain Points Found in Research |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **VS Code Remote-SSH** (`ms-vscode-remote.remote-ssh`) | Remote `vscode-server` (Node.js) | No (MS VS Code only) | No (pushes 100s MB) | Fails (`glibc >= 2.28`, `musl` / `noexec` issues) | Relies on buggy Win32 OpenSSH | Workarounds only | No | No | Legally blocked on forks; zombie `node` procs; `~/.vscode-server` disk bloat; breaks on `AllowTcpForwarding no`; air-gap manual tarball required |
| **Open Remote-SSH** (`jeanp413.open-remote-ssh`) | Open-source VS Code remote clone | VSCodium / Open VSX only | No (still pushes server) | Same `glibc`/server wall | Same Win32 SSH issue | No | No | No | Lags MS protocol updates; missing proprietary MS debuggers; namespace confusion on Open VSX |
| **Cursor / Windsurf Remote-SSH** | Custom fork remote daemons (`anysphere.remote-ssh`, etc.) | Single fork only | No (heavier: AI indexers) | Fragile | Same | No | No | Partial (separate MCP) | High RAM/CPU indexing on remote host; slow token streaming over high-latency SSH; shared-account handshake hangs; lockfile orphan cleanup |
| **JetBrains Gateway** | Headless remote JVM backend | JetBrains only | No (multi-GB JVM) | Heavy RAM/glibc | Better custom props | No | No | No | Requires 2–8 GB remote RAM; sluggish boot; paid IDE subscription required |
| **Zed Remote** | Rust client + remote server | Zed only | No (pushes remote server) | Limited arches | Mac/Linux-first | No | No | Separate MCP | Fast, low footprint, but ecosystem & Linux admin tooling are absent |
| **`Natizyskunk.sftp`** | Local copy synced on save | VS Code family | Yes (SFTP) | Yes | N/A | Fails (`EACCES`) | Manual only | No | Silently overwrites remote edits if teammate changed host; poor symlink handling; no service/log/socket explorer |
| **`vscode-sshfs` / `cweijan.vscode-ssh`** | FUSE/virtual FS mount | VS Code family | Yes (SFTP) | Yes | N/A | Limited | No | No | Sluggish Git scanning floods socket; crashes/timeouts on large files; symlink recursion loops |

### 2.2 Terminal & SysAdmin Clients

| Tool | Strength | Where It Lags |
| :--- | :--- | :--- |
| **MobaXterm** | X11 server, SFTP sidebar, Unix toolbox | Windows-only; dated UI; no IDE/MCP integration; no contract/rollback engine; $69 Pro |
| **Termius** | Polished UI, desktop + mobile sync, SFTP | Closed source; $10/mo cloud sync; not an IDE explorer; zero MCP or preflight safety |
| **Wave Terminal** | Rich block UI, inline previews, open source | Electron RAM footprint; terminal-first rather than universal IDE + admin contract layer |
| **Tabby** | Cross-platform, customizable, plugins | Electron heavy; SSH bookmarking only; no admin X-Ray, drift, or MCP |

### 2.3 Existing SSH MCP Servers (2025–2026)

| Project | Strengths | Critical Security / UX Gaps |
| :--- | :--- | :--- |
| **`tufantunc/ssh-mcp`** | Command classification (read/safe/destructive/privileged), RBAC roles, timeout abort, audit logs | Credentials often passed via local CLI/JSON config flags; no IDE explorer; no YAML snapshot/rollback contract; no preflight validators (`nginx -t`, `visudo -c`); no secret redaction pipeline or indirect prompt-injection delimiters documented as core UI |
| **`classfang/ssh-mcp-server`** (`@fangjunjie`) | Rich SFTP file ops (`read-file` offset, `write-file`, `upload`/`download`), regex blacklist/whitelist, zero-install `npx` | Regex allow/deny lists are bypassable by shell tricks (`bash -c`, base64, quoting); permissive defaults if unconfigured; plaintext credentials in MCP config args; strict host-key verification must be manually hardened |
| **`keyhold.dev`** | Best-in-class credential isolation vault, environment separation (`staging` vs `live`), Touch ID HITL approvals | Separate proprietary desktop app ecosystem; narrower DevOps/Linux X-Ray explorer scope; not built around open Git-versioned YAML intent contracts or cross-IDE adapter plugins |
| **Ad-hoc `mcp-ssh` scripts** | Quick prototypes | Raw `exec(cmd)` = instant RCE via indirect prompt injection in logs/READMEs; zero audit trail; credential leaks into LLM context |

---

## 3. Deep Technical Findings That Shape Our Architecture

### 3.1 The Microsoft Marketplace & Open VSX Supply-Chain Fault Line
- While `Code - OSS` is MIT-licensed, Microsoft's Marketplace Terms of Use prohibit third-party forks (Cursor, Windsurf, Antigravity, Kiro, Trae, VSCodium) from consuming official Microsoft extensions including `ms-vscode-remote.remote-ssh`.
- Forks rely on **Open VSX**, where thousands of upstream-recommended namespaces were historically unclaimed—creating a proven **namespace-squatting / RCE supply-chain vector** (documented by Koi Security et al.).
- **Design implication:** Publish our **own verified namespace** simultaneously on Open VSX, VS Code Marketplace, JetBrains Marketplace, Neovim (lazy.nvim/GitHub), Zed, and native binary releases (signed + checksummed + SBOM). Zero dependency on proprietary Microsoft remote APIs.

### 3.2 Enterprise Linux, Edge & Air-Gap Host Realities
- **Old `glibc` / `musl` Alpine / BusyBox:** VS Code Server requires `glibc >= 2.28` and `libstdc++ >= 3.4.25`. Embedded/BusyBox hosts with `glibc` are even misidentified as Alpine (`musl`), crashing with exit code 207. **Solution:** Stay **agentless-first** using standard SFTP + POSIX `/bin/sh` probes (zero remote binaries needed!).
- **`noexec` `/home` & Read-Only Root:** Enterprise STIG/CIS hosts mount `/home` and `/tmp` with `noexec`. **Solution:** Zero remote binary execution required in Core Mode.
- **`AllowTcpForwarding no`:** Hardened bastions block TCP forwarding, deadlocking `vscode-server` tunnels. **Solution:** Core Mode works entirely over standard SSH `exec` + `sftp` subsystems without TCP port forwarding; port forwarding UI is optional and detects server policy gracefully with clear diagnostics.
- **Disk Exhaustion & Zombie Processes:** `~/.vscode-server` eats 500 MB–2 GB per IDE version/fork; abrupt VPN drops leave orphan `node` processes locking sessions. **Solution:** Zero persistent remote daemon in Core Mode; clean channel tear-down + orphan process detector button (`ss`/PID cleanup).
- **Air-Gapped Hosts:** Cannot reach `update.code.visualstudio.com`. **Solution:** Works out-of-the-box on completely offline networks with zero downloads.

### 3.3 The Windows OpenSSH `ControlMaster` Trap + FIDO2 + `ProxyJump`
- Microsoft's Win32 OpenSSH **does not support Unix-domain-socket `ControlMaster` multiplexing** (errors like `getsockname failed: Not a socket`).
- When paired with `ProxyJump` and FIDO2 hardware keys (`ed25519-sk` / `ecdsa-sk`), every file read or command spawns a new SSH handshake and triggers **repeated YubiKey physical touch prompts**, ruining usability on Windows.
- **Design implication:** Implement **application-layer SSH channel multiplexing inside our local core daemon** (single long-lived SSH transport per host, opening cheap parallel SFTP/exec/stream channels over it). This gives macOS, Linux, **and Windows** identical sub-10ms channel latency and single-touch FIDO2 auth!
- For `~/.ssh/config` edge cases (`Match exec`, `ProxyCommand`, `cloudflared`, `aws ssm`, `tailscale ssh`, `tsh`/Teleport), support a **pluggable transport adapter**: native SSH library (`golang.org/x/crypto/ssh` or `russh`) for direct/ProxyJump TCP, plus stdio-bridged `ProxyCommand` / external CLI transport when zero-trust gateways or hardware-key agents require it.

### 3.4 OpenSSH 9.9 / 10.0+ Post-Quantum Cryptography (PQC)
- OpenSSH 9.9 introduced **`mlkem768x25519-sha256`** hybrid post-quantum KEX; **OpenSSH 10.0+ made it the default** and warns on classical fallback (`WarnWeakCrypto`), plus hybrid signatures (`ssh-mldsa44-ed25519`).
- Older bundled SSH libraries throw `no matching key exchange method found` against OpenSSH 10+ hardened hosts.
- **Design implication:** Negotiate modern KEX/ciphers (including ML-KEM hybrid via updated native library or system OpenSSH >= 10 transport fallback), surface a **crypto posture badge** in the UI (e.g. `PQC Hybrid`, `Ed25519-SK`, `Legacy Warn`), and never silently downgrade host-key checking (`StrictHostKeyChecking=yes` default).

### 3.5 Security Threats Unique to SSH + MCP (OWASP LLM / MCP Top 10)
1. **Indirect Prompt Injection (IPI):** Reading a poisoned server log, `README`, or container output tricks the LLM into running destructive commands or exfiltrating secrets.
2. **Command Injection via Raw Shell Tools (`MCP05`):** Generic `exec("...")` or unescaped string interpolation turns parameterized calls into RCE (e.g., `$(...)` subexpressions, `CVE-2026-119025` class flaws on Windows/PowerShell).
3. **Token/Credential Exposure (`MCP01`):** Plaintext SSH keys/passwords in `mcp_config.json`, or reading `.env` / `~/.ssh/id_*` / cloud tokens directly into LLM context.
4. **Confused Deputy & Tool Poisoning:** Agent abuses a trusted prod SSH connection to pivot onto unintended hosts or modify `/etc/sudoers`.
5. **Lack of Rollback & Lockout Risk:** AI modifies `sshd_config` or `nftables`/`ufw` and instantly locks the admin out permanently.

---

## 4. Mapping the `intent-contract-vs-ext` Pattern to Remote Infrastructure

From inspecting the user's existing [`anilkumar4/intent-contract-vs-ext`](https://github.com/anilkumar4/intent-contract-vs-ext) repository and its live integration in `karpilot-tax-ai/.intent/`:

| `intent-contract-vs-ext` Concept (Local Git Repos) | `ssh-atlas` Equivalent (Remote Linux Infrastructure) | Why This Is Uniquely Powerful |
| :--- | :--- | :--- |
| Bundled local Node/CLI + `mcp-server.js` + VS Code ext | Single local daemon/CLI + MCP server + thin adapters for ALL IDEs | One engine, zero remote bloat, works in VS Code, Cursor, Windsurf, Antigravity, JetBrains, Neovim, Zed, Claude Code, Codex |
| `.intent/policy.yaml` + `default.yaml` (`schema_version: 2`, `extends`) | `.ssh-atlas/policy.yaml` + `prod.yaml` + `task.yaml` | Git-versioned infrastructure guardrails (scope globs, `read_only`, env tier, forbidden ops, `allow_exceptions`) |
| Git tree baseline capture (`.intent/.state.json`) | Remote file/unit SHA-256 baseline snapshot (content-addressed local store) | Track every remote config change before/after edits — even on hosts **without Git** |
| Post-write violation reporting + Restore Baseline | **Preflight** (`nginx -t`, `visudo -c`, `sshd -t`) + **Dead-Man's Switch** + **Atomic Rollback** | Stops lockouts and outages *before* reload; instant restore if health probe fails |
| `get_active_contract` / `verify_intent_contract` / `get_qa_impact` | `get_active_host_contract` / `plan_remote_change` / `verify_remote_contract` / `rollback_remote_snapshot` / `get_host_health_impact` | Seamless symmetry with existing AISDLC hooks & developer muscle memory |
| `.agents/rules/` + `.agents/mcp_config.json` | Auto-generated safe MCP config (**zero secrets!**) + agent rule snippet | Plug-and-play across AI coding harnesses |

---

## 5. Top 7 Creative Differentiators ("Why People Will Switch")

1. **Zero-Lockout Dead-Man's Switch:** Editing `sshd_config`, `ufw`/`nftables`, or `sudoers` automatically snapshots the file, runs `sshd -t`/`visudo -c`, starts a reversible server-side rollback timer (e.g., 60s), and waits for a *new* SSH probe confirmation before committing. If you disconnect, the server heals itself.
2. **Server X-Ray Sidebar (Not Just Files):** Unified visual tree for **Files (symlink/SELinux/mode badges)**, **Systemd Units & Timers + live `journald`**, **Docker/Podman (rootless-aware)**, and **Listening Sockets (`ss -tulpn` → PID → Unit/Container → 1-click Port Forward)**.
3. **Interactive SSH Config & Bastion Hop Graph:** Parses `~/.ssh/config` + `Include` + `Match` + `ProxyJump` into a live topology graph showing latency, key type, FIDO2 requirement, PQC status (`mlkem768x25519-sha256`), and `AllowTcpForwarding` capability.
4. **Optimistic Concurrency + Atomic `sudo` Save:** Reads remote SHA-256/mtime on open; before saving, checks if a teammate edited the file and opens a 3-way diff instead of silently clobbering. Saves root-owned files cleanly via staged temp file + preflight validator + `sudo` atomic `mv` preserving owner/mode/SELinux context.
5. **Ranged Large-File & Live Log Tailer:** Reads 50 GB logs using SFTP byte-range windowing and virtual scrolling — zero RAM spike, zero IDE freeze, inline regex/severity filter, and automatic secret masking before AI handoff.
6. **Multi-Host Fleet Diff & Canary Broadcast:** Compare `/etc/nginx/**`, kernel versions, or failed systemd units across `web-01..web-12` side-by-side; apply approved changes canary-first (1 host → health check → remaining hosts, halt on first error).
7. **Contract-Gated MCP With Zero Secrets in Context:** AI agents never touch raw private keys or unrestricted root shells. Every mutation flows through typed tools, HITL approval tiers, streaming secret redaction, `<untrusted_remote_data>` boundaries, and a hash-chained audit ledger.

---

## 6. Key Open Questions for Stakeholder (User) Sign-Off Before Gate A

1. **Product Name:** Keep working name `ssh-atlas` or choose another name (e.g., `bastion-contract`, `ssh-contract`, `opsbridge`)?
2. **Core Daemon Language:** **Go** (single static cross-platform binary, first-class `crypto/ssh`, easy packaging for CLI/MCP/Windows/macOS/Linux, ~10–15 MB) vs **Rust** (`russh` — fastest, tiny memory, steeper contributor curve) vs **TypeScript/Node** (matches `intent-contract-vs-ext` codebase directly, fast VS Code bundling, weaker native PQC/Windows FIDO2 story)? *(ADR-001 recommends **Go** with optional OpenSSH fallback transport, with full comparison table.)*
3. **Distribution & Licensing:** MIT / Apache-2.0 open-core + optional Pro team features (shared encrypted inventory, SSO/RBAC audit export), or 100% MIT open source?
4. **Phase 1 IDE Order:** Start with **VS Code / Open VSX adapter** (covers VS Code, VSCodium, Cursor, Windsurf, Antigravity, Kiro, Trae in **one build**!) + **universal CLI/MCP**, then **JetBrains**, **Neovim**, and **Zed** in Phase 2?
