# Architecture & ADRs (`02_architecture_and_adrs.md`)

> **Owner Persona:** `aisdlc-architect-outcome-lead`  
> **Mode:** `greenfield`  
> **Status:** Gate A **APPROVED** (2026-12-30) — Active `v0.9.0` Core Locked to **Zero-External-Crate Rust (`std`-only)** *(external `russh`/`tokio` crates deferred; see `AGENTS.md`)*
> **Linked Docs:** [`01_prd_and_backlog.md`](01_prd_and_backlog.md) · [`05_security_and_compliance.md`](05_security_and_compliance.md)

---

## 1. Non-Functional Requirement (NFR) Targets

| ID | Attribute | Target | Measurement Method | Linked REQ |
| :--- | :--- | :--- | :--- | :--- |
| NFR-001 | Remote host footprint | **0 bytes installed**, **0 persistent remote daemons**, < 5 MB transient RSS during POSIX probes | Docker Alpine/Debian test harness inspecting `/home` and `ps aux` | REQ-002 |
| NFR-002 | Cold connect latency (local daemon warm) | p95 < 800 ms direct LAN, p95 < 1.8 s single-hop `ProxyJump` | Automated benchmark suite against `sshd` container | REQ-003 |
| NFR-003 | Multiplexed channel latency | p95 < 30 ms for `fs.stat` / `service.status` on active transport | Load test running 50 concurrent channels over 1 SSH socket | REQ-003 |
| NFR-004 | Large-file log tailing memory | < 50 MB local daemon RSS reading a 10 GB remote log | Streaming SFTP byte-range benchmark | REQ-008 |
| NFR-005 | Contract evaluation overhead | < 5 ms p99 local policy decision before any remote write | Rust criterion benchmark (`cargo bench`) with 100 globs | REQ-004, REQ-005 |
| NFR-006 | Secret redaction accuracy | >= 99% recall on known key/token corpus (AWS, GCP, GitHub, PEM, JWT, `.env`) with < 2 ms/64 KB overhead | Deterministic redaction corpus test (`TC-11`) | REQ-010 |
| NFR-007 | Cross-OS parity | Identical multiplexing, FIDO2, and PQC behavior on Windows 10/11, macOS (arm64/amd64), Linux (amd64/arm64) | CI matrix integration tests (`INFRA-002`) | REQ-001, REQ-003 |
| NFR-008 | Availability / crash recovery | Daemon restarts cleanly < 500 ms with zero corrupted SQLite/JSONL audit records | Crash-kill resilience test (`TC-15`) | REQ-011 |

---

## 2. System Context & Container Diagram (C4)

```mermaid
flowchart LR
  subgraph UserMachine["Developer / Admin Workstation (Windows / macOS / Linux)"]
    subgraph IDEs["Thin IDE Adapters (No Remote Bloat)"]
      VSCode["VS Code / Open VSX\n(Cursor, Windsurf, Antigravity,\nVSCodium, Kiro, Trae)"]
      JB["JetBrains Plugin\n(v1.1)"]
      NV["Neovim / Zed\n(v1.1)"]
      CLI["ssh-atlas CLI / TUI"]
    end

    subgraph Agents["AI Coding Agents (MCP Clients)"]
      CC["Claude Code / Codex /\nGemini CLI / Cursor Agent"]
    end

    subgraph Core["Local Core Engine (Single Static Binary: ssh-atlas)"]
      MCP["MCP Server\n(stdio JSON-RPC)"]
      Daemon["ssh-atlasd\n(Local Named Pipe / Unix Socket)"]
      Contract["Contract Engine\n(.ssh-atlas/*.yaml)"]
      Safety["Preflight, Secret Redactor &\nIPI Boundary Shield"]
      HITL["HITL Approval Broker\n(IDE Toast / CLI Prompt)"]
      Mux["SSH Multiplexer Pool\n+ Transport Adapters"]
      Store[("Local State Store\nSQLite + Content-Addressed\nSnapshots + Hash-Chained JSONL")]
    end

    Keychain["OS Keychain / ssh-agent /\nWin32 Named Pipe / FIDO2"]
  end

  subgraph Targets["Remote Linux Infrastructure (Agentless)"]
    Direct["Linux Hosts\n(Ubuntu/RHEL/CentOS7/\nAlpine/BusyBox/ARM)"]
    Bastion["Bastion / ProxyJump /\nAir-Gapped VLAN"]
    ZT["Zero-Trust Gateways\n(Tailscale / Cloudflare /\nAWS SSM / Teleport)"]
  end

  VSCode --> Daemon
  JB --> Daemon
  NV --> Daemon
  CLI --> Daemon
  CC -->|"stdio (zero secrets)"| MCP
  MCP --> Daemon
  Daemon --> Contract
  Daemon --> Safety
  Daemon --> HITL
  Daemon --> Mux
  Daemon --> Store
  Mux --> Keychain
  Mux -->|"SFTP + POSIX /bin/sh\n(PQC mlkem768x25519)"| Direct
  Mux -->|"ProxyJump / Stdio ProxyCommand"| Bastion
  Mux -->|"External CLI Transport"| ZT
```

---

## 3. Critical Flow Sequence: Contract-Gated Remote Edit with Dead-Man's Switch

```mermaid
sequenceDiagram
  participant A as AI Agent (MCP) or IDE User
  participant D as ssh-atlasd (Local Core)
  participant C as Contract & Policy Engine
  participant H as HITL Approval Broker
  participant S as Remote Linux Host (Agentless)
  participant L as Audit Ledger (JSONL)

  A->>D: fs_write_atomic(host, path, content, expected_sha256)
  D->>C: Evaluate .ssh-atlas/policy.yaml + env tier
  alt Violates read_only or forbidden rule
    C-->>D: DENY (CONTRACT_VIOLATION)
    D->>L: Append DENIED record (prev_hash)
    D-->>A: Error CONTRACT_VIOLATION
  else Allowed with plan-diff / approval
    D->>S: stat + sha256sum path (optimistic lock check)
    S-->>D: current_sha256
    alt current_sha256 != expected_sha256
      D-->>A: Error DRIFT_CONFLICT (3-way diff returned)
    else Baseline matches
      D->>D: Save local content-addressed snapshot + compute unified diff
      D->>H: Request human approval (diff + preflight plan + risk tier)
      H-->>D: APPROVED (actor, timestamp)
      D->>S: Stage temp file (mktemp) via SFTP / sudo tee
      D->>S: Run preflight (nginx -t / visudo -c / sshd -t / etc.)
      alt Preflight fails
        S-->>D: Non-zero exit + stderr (redacted)
        D->>S: Remove staged temp file
        D->>L: Append PREFLIGHT_FAILED record
        D-->>A: Abort (live config untouched)
      else Preflight passes
        opt SSH / firewall file
          D->>S: Arm dead-man's switch timer (e.g. 60s auto-revert)
        end
        D->>S: Atomic mv preserving uid/gid/mode/SELinux context
        D->>S: Verify SHA-256 + optional reload/health probe
        opt Dead-man's switch armed
          D->>S: Open fresh SSH probe & disarm timer
        end
        D->>L: Append APPLIED record (pre_sha, post_sha, prev_hash)
        D-->>A: 200 OK (snapshot_id, redacted output, audit_seq)
      end
    end
  end
```

---

## 4. Data & Local Storage Boundaries (ER Diagram)

```mermaid
erDiagram
  HOST_PROFILE ||--o{ SNAPSHOT : has
  HOST_PROFILE ||--o{ AUDIT_ENTRY : logs
  CONTRACT_FILE ||--o{ HOST_PROFILE : governs
  SNAPSHOT ||--o| APPROVAL_RECORD : referenced_by

  HOST_PROFILE {
    string alias PK
    string env_tier "dev|staging|prod"
    string transport "native_ssh|openssh_stdio|proxy_cmd"
    string kex_posture "pqc_hybrid|classical|legacy"
    string host_key_fingerprint
    datetime last_seen
  }
  CONTRACT_FILE {
    string id PK
    string tier "policy|group|task"
    int schema_version
    string yaml_sha256
    string extends_ref
  }
  SNAPSHOT {
    string snapshot_id PK
    string host_alias FK
    string remote_path
    string sha256_blob_ref
    string uid_gid_mode_selinux
    datetime captured_at
  }
  APPROVAL_RECORD {
    string approval_id PK
    string actor "human_ui|human_cli|auto_dev"
    string decision "approved|rejected|expired"
    string diff_sha256
    datetime decided_at
  }
  AUDIT_ENTRY {
    int seq PK
    string prev_hash
    string entry_hash
    string caller "ide|cli|mcp:<client>"
    string tool_name
    string host_alias FK
    string outcome "ok|denied|conflict|preflight_fail|rolled_back"
    string pre_sha256
    string post_sha256
  }
```

---

## 5. Architecture Decision Records (`ADR-*`)

### ADR-001: Local Core Daemon Language — Rust Static Binary (`russh` + `tokio`)
- **Status:** Accepted (Gate A Approved 2026-12-30; *active `v0.9.0` core implements zero-external-crate `std`-only Rust per `AGENTS.md` — `russh`/`tokio`/`rmcp` deferred*)
- **Context:** Needs a single futuristic, memory-safe, zero-GC cross-platform local core (`REQ-001`, `REQ-003`, `NFR-007`) with zero external runtime deps, minimal footprint (< 10 MB RAM, 3–8 MB binary), strong async SSH/SFTP multiplexing, Win32 named-pipe support, official MCP SDK (`rmcp`), and clean future WASM plugin sandboxing.
- **Options Considered:**
  1. **Rust (`russh` + `tokio` + `rmcp`):** Compile-time memory safety, zero GC, smallest binary/RAM, best async tunnel throughput, native Win32 named pipes (`tokio::net::windows::named_pipe`), natural fit for future WASM plugins.
  2. **Go (`golang.org/x/crypto/ssh` + `go-winio`):** Fast compile, native `mlkem768x25519` + `ssh-mldsa44-ed25519` out of the box, slightly larger GC runtime (~15 MB).
  3. **TypeScript/Node.js (`ssh2`):** Matches `intent-contract-vs-ext` directly; weaker multi-IDE packaging & crypto/FIDO2 ergonomics.
- **Decision & Rationale:** Choose **Rust** for `ssh-atlas` core daemon + CLI + MCP server (matching modern systems tooling like Zed, `uv`, and `ruff`). Ship a thin **TypeScript** extension for VS Code/Open VSX that spawns/connects to the bundled platform binary. Pair with `ADR-003` hybrid OpenSSH stdio fallback so OpenSSH 10+ PQC (`mlkem768x25519-sha256`), `Match exec`, and cloud zero-trust transports work immediately while native `russh` PQC features mature.
- **Consequences & Reversibility:** Slightly steeper contributor learning curve and longer release compile times; mitigated by clean crate modularization and prebuilt signed cross-platform binaries. Thin JSON-RPC IPC boundary (`ADR-004`) keeps IDE adapters 100% decoupled.

### ADR-002: Agentless-First Execution (SFTP + POSIX `/bin/sh` Probes)
- **Status:** Accepted (core differentiator)
- **Context:** `REQ-002`, `NFR-001` — VS Code Remote-SSH fails on Alpine (`musl`), old `glibc`, BusyBox, `noexec` `/home`, air-gapped hosts, read-only rootfs, and `AllowTcpForwarding no`, and leaves zombie Node processes.
- **Options Considered:**
  1. **Push remote binary/daemon (like VS Code/Zed/JetBrains):** Rich watching & LSP, breaks constrained/hardened hosts.
  2. **Agentless-first SFTP + POSIX `/bin/sh` probes:** Zero remote install, universal compatibility, zero disk bloat, zero zombie processes. *(Optional opt-in sidecar deferred to post-v1.1 if ever requested.)*
- **Decision & Rationale:** Option 2. Every X-Ray pane (`Files`, `systemd`/`journald`, `docker`/`podman`, `ss`) uses minimal POSIX commands with graceful capability detection (e.g., if `systemctl` missing on Alpine OpenRC, show OpenRC/disabled badge instead of crashing).
- **Consequences & Reversibility:** File watching uses smart polling / on-focus refresh instead of remote `inotify` daemons; keeps host load near zero.

### ADR-003: Hybrid Pluggable SSH Transport (Native Multiplexed Pool + System OpenSSH Fallback)
- **Status:** Accepted (active `v0.9.0` transport router + OpenSSH stdio bridge; native `russh` pool deferred)
- **Context:** `REQ-003` — Need Win32 multiplexing, single-touch FIDO2, OpenSSH 10+ PQC (`mlkem768x25519-sha256`), `Match exec`, and zero-trust CLI gateways (Tailscale SSH, Cloudflare `cloudflared`, AWS SSM, Teleport `tsh`).
- **Options Considered:**
  1. **Pure Rust `russh` only:** Great async multiplexing, lags exotic `Match exec`, SSM/Teleport plugins, and newest OpenSSH PQC features until upstream crates land.
  2. **Wrap system `ssh` binary only:** Instant PQC/FIDO2/gateway compatibility, **broken `ControlMaster` multiplexing on Windows** and spawns slow subprocesses.
  3. **Hybrid transport router:** Default to pooled native Rust `russh` transport with application-layer channel multiplexing (fixes Windows!). Automatically route through a stdio-bridged `ProxyCommand` / system OpenSSH >= 9.9 transport when a host uses `Match exec`, `cloudflared`, `aws ssm`, `tsh`, or requires `mlkem768x25519-sha256` negotiation not yet enabled in `russh`.
- **Decision & Rationale:** Option 3 delivers 100% compatibility *and* sub-30ms Windows multiplexing without compromise.
- **Consequences & Reversibility:** Transport interface has 2 clean implementations behind one `Session` abstraction.

### ADR-004: Unified Local IPC Protocol (JSON-RPC 2.0 over Unix Socket / Win32 Named Pipe) + Separate MCP Stdio Shim
- **Status:** Accepted
- **Context:** `REQ-001`, `REQ-009` — Multiple IDE windows + AI agents may inspect the same host simultaneously; sharing one daemon shares SSH multiplexed connections, snapshots, and the HITL approval broker.
- **Options Considered:**
  1. **Localhost TCP HTTP port:** Vulnerable to local port conflicts, SSRF, or cross-user access without careful bearer tokens.
  2. **OS-permissioned Unix domain socket (`0600`) / Win32 Named Pipe (current-user SID ACL):** Zero open TCP ports, kernel-enforced same-user isolation, clean framing.
- **Decision & Rationale:** Option 2. `ssh-atlas mcp` runs as a lightweight stdio MCP server talking to `ssh-atlasd` over the same IPC socket, ensuring MCP and IDE share one live session, contract cache, and audit ledger.
- **Consequences & Reversibility:** Versioned IPC envelope (`protocol_version: 1`) prevents adapter drift.

### ADR-005: Remote Contract Engine Mirrors `intent-contract-vs-ext` Schema v2
- **Status:** Accepted
- **Context:** `REQ-004`, `REQ-005`, `REQ-006` — Reuse the user's proven tiered YAML contract mental model (`policy` → `group` → `task`, `extends`, `read_only`, `forbid`, `allow_exceptions`) for remote infrastructure.
- **Options Considered:**
  1. **Custom JSON/Rego/OPA policy language:** Powerful, steep learning curve for solo devs/admins.
  2. **YAML v2 tiered contracts (`.ssh-atlas/`):** Human-readable, Git-versioned, instant familiarity for `intent-contract-vs-ext` users, deterministic Rust evaluation (< 5 ms).
- **Decision & Rationale:** Option 2. Strict schema validation with fail-closed default on parse errors (never silently allow prod writes on malformed YAML!).
- **Consequences & Reversibility:** Contract evaluator is a pure side-effect-free package (`internal/contract`) easily unit-tested.

### ADR-006: Fail-Closed MCP Security Pipeline (Typed Tools + Redaction + IPI Delimiters + Hash-Chained Audit)
- **Status:** Accepted
- **Context:** `REQ-009`, `REQ-010`, `REQ-011` — Mitigates OWASP LLM/MCP risks (`SEC-001..SEC-006`).
- **Options Considered:**
  1. **Raw `exec` + regex blacklist (like community MCPs):** Trivially bypassed (`base64 -d | sh`, subshells).
  2. **Typed parameterized tools + env HITL gates + streaming secret scrubber + `<untrusted_remote_data>` wrapper + hash-chained JSONL:** Defense-in-depth independent of LLM compliance.
- **Decision & Rationale:** Option 2. Raw `shell_exec_safe` is **disabled by default in `prod`**, requires explicit contract opt-in + human approval, and forbids shell interpolation on typed tools (strictly passed via validated args/argv arrays or single-quoted POSIX escaping).
- **Consequences & Reversibility:** Slightly more verbose tool catalog (`20` typed tools), dramatically safer UX.
