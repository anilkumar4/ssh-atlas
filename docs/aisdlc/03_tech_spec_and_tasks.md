# Technical Spec & PR Plan (`03_tech_spec_and_tasks.md`)

> **Owner Persona:** `aisdlc-tech-lead`  
> **Mode:** `greenfield`  
> **Status:** Ready for Post-Gate-A Execution (`aisdlc-software-engineer` handoff)  
> **Linked Docs:** [`01_prd_and_backlog.md`](01_prd_and_backlog.md) · [`02_architecture_and_adrs.md`](02_architecture_and_adrs.md) · [`05_security_and_compliance.md`](05_security_and_compliance.md)

---

## 1. Module Layout & Conventions

```text
ssh-atlas/
├── Cargo.toml                      # Rust workspace (MIT license, edition 2024)
├── crates/
│   ├── ssh-atlas-core/             # Shared typed errors, protocol models, constants
│   ├── ssh-atlas-ipc/              # JSON-RPC 2.0 over Unix socket (0600) / Win32 Named Pipe (ADR-004)
│   ├── ssh-atlas-sshconfig/        # ~/.ssh/config parser (Include, Match, ProxyJump, ProxyCommand, graph export)
│   ├── ssh-atlas-transport/        # Hybrid SSH pool (russh + tokio + OpenSSH stdio bridge) (ADR-003)
│   ├── ssh-atlas-probe/            # Agentless POSIX /bin/sh probes (fs, systemd, journald, docker/podman, ss) (ADR-002)
│   ├── ssh-atlas-contract/         # Pure YAML v2 contract parser/evaluator (.ssh-atlas/*.yaml) (ADR-005)
│   ├── ssh-atlas-snapshot/         # Content-addressed SHA-256 backups, 3-way drift diff, rollback
│   ├── ssh-atlas-preflight/        # Config validators (nginx -t, visudo -c, sshd -t, etc.) + dead-man's switch
│   ├── ssh-atlas-redact/           # Streaming secret redactor + <untrusted_remote_data> wrapper (ADR-006)
│   ├── ssh-atlas-approval/         # HITL approval broker (look-only | plan-diff | approve | auto-exec)
│   ├── ssh-atlas-audit/            # Append-only hash-chained JSONL ledger + verifier + exporter
│   ├── ssh-atlas-mcp/              # Stdio MCP server (rmcp) exposing typed parameterized tools (zero secrets)
│   ├── ssh-atlas-fleet/            # Multi-host drift diff & v1.1 canary broadcast
│   └── ssh-atlas/                  # Single static Rust binary CLI: daemon | mcp | host | contract | audit | fleet | doctor
├── adapters/
│   ├── vscode-open-vsx/            # Thin TypeScript extension (VS Code, Cursor, Windsurf, Antigravity, VSCodium, Kiro, Trae)
│   ├── jetbrains/                  # Thin Kotlin plugin (v1.1)
│   ├── neovim/                     # Thin Lua plugin (v1.1)
│   └── zed/                        # Thin Rust extension (v1.1)
├── test/
│   └── testbed/                    # Docker Compose SSH matrix (Ubuntu, Alpine musl, old glibc, noexec, AllowTcpForwarding no)
├── .ssh-atlas/                     # Example self-hosted policy.yaml + dev/prod contract templates
└── docs/
    ├── research/
    └── aisdlc/
```

- **Conventions:** Rust 2024 edition (`stable`), `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `unsafe_code = "forbid"` in policy/mcp/redact crates, typed `thiserror` error taxonomy (`CONTRACT_VIOLATION`, `DRIFT_CONFLICT`, `PREFLIGHT_FAILED`, `APPROVAL_DENIED`, `APPROVAL_TIMEOUT`, `TRANSPORT_UNAVAILABLE`, `HOST_KEY_MISMATCH`, `CAPABILITY_MISSING`).
- **TypeScript Adapter (`adapters/vscode-open-vsx`):** Strict TS, `esbuild` bundle, zero SSH logic in TS — delegates strictly to `ssh-atlasd` IPC.
- **No Raw Shell Interpolation Rule:** Every POSIX probe passes untrusted names/paths strictly as positional argv (`sh -c '... "$1" ...' _ "$arg"`) or validates strict regex allowlists (`^[a-zA-Z0-9._@:-]+$`).

---

## 2. Interface & Contract Schemas

### 2.1 `.ssh-atlas/policy.yaml` (Schema v2 — Mirrors `intent-contract-vs-ext`)
```yaml
schema_version: 2
tier: policy
name: prod-safety-policy
env_defaults:
  dev:
    approval: auto-exec
    shell_exec_safe: enabled
  staging:
    approval: plan-diff
    shell_exec_safe: approval_required
  prod:
    approval: approve
    shell_exec_safe: disabled
hosts:
  - match: "prod-*"
    env: prod
    transport: auto          # auto | native | openssh_stdio
    dead_man_switch_sec: 60
scope:
  read_only:
    - "/var/lib/postgresql/**"
    - "/etc/shadow"
    - "**/.ssh/id_*"
  require_sudo_preflight:
    - "/etc/nginx/**"
    - "/etc/ssh/sshd_config"
    - "/etc/sudoers*"
    - "/etc/systemd/system/**"
    - "/etc/nftables.conf"
redaction:
  enabled: true
  block_raw_key_reads: true
allow_exceptions: false
```

### 2.2 Typed MCP Tool Surface (`ssh-atlas mcp`)
| Tool Name | Tier | Parameters (Strict JSON Schema) | Output Wrapper |
| :--- | :--- | :--- | :--- |
| `host_list` | Read | `{env?: string}` | Structured JSON (aliases, env, PQC posture — zero secrets) |
| `host_graph` | Read | `{}` | Bastion hop topology edges + health |
| `get_active_host_contract` | Read | `{host: string}` | Resolved YAML policy + env rules |
| `fs_list` | Read | `{host, path, follow_symlinks?: bool}` | Entries w/ mode, uid/gid, SELinux, symlink target |
| `fs_read_range` | Read | `{host, path, offset: int, max_bytes: int}` | Redacted + `<untrusted_remote_data>` + `sha256` |
| `fs_diff` | Read | `{host, path, proposed_content?: string, snapshot_id?: string}` | Unified diff |
| `plan_remote_change` | Read | `{host, path, content, use_sudo?: bool}` | Contract verdict + diff + preflight plan |
| `fs_write_atomic` | Mutate | `{host, path, content, expected_sha256, use_sudo?: bool, approval_id?: string}` | `snapshot_id`, `post_sha256`, `audit_seq` |
| `verify_remote_contract` | Read | `{host, snapshot_id?: string}` | Drift & contract findings JSON |
| `rollback_remote_snapshot` | Mutate | `{host, snapshot_id}` | Restored `sha256`, `audit_seq` |
| `service_status` | Read | `{host, unit?: string}` | `systemd`/OpenRC units & failed highlights |
| `service_action` | Mutate | `{host, unit, action: "restart"\|"reload"\|"start"\|"stop"}` | HITL gated, post-action health status |
| `journal_tail` | Read | `{host, unit?, since?, lines: int, grep?}` | Redacted + `<untrusted_remote_data>` |
| `container_list` / `container_logs` | Read | `{host, runtime?: "auto"\|"docker"\|"podman", id?, tail?}` | Rootless badge, redacted logs |
| `ports_inspect` | Read | `{host}` | `ss -tulpn` mapped to PID/unit/container |
| `get_host_health_impact` | Read | `{host, window_sec?: int}` | Failed units, recent config snapshots, errors |
| `shell_exec_safe` | Gated | `{host, command}` | Disabled in `prod` by default; HITL gated |

### 2.3 Local Audit Ledger Entry (Append-Only Hash-Chained JSONL)
```json
{"seq":42,"ts":"2026-12-30T11:00:00Z","prev_hash":"sha256:...","caller":"mcp:claude-code","actor":"human_ui","tool":"fs_write_atomic","host":"prod-web-01","path":"/etc/nginx/nginx.conf","outcome":"ok","pre_sha256":"...","post_sha256":"...","snapshot_id":"snap_01J...","approval_id":"appr_01J...","entry_hash":"sha256:..."}
```

---

## 3. Ordered PR Task Breakdown (`TASK-*`)

> **Execution Guard (`aisdlc-software-engineer`):** Do NOT begin `TASK-001` until Gate A is approved. Once approved, execute strictly in dependency order, running unit/integration tests + `pr-security-auditor` on each PR diff.

| Task ID | Linked US / ADR / REQ | Files Touched | Change Summary | Required Tests | Depends On |
| :--- | :--- | :--- | :--- | :--- | :--- |
| TASK-001 | US-001, ADR-001, ADR-004, REQ-001 | `Cargo.toml`, `LICENSE`, `crates/ssh-atlas/src/main.rs`, `crates/ssh-atlas-core/*`, `crates/ssh-atlas-ipc/*` | Scaffold MIT Rust workspace, CLI subcommands (`daemon`, `mcp`, `host`, `contract`, `audit`, `fleet`, `doctor`), versioned JSON-RPC 2.0 Unix socket / Win32 Named Pipe IPC daemon. | Unit tests for IPC framing, permissions (`0600`), restart recovery. | Gate A |
| TASK-002 | US-003, ADR-003, REQ-003 | `crates/ssh-atlas-sshconfig/*`, `crates/ssh-atlas-transport/*` | Parse `~/.ssh/config` (`Include`, `Match`, `ProxyJump`, `ProxyCommand`); build native `russh` multiplexed pool + system OpenSSH stdio fallback + `StrictHostKeyChecking=yes` + PQC posture detection. | Multi-hop, Win32 named pipe, `ed25519-sk` agent reuse, host-key mismatch tests. | TASK-001 |
| TASK-003 | US-002, ADR-002, REQ-002 | `crates/ssh-atlas-probe/src/fs.rs`, `crates/ssh-atlas-probe/src/sys.rs` | Implement agentless POSIX `/bin/sh` + SFTP probes for file listing (symlink-safe), ranged large-file read, `systemd`/OpenRC, `journald`, `docker`/`podman`, `ss -tulpn`. | Docker matrix tests (Alpine `musl`, `noexec`, `AllowTcpForwarding no`, 1 GB ranged tail). | TASK-002 |
| TASK-004 | US-004, ADR-005, REQ-004 | `crates/ssh-atlas-contract/*`, `.ssh-atlas/policy.yaml` | Implement YAML v2 contract parser, `extends` inheritance, env tiers, fail-closed validation, glob matching (`read_only`, `require_sudo_preflight`). | Table-driven unit tests + malformed YAML fail-closed tests. | TASK-001 |
| TASK-005 | US-005, US-007, REQ-005, REQ-007 | `crates/ssh-atlas-snapshot/*`, `crates/ssh-atlas-probe/src/write.rs` | Content-addressed SHA-256 local snapshot store, optimistic concurrency check, 3-way diff, atomic temp-file swap + `sudo` preserving uid/gid/mode/SELinux, rollback. | Drift conflict (`DRIFT_CONFLICT`), `sudo` mode preservation, SHA rollback test. | TASK-003, TASK-004 |
| TASK-006 | US-006, REQ-006 | `crates/ssh-atlas-preflight/*` | Auto-detect & run `nginx -t`, `visudo -c`, `sshd -t`, `systemd-analyze verify`, `caddy validate`, `haproxy -c`, `docker compose config`; dead-man's switch timer + fresh SSH probe disarm. | Broken config abort test; simulated lockout auto-revert test. | TASK-005 |
| TASK-007 | US-011, ADR-006, REQ-011 | `crates/ssh-atlas-audit/*` | Append-only hash-chained JSONL ledger, `audit verify`, `audit export`, crash-safe atomic flush. | Tamper detection test, concurrent append lock test. | TASK-001 |
| TASK-008 | US-010, ADR-006, REQ-010 | `crates/ssh-atlas-redact/*`, `crates/ssh-atlas-approval/*` | Streaming secret redactor (AWS/GCP/GitHub/PEM/JWT/`.env`), `<untrusted_remote_data>` wrapper, HITL approval broker w/ timeout & diff hash binding. | Redaction recall corpus (>=99%), expired/tampered approval rejection test. | TASK-004, TASK-007 |
| TASK-009 | US-009, ADR-006, REQ-009 | `crates/ssh-atlas-mcp/*` | Stdio MCP server (`rmcp`) exposing all typed tools over `ssh-atlasd` IPC; `ssh-atlas mcp init` emitting zero-secret `.agents/mcp_config.json` + rule snippet. | MCP schema tests, prompt-injection payload test, prod `shell_exec_safe` block test. | TASK-003, TASK-006, TASK-008 |
| TASK-010 | US-008, REQ-008 | `adapters/vscode-open-vsx/*` | Thin VS Code / Open VSX extension: Host & Bastion Graph view, Server X-Ray (`Files`, `Systemd/Journal`, `Containers`, `Sockets`), ranged log viewer, HITL approval toast, 3-way diff, sudo save action. | Extension host integration tests + Open VSX packaging verification. | TASK-002, TASK-006, TASK-009 |
| TASK-011 | US-012, REQ-012 | `crates/ssh-atlas-fleet/*` | Multi-host drift diff engine (MVP) and canary rollout engine (v1.1) halting on first failed health probe. | 3-node drift test + canary halt-on-error test. | TASK-005 |
| TASK-012 | US-001, REQ-001 | `adapters/jetbrains/*`, `adapters/neovim/*`, `adapters/zed/*` | Phase 2 thin adapters consuming `ssh-atlasd` JSON-RPC v1 protocol. | Shared contract compatibility tests across adapters. | TASK-010 |

---

## 5. Implemented `v0.5.0` Hardening & Full Surface (Zero-Dep Core)
- `crates/ssh-atlas-transport/src/runner.rs`: Concurrent deadlock-free stdin/stdout/stderr collection, raw-byte `read-raw` (2 MiB cap), child kill on truncation, hardened `ssh`/`scp` argv builders (`BatchMode=yes`, `StrictHostKeyChecking=yes`, `ForwardAgent=no`).
- `crates/ssh-atlas-sshconfig/src/lib.rs`: Recursive `Include` expansion (cycle-guarded), `Host *` default inheritance, and properly scoped `Match exec` handling.
- `crates/ssh-atlas-contract/src/lib.rs`: `extends` inheritance (parent key blocks cannot be weakened), inline `#` comment support, `.env`/`*.key`/`.aws/credentials`/`.pgpass`/`/etc/gshadow` read blocking, and `/etc/sudoers.d/**` preflight rule in `.ssh-atlas/policy.yaml`.
- `crates/ssh-atlas-preflight/src/lib.rs`: Path normalization before validator/lockout matching + `apachectl -t` validator (`REQ-006`).
- `crates/ssh-atlas-redact/src/lib.rs`: Expanded secret coverage (`ASIA*`, `gho_`/`ghu_`/`ghs_`/`ghr_`, `xoxp-`/`xoxa-`/`xoxr-`/`xoxs-`, `npm_`, `pypi-`, URL creds, YAML/JSON/multi-env secrets), case-insensitive closing-tag neutralization, and `SLO-004` recall corpus test.
- `crates/ssh-atlas-snapshot/src/lib.rs`: Disk persistence (`persist_snapshot`/`load_persisted_snapshot`), LCS unified diff, wired into `probe write`, `probe rollback`, `snapshot list|show`, and MCP.
- `crates/ssh-atlas-audit/src/persist.rs`: Atomic cross-process `.lock` file (with Windows delete-pending retry), O(1) tail seek on append, `\uXXXX` decode round-trip, `audit tail` & `audit export`.
- `crates/ssh-atlas-mcp/src/protocol.rs` + `crates/ssh-atlas/src/mcp_runtime.rs`: Structural RFC 8259 JSON-RPC 2.0 parser, accurate schemas & live dispatch for **all 18 typed tools**, fail-closed contract enforcement, single-use diff-hash-bound `ApprovalBroker`.
- `crates/ssh-atlas/src/daemon_cmd.rs`: Local zero-TCP IPC daemon (`start|status|restart|stop`, Unix socket `0600` in `0700` dir on Linux/macOS).
- `test/testbed/`: Real OpenSSH Docker Compose E2E matrix (`Dockerfile.alpine`, `Dockerfile.ubuntu` w/ `nginx`, hardened `noexec`/`AllowTcpForwarding no` bastion, `run_e2e.sh`).
- `adapters/vscode-open-vsx/` (`v0.5.0`): `helpers.ts` + `node --test` suite, `vscode.Uri.from()`, raw-buffer `readFile`, cached `stat()`, `onDidCloseTerminal` cleanup, fail-closed `MultiExec` confirmation.

---

## 4. Code Review Checklist (`tl-pr-reviewer-agent`)
- Correctness, edge cases (symlinks, spaces/unicode in filenames, non-UTF8 logs, `noexec` mounts).
- Strict argv/POSIX quoting — zero string-interpolated shell commands.
- Zero credentials logged, serialized, or returned to MCP callers.
- Fail-closed behavior on contract parse errors, unknown host keys, or missing preflight tools.
- Deterministic tests + `pr-security-auditor` pass before Gate B handoff.
