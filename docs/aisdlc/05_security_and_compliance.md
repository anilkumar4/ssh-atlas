# Security & Governance Report (`05_security_and_compliance.md`)

> **Owner Persona:** `aisdlc-security-governance`  
> **Mode:** `greenfield` (Design-Phase Threat Model for Gate A)  
> **Status:** Gate A Approved (`v0.9.0` controls enforced)  
> **Linked Docs:** [`01_prd_and_backlog.md`](01_prd_and_backlog.md) · [`02_architecture_and_adrs.md`](02_architecture_and_adrs.md) · [`03_tech_spec_and_tasks.md`](03_tech_spec_and_tasks.md)

---

## 1. Data Classification & Trust Boundaries

| Asset | Classification | Storage / Transit Policy |
| :--- | :--- | :--- |
| SSH private keys, FIDO2 handles, `ssh-agent` tokens, passphrases | **SECRET (Critical)** | NEVER persisted by `ssh-atlas`, never in `mcp_config.json`, never logged, never returned to MCP/UI. Accessed strictly via OS Keychain / `ssh-agent` / Win32 named pipe. |
| Remote `.env`, API tokens, TLS private keys, DB passwords in logs | **SECRET / PII** | Redacted in streaming proxy before leaving daemon to MCP (`SEC-005`). Raw key reads blocked by default in contract (`block_raw_key_reads: true`). |
| Remote file contents, `journald` logs, container outputs | **UNTRUSTED DATA** | Treated as potential Indirect Prompt Injection carriers; wrapped in `<untrusted_remote_data>` boundaries (`SEC-002`). |
| Local snapshots & audit ledger JSONL | **INTERNAL / SENSITIVE** | Stored locally in user-only `0700` dir (`0600` files); never uploaded externally. Optional local encryption-at-rest for snapshots in v1.1. |
| `.ssh-atlas/*.yaml` contracts & host topology | **INTERNAL** | Git-versioned, zero embedded secrets (alias references only). |

**Trust Boundaries:**
1. **TB-1:** Untrusted AI/LLM Reasoning Loop ↔ `ssh-atlas mcp` (stdio)
2. **TB-2:** Local IDE Extensions / CLI ↔ `ssh-atlasd` (OS-permissioned IPC socket / Win32 Named Pipe)
3. **TB-3:** `ssh-atlasd` ↔ Remote Linux Host (SSHv2 PQC/Ed25519 transport, strict host-key verification)
4. **TB-4:** Unprivileged Remote Account ↔ `sudo` Target Files (staged temp file + preflight + atomic swap)
5. **TB-5:** Public Marketplaces (Open VSX / VS Code / JetBrains) ↔ Local Machine (supply-chain integrity)

---

## 2. Threat Matrix (`SEC-*`)

| SEC ID | Category (STRIDE / OWASP / LLM) | Asset / Flow | Severity | Control / Remediation | Owner |
| :--- | :--- | :--- | :--- | :--- | :--- |
| SEC-001 | **MCP01** / Information Disclosure (Spoofing) | Plaintext SSH credentials in `mcp_config.json` or CLI flags | **Critical** | Zero-secret MCP config (`ssh-atlas mcp --workspace .`); auth solely via OS keychain / `ssh-agent` / FIDO2; reject `--password` CLI flag (`US-009`, `TC-15`). | `aisdlc-software-engineer` |
| SEC-002 | **LLM01** / Indirect Prompt Injection | Poisoned remote logs/`README`/container output steering LLM to run destructive tools | **Critical** | Wrap all remote text outputs in `<untrusted_remote_data nonce="...">` delimiters; disable raw `shell_exec_safe` in `prod`; require HITL approval on all mutations (`TC-16`). | `aisdlc-software-engineer` |
| SEC-003 | **MCP05** / Command Injection (Tampering) | Malicious filename, unit name, or `$(...)` subexpression passed to POSIX `/bin/sh` | **Critical** | No string-interpolated shell commands; strict regex allowlists on unit/container IDs + positional argv (`"$1"`) escaping; typed tools instead of generic `exec` (`ADR-006`, `TC-07`). | `aisdlc-tech-lead` |
| SEC-004 | **STRIDE: Elevation of Privilege** | Unsafe `sudo` temp file swap (symlink race `/tmp`, wrong perms, lockout via `sshd_config`/`sudoers`) | **High** | Create temp file via `mktemp` inside same parent directory (`0600`) for atomic rename + prevent cross-dir symlink races; run `visudo -c`/`sshd -t`/`nginx -t` preflight; arm dead-man's switch timer (`TC-11`, `TC-12`, `TC-13`). | `aisdlc-software-engineer` |
| SEC-005 | **LLM02 / MCP01** / Secret Leakage to LLM | AI reads `/etc/shadow`, `.env`, `~/.ssh/id_rsa`, or JWT inside logs | **High** | Contract `block_raw_key_reads: true` + `read_only` deny globs + streaming regex/entropy secret redactor (`[REDACTED:<type>]`) tested against >=99% recall corpus (`TC-16`). | `aisdlc-security-governance` |
| SEC-006 | **STRIDE: Spoofing (MITM)** | Silent accept of unknown/changed SSH host key or weak KEX downgrade | **High** | Default `StrictHostKeyChecking=yes` referencing `~/.ssh/known_hosts`; hard-fail on `HOST_KEY_MISMATCH`; surface PQC/legacy crypto warning badge (`ADR-003`, `TC-05`). | `aisdlc-software-engineer` |
| SEC-007 | **STRIDE: Repudiation** | Disputed or tampered history of AI/human prod mutations | **Medium** | Append-only SHA-256 hash-chained local JSONL audit ledger with `prev_hash`, caller, actor, approval ID, diff hash; `ssh-atlas audit verify` integrity checker (`TC-17`). | `aisdlc-ops-engineer` |
| SEC-008 | **STRIDE: Tampering / IPC Hijack** | Rogue local process/website calls `ssh-atlasd` (SSRF / cross-user access) | **High** | No localhost TCP port (`ADR-004`); Unix socket `0600` in `0700` dir / Win32 Named Pipe restricted to current-user SID; bind approval IDs to exact `diff_sha256` + host + expiry. | `aisdlc-software-engineer` |
| SEC-009 | **Supply Chain / Open VSX Squatting** | Malicious copycat extension steals namespaces on Open VSX vs VS Code Marketplace | **High** | Reserve identical verified publisher namespace simultaneously on VS Code Marketplace, Open VSX & JetBrains; signed reproducible binaries + SHA-256 checksums + CycloneDX SBOM (`INFRA-003`). | `aisdlc-infra-engineer` |
| SEC-010 | **STRIDE: Denial of Service / Confused Deputy** | Runaway agent loops calling `fs_write_atomic` or `service_action` across fleet | **Medium** | Per-host/per-caller token-bucket rate limits in `ssh-atlasd`, max output truncation (64 KB default), circuit breaker on repeated preflight/contract denials, canary halt-on-first-failure. | `aisdlc-software-engineer` |

---

## 3. Supply-Chain & Secrets Checklist
- [x] Zero hardcoded secrets in repo, tests, logs, or `.ssh-atlas/*.yaml` contracts.
- [x] Pinned Rust lockfile (`Cargo.lock`) + npm lockfile (`package-lock.json` / `pnpm-lock.yaml`) + automated `cargo audit` / `cargo deny` / `npm audit` in CI (`INFRA-003`).
- [x] License hygiene: MIT-compatible dependencies only (MIT/Apache-2.0/BSD/ISC; block AGPL/GPL via `cargo deny check licenses`).
- [x] Least-privilege OS IPC & file permissions (`0700` state dir, `0600` socket/snapshots/audit logs).
- [x] Deterministic PR diff scan: mandatory `pr-security-auditor` run before Gate B sign-off.

---

## 4. Privacy & Regulatory Readiness
- **Local-First by Design:** Zero telemetry, zero cloud relay, zero remote storage of keys, logs, or file contents. Aligns cleanly with GDPR, India DPDP, SOC 2, and air-gapped enterprise security baselines.
- **No Unapproved Data Egress:** User controls which AI model/MCP client receives *redacted* snippets; explicit notice shown on first MCP enablement.
