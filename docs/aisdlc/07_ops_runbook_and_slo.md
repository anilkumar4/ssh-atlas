# Operations, SLOs & Incident Runbook (`07_ops_runbook_and_slo.md`)

> **Owner Persona:** `aisdlc-ops-engineer`  
> **Mode:** `greenfield` (Pre-Launch Reliability & Day-2 Spec)  
> **Status:** Draft for Gate C Readiness  
> **Linked Docs:** [`01_prd_and_backlog.md`](01_prd_and_backlog.md) · [`02_architecture_and_adrs.md`](02_architecture_and_adrs.md) · [`06_infra_and_cicd.md`](06_infra_and_cicd.md)

---

## 1. SLIs, SLOs & Error Budgets (`SLO-*`)

| ID | User Journey / Linked REQ | SLI Definition | SLO Target | Window | Alert Condition (Local Diagnostics / CI Canary) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| SLO-001 | Local daemon uptime & crash-free ops (`REQ-001`) | % of IPC requests completing without daemon panic or unhandled disconnect | 99.9% | 30 days (local stats) | Any daemon crash writes redacted crash bundle + notifies IDE status bar |
| SLO-002 | Warm multiplexed SSH channel latency (`REQ-003`) | p95 round-trip for `fs.stat` / `service.status` over active transport | <= 30 ms (LAN) | Rolling 100 calls | Status bar amber indicator if p95 > 250 ms; suggests checking bastion/VPN |
| SLO-003 | Safe mutation preflight & rollback success (`REQ-005`, `REQ-006`) | % of dead-man's switch & rollback operations restoring exact SHA-256 | 99.99% | Per release matrix (`INFRA-001`) | **Hard Gate B/C blocker** if < 100% in automated preflight/snapshot tests |
| SLO-004 | Secret redaction hygiene (`REQ-010`) | % recall on known secret corpus with 0 raw key leaks into MCP output | >= 99% recall, 0 critical leaks | Per CI run | **Hard CI blocker** on any corpus regression |
| SLO-005 | Audit ledger integrity (`REQ-011`) | % of `audit verify` checks passing hash-chain validation across clean restarts | 100% | Per run / crash test | Immediate SEV-1 local warning banner if hash chain breaks |

---

## 2. Observability Signals (Local-First, Zero Unwanted Telemetry)
- **Structured Logs (`~/.ssh-atlas/logs/daemon.jsonl`):** JSONL with `ts`, `level`, `trace_id`, `caller`, `host_alias`, `tool`, `duration_ms`, `outcome`, `error_code` — **strictly zero secrets, keys, or raw file bodies**; auto-rotated (max 5 × 10 MB).
- **Local Diagnostics CLI (`ssh-atlas doctor`):** Prints OS, IPC socket health, OpenSSH binary version + PQC support, `ssh-agent` / Win32 pipe status, `~/.ssh/config` syntax check, and audit chain integrity.
- **Audit Ledger (`.ssh-atlas/.state/audit.jsonl`):** Separate workspace-scoped tamper-evident hash-chained ledger (`SEC-007`).
- **Optional Future OTel Export (v1.1+):** Disabled by default; enterprise admins may opt into exporting metadata-only spans/metrics to their own internal collector.

---

## 3. Incident & Recovery Runbooks

### Runbook A: Dead-Man's Switch Did Not Disarm / Suspected Host Lockout (`SEV-1`)
1. Check `ssh-atlas audit tail --host <alias> --last 5` for the last `snapshot_id` and `pre_sha256`.
2. Wait `dead_man_switch_sec` (default 60s) for automatic server-side restore.
3. Re-test via out-of-band console or fresh `ssh -F /dev/null <user>@<host>` checking restored file SHA-256.
4. If manual restore is needed, export exact backup locally via `ssh-atlas snapshot show <snapshot_id>` and apply via cloud serial console.

### Runbook B: Corrupted / Hung Local Daemon (`SEV-2`)
1. Run `ssh-atlas daemon status` and `ssh-atlas daemon restart` (re-reads contracts cleanly, reuses OS `ssh-agent`, never leaves remote orphan processes).
2. Inspect `~/.ssh-atlas/logs/daemon.jsonl` for the last `trace_id`.
3. Verify audit integrity with `ssh-atlas audit verify`.

### Runbook C: Suspected Secret Exposure or Malicious Prompt-Injection Attempt (`SEV-1`)
1. Immediately revoke/rotate any exposed remote token/key on the target system.
2. Run `ssh-atlas audit export --since 24h` to inspect all MCP tool calls and caller IDs.
3. Switch environment policy in `.ssh-atlas/policy.yaml` to `approval: look-only` and disable `shell_exec_safe`.
4. Add the missed secret pattern as a regression test to the redaction corpus (`SLO-004`).

### Runbook D: Marketplace / Release Rollback (`INFRA-004`)
1. Yank compromised release tag / publish hotfix patch version (VS Code Marketplace & Open VSX do not allow silent overwrite of same version).
2. Rotate signing credentials if supply-chain compromise is suspected.
3. Post advisory with affected SHA-256 hashes and upgrade command.

### Backup / DR Targets
- **Local State (Snapshots + Audit):** User owns local `~/.ssh-atlas/` directory (`0700`); backup-friendly flat SQLite WAL + JSONL. **RTO < 1 min** (daemon reinstall + restart), **RPO = 0** for committed fsynced audit entries.

---

## 4. Blameless Post-Incident Review (PIR) Template
- **Incident ID / Severity:** `SEV-1..SEV-4`
- **Timeline (UTC):** Detection → Mitigation → Resolution
- **Impact:** Affected hosts / users / duration
- **Root Cause & Contributing Factors:** Technical + process gaps
- **Action Items:** Linked `TASK-*` IDs, owners, due dates, regression `TC-*` added
