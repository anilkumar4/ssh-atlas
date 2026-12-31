# AI-SDLC Intake & Gap Audit (`00_intake_and_gap_audit.md`)

> **Owner Persona:** `aisdlc-flow-orchestrator`  
> **Mode:** `greenfield`  
> **Project:** `ssh-atlas` — Universal Remote SSH Explorer, Linux Admin X-Ray & Contract-Gated MCP Server (MIT)  
> **Date:** 2026-12-30  
> **Phase Status:** Gate A **APPROVED** · **`v0.9.1` Built** (14 Rust zero-external-crate packages enforced in CI/QA, all 20/20 MCP tools, 13 preflight validators, local IPC daemon lifecycle, persisted snapshots/rollback, LCS diffs, cross-process locked audit ledger, GUI HITL Approval Inbox, in-memory drift diff, CSP-locked Host Vitals Dashboard, Full Remote Git SCM panel, Opt-In Dev Mode launcher, zero-PAT OIDC dual-store CI/CD release workflows)

---

## 1. Intake Classification

- **Classification:** `greenfield` (no existing `ssh-atlas` repository exists yet).
- **Reference Pattern Inspected:** [`anilkumar4/intent-contract-vs-ext`](https://github.com/anilkumar4/intent-contract-vs-ext) (verified locally via `karpilot-tax-ai/.intent/policy.yaml`, `karpilot-tax-ai/.intent/default.yaml`, `karpilot-tax-ai/.agents/mcp_config.json`, and `karpilot-tax-ai/.agents/rules/intent-contract.md`).
- **Research Input:** [`docs/research/00_deep_market_and_technical_research.md`](../research/00_deep_market_and_technical_research.md).
- **Direct Code Build Status:** **APPROVED (Gate A Passed)** — `aisdlc-software-engineer` may scaffold the Rust workspace and execute `TASK-001..TASK-004` vertical slice.

---

## 2. Greenfield Readiness Matrix

| Area | Status (Keep/Refactor/Missing) | Evidence Path | Risk | Owner Persona |
| :--- | :--- | :--- | :--- | :--- |
| Market & Technical Deep Research | Keep (Drafted) | `docs/research/00_deep_market_and_technical_research.md` | Low | `aisdlc-flow-orchestrator` |
| Product Docs & Backlog | Keep (Drafted for Gate A) | `docs/aisdlc/01_prd_and_backlog.md` | Medium (name/licensing `[ASSUMED]`) | `aisdlc-pm-flow-lead` |
| Architecture & ADRs | Keep (Drafted for Gate A) | `docs/aisdlc/02_architecture_and_adrs.md` | Medium (Go vs Rust vs TS ADR-001) | `aisdlc-architect-outcome-lead` |
| Tech Specs & Standards | Keep (Drafted for Gate B) | `docs/aisdlc/03_tech_spec_and_tasks.md` | Low | `aisdlc-tech-lead` |
| Source Code & Tests | Implemented (`v0.9.1`, zero external crates) | `crates/*` (14 packages), `adapters/vscode-open-vsx/` | Low | `aisdlc-software-engineer` |
| QA Matrix & E2E | Keep (Active Zero-Dep Suite) | `docs/aisdlc/04_qa_scope_and_report.md` | Low (Docker testbed out of scope) | `aisdlc-qa-engineer` |
| Security & Threat Model | Keep (Drafted for Gate A) | `docs/aisdlc/05_security_and_compliance.md` | High (MCP RCE / prompt injection) | `aisdlc-security-governance` |
| IaC & CI/CD | Keep (Blueprint) | `docs/aisdlc/06_infra_and_cicd.md` | Low | `aisdlc-infra-engineer` |
| SLOs, Alerts & Runbooks | Keep (Pre-launch Spec) | `docs/aisdlc/07_ops_runbook_and_slo.md` | Low | `aisdlc-ops-engineer` |

---

## 3. Traceability Backbone

`REQ-001..REQ-012` → `ADR-001..ADR-006` → `US-001..US-012` → `TASK-001..TASK-012` → `PR/Commit (post Gate A)` → `TC-01..TC-18` → `SEC-001..SEC-010` → `INFRA-001..INFRA-005` → `SLO-001..SLO-005`

Validated deterministically with:
```powershell
python C:\Users\ANIL\.gemini\config\skills\aisdlc-flow-orchestrator\scripts\validate_traceability.py docs/aisdlc --json
```

---

## 4. Mandatory Human Approval Gates

1. **Gate A (Scope, Architecture & Threat Model):**
   - Approve `01_prd_and_backlog.md` (MVP scope, naming, licensing `[ASSUMED]`).
   - Approve `02_architecture_and_adrs.md` (confirm `ADR-001` Go daemon vs Rust/TypeScript, `ADR-002` agentless-first core, `ADR-003` hybrid SSH transport).
   - Approve `05_security_and_compliance.md` (`SEC-001..SEC-010` mitigations before any code writes).
   - **Recommended next action:** Resolve open decisions in `01_prd_and_backlog.md` §5, then authorize `aisdlc-software-engineer` to execute `TASK-001..TASK-004` (vertical slice).
2. **Gate B (Build & Verification):**
   - PR reviews via `tl-pr-reviewer-agent`, `pr-security-auditor` diff scan, zero-external-crates check, and `04_qa_scope_and_report.md` automated unit/integration/adapter suite.
3. **Gate C (Release & Day-2):**
   - Signed cross-platform binaries, Open VSX + VS Code Marketplace namespace verification (`SEC-009`), rollback drill, and `07_ops_runbook_and_slo.md` telemetry/audit verification.

---

## 5. Sub-Agent Notes (Fallback Mode)

Sub-agents `sdlc-repo-scanner-agent`, `sdlc-gap-auditor-agent`, and `sdlc-gate-checker-agent` were executed inline via orchestrator procedure because this is a greenfield pre-build intake. Deterministic gate checking is run directly with `validate_traceability.py`.
