## Summary
<!-- Briefly describe what changed and why. -->

## Traceability
- Linked IDs: `REQ-*` / `US-*` / `TASK-*` / `TC-*` / `SEC-*`

## Checklist
- [ ] `Cargo.lock` still contains **0 external crates** (`^source = ` absent)
- [ ] `#![forbid(unsafe_code)]` preserved across workspace
- [ ] No raw shell string interpolation (`"$1"` positional argv or strict allowlist only)
- [ ] No secrets, keys, `.env`, or `audit.jsonl` included in diff
- [ ] `.\scripts\run_qa_checks.ps1` exits `0`
