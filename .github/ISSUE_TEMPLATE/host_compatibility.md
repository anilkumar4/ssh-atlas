---
name: Host Compatibility Report
about: Share a tested OS / distro / OpenSSH / IDE fork result for COMPATIBILITY.md
title: "[compat]: "
labels: compatibility
---

## Host Environment (NO real IPs, hostnames, keys, or secrets!)
- **OS / Distro & Version:** (e.g., Debian 12, Alpine 3.20, Rocky Linux 9)
- **Init System:** (`systemd` / `OpenRC` / `launchd` / `BusyBox` / Windows)
- **Remote Architecture:** (`x86_64` / `aarch64`)
- **Hardening Flags (check any that apply):**
  - [ ] `noexec` `/home` or `/tmp`
  - [ ] `AllowTcpForwarding no`
  - [ ] `SELinux enforcing`
  - [ ] `ProxyJump` / bastion / `ProxyCommand`
  - [ ] Air-gapped / offline host
  - [ ] Low RAM (`<= 1 GiB`)

## Client Environment
- **Local OS & OpenSSH Version:** (`ssh -V`)
- **IDE / MCP Client:** (VS Code / Antigravity / Cursor / Windsurf / VSCodium / Claude Code)
- **`ssh-atlas --version`:**

## Checks Tested
- [ ] `probe detect`
- [ ] `probe fs` / `probe read-raw` / `probe write` (atomic `Ctrl+S`)
- [ ] `probe vitals` / `probe net`
- [ ] `probe units` / `probe timers` / `probe journal`
- [ ] `probe ports` / `probe containers`
- [ ] `probe git-status` / `probe git-log` / `probe git-diff`

## Notes / Failures
Paste redacted error output only.
