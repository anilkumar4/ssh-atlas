# Host & Client Compatibility Matrix

Only configurations **actually verified** are marked `Verified`. Help expand this matrix by filing a [Host Compatibility Report](.github/ISSUE_TEMPLATE/host_compatibility.md) (never include real IPs, hostnames, or secrets).

## Remote Host Targets

| Target OS / Profile | Init / Runtime | `detect` | `fs` / `ports` / `units` | `vitals` / `net` | `git` SCM | `Dev Mode` | Notes |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Ubuntu 24.04 LTS (`x86_64`, OCI `952 MiB` RAM)** | `systemd` + `snap` + `WireGuard` | Verified | Verified | Verified | Verified | Guard Verified *(`>= 2 GiB` launch pending)* | Tested live on an always-free micro VM (`earlyoom`, `logrotate`, `ssh.service` drop-in, `iptables`); all `git` SCM ops (`status/diff/diff-staged/show/stage/unstage/discard/commit/push/pull --ff-only/log`) verified via `/tmp` bare origin & cleaned up; `devmode-start` hard-blocked at `775 MiB < 2048 MiB` (`0` files written) |
| Ubuntu 22.04 LTS | `systemd` | Pending | Pending | Pending | Pending | Pending | Community verification welcome |
| Debian 12 (Bookworm) | `systemd` | Pending | Pending | Pending | Pending | Pending | Community verification welcome |
| Alpine Linux (`musl`) | `OpenRC` | Pending | Pending | Partial (`systemd` sections skip cleanly) | Pending | Pending | Zero remote binaries needed |
| Rocky / Alma / RHEL (SELinux enforcing) | `systemd` | Pending | Pending | Pending | Pending | Pending | `chcon --reference` preserved on atomic `sudo` staging |
| macOS (`arm64` / `x64`) | `launchd` | Pending | Pending | Partial | Pending | Pending | Uses `launchctl` / `lsof` adapters |
| FreeBSD / OpenBSD | `rc` | Pending | Pending | Partial | Pending | Pending | Uses `ps` / `lsof` / `netstat` adapters |
| Windows OpenSSH Server | PowerShell | Pending | Pending | N/A | Pending | Pending | Uses `Get-Service` / `Get-NetTCPConnection` |
| `noexec` `/home` · `AllowTcpForwarding no` · Air-gapped | POSIX | Pending | Pending | Pending | Pending | N/A | Core Mode requires zero remote binary installs or TCP forwarding |

## Local Client & Release Targets

| Platform | Binary Build (CI) | Bundled VSIX (Both Stores) | Notes |
| :--- | :---: | :---: | :--- |
| Windows (`win32-x64`) | Verified | Verified | Tested locally + GitHub Actions |
| Linux (`linux-x64`) | Verified | Verified | Built & published via GitHub Actions OIDC |
| macOS Apple Silicon (`darwin-arm64`) | Verified | Verified | Built & published via GitHub Actions OIDC |
| macOS Intel (`darwin-x64`) | Verified | Verified | Built & published via GitHub Actions OIDC |

## Official MCP Registry Note
`server.json` follows schema `2025-12-11` (`io.github.anilkumar4/ssh-atlas`). Before submitting directly to `registry.modelcontextprotocol.io`, add a concrete `packages` entry (e.g., an `.mcpb` archive with its exact lowercase SHA-256 checksum or an `oci` / `npm` launcher shim) — no placeholder hashes are committed here.
