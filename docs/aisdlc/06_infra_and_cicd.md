# Infrastructure & CI/CD Blueprint (`06_infra_and_cicd.md`)

> **Owner Persona:** `aisdlc-infra-engineer`  
> **Mode:** `brownfield_verified` (Zero-External-Crate Core + GitHub Actions CI/Release)  
> **Status:** Active (`v0.9.0` — zero-PAT OIDC Trusted Publishing on VS Code Marketplace & Open VSX)  
> **Linked Docs:** [`02_architecture_and_adrs.md`](02_architecture_and_adrs.md) · [`05_security_and_compliance.md`](05_security_and_compliance.md)

---

## 1. Environments, Build Targets & Packaging (`INFRA-*`)

> **Cost Advantage:** Because `ssh-atlas` is a **100% local-first CLI/daemon + IDE extension** with **0 external Rust crates**, **runtime cloud hosting cost is $0/month**.

| ID | Env | Resource / Service | Sizing | HA / Backup | Est. Cost Note |
| :--- | :--- | :--- | :--- | :--- | :--- |
| INFRA-001 | Local / CI | Zero-external-crate unit + CLI/MCP integration + adapter `node --test` suite (Docker testbed out of scope) | Standard GitHub-hosted runners | Deterministic ephemeral temp dirs | $0 (GitHub-hosted OSS runners) |
| INFRA-002 | CI Matrix | Cross-platform static Rust builds (`x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`) | Standard GitHub Actions runners | Reproducible tags + artifacts | $0 OSS / ~$10–$30/mo private |
| INFRA-003 | Release / Supply Chain | Artifact signing (`cosign` / Sigstore, macOS Developer ID notarization, Windows Authenticode), SHA-256 checksums, CycloneDX SBOM | OIDC keyless signing + HSM/cloud signing cert | Immutable GitHub Release tags | $0 (OSS Sigstore) or ~$25–$60/mo (Apple + Win signing certs amortized) |
| INFRA-004 | Distribution | Verified publisher namespaces on VS Code Marketplace, Open VSX, JetBrains Marketplace, Homebrew tap, Winget, Scoop, `cargo install` | Managed registries (`SEC-009`) | Redundant mirrored GitHub Release assets | $0 |
| INFRA-005 | Docs / Website | Static marketing & docs site (optional GitHub Pages / Cloudflare Pages) | Static edge CDN | Git-backed | $0/mo (free tier) |

---

## 2. CI/CD Pipeline Stages (GitHub Actions)

1. **Lint & Type Check:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `tsc --noEmit`, ESLint on `adapters/vscode-open-vsx`.
2. **Unit Tests & Benchmarks:** `cargo test --workspace` + contract eval latency & secret redaction recall corpus check (`NFR-005`, `NFR-006`).
3. **Security & Supply-Chain Scan:** `cargo audit`, `cargo deny check licenses advisories`, `npm audit --omit=dev`, `gitleaks`, and `pr-security-auditor` on PR diffs (`SEC-009`).
4. **CLI/MCP Integration Suite:** Execute `crates/ssh-atlas/tests/cli_integration.rs` and `adapters/vscode-open-vsx` `node --test` across `ubuntu-latest`, `windows-latest`, and `macos-latest`.
5. **Build Immutable Signed Artifacts:** Produce SHA-tagged cross-platform binaries, `.vsix` bundles (universal + platform-specific), checksums, and CycloneDX SBOM (`INFRA-003`).
6. **Manual Gate C → Marketplace Publish & Winget/Homebrew Bump:** Verify namespace match (`SEC-009`), require maintainer approval tag, publish simultaneously to VS Code Marketplace + Open VSX + GitHub Releases.

---

## 3. Hardening Checks
- Zero external Rust crates in `Cargo.lock` (`^source = ` forbidden in CI and release workflows).
- OIDC short-lived credentials for marketplace/release publishing (zero long-lived static secrets in repo).
- `x86_64-unknown-linux-musl` static Rust binaries for minimal attack surface and clean Alpine/distroless execution.
