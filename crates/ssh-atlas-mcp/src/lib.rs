//! Typed SSH MCP tool catalog and zero-secret config generator
//! (`TASK-009`, `REQ-009`, `ADR-006`, `SEC-001`, `SEC-002`, `TC-15`).

pub mod protocol;

use ssh_atlas_core::{AtlasError, EnvTier, ErrorCode};

/// Risk classification for an MCP tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolTier {
    /// Side-effect-free read/inspection tool.
    Read,
    /// Mutation gated by contract, preflight, and HITL approval.
    Mutate,
    /// Policy-gated shell fallback (disabled by default in `prod`).
    GatedShell,
}

/// Typed tool specification exposed by `ssh-atlas mcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolSpec {
    /// Stable MCP tool name.
    pub name: &'static str,
    /// Risk tier.
    pub tier: ToolTier,
    /// Short purpose description (kept free of prompt-injection phrasing).
    pub summary: &'static str,
}

/// Canonical typed MCP tool surface (`03_tech_spec_and_tasks.md` §2.2).
pub const TOOL_CATALOG: &[ToolSpec] = &[
    ToolSpec {
        name: "host_list",
        tier: ToolTier::Read,
        summary: "List configured SSH hosts, env tiers, and PQC posture (zero secrets).",
    },
    ToolSpec {
        name: "host_graph",
        tier: ToolTier::Read,
        summary: "Return bastion ProxyJump topology edges and health.",
    },
    ToolSpec {
        name: "get_active_host_contract",
        tier: ToolTier::Read,
        summary: "Return resolved .ssh-atlas policy rules for a host.",
    },
    ToolSpec {
        name: "fs_list",
        tier: ToolTier::Read,
        summary: "List remote directory entries with mode, UID/GID, and symlink metadata.",
    },
    ToolSpec {
        name: "fs_read_range",
        tier: ToolTier::Read,
        summary: "Read bounded byte range with secret redaction and untrusted wrapper.",
    },
    ToolSpec {
        name: "fs_diff",
        tier: ToolTier::Read,
        summary: "Compute unified diff between remote file, snapshot, or proposed content.",
    },
    ToolSpec {
        name: "plan_remote_change",
        tier: ToolTier::Read,
        summary: "Preview contract decision, diff, and preflight plan before mutating.",
    },
    ToolSpec {
        name: "fs_write_atomic",
        tier: ToolTier::Mutate,
        summary: "Write staged file atomically with optimistic SHA lock, preflight, and approval.",
    },
    ToolSpec {
        name: "verify_remote_contract",
        tier: ToolTier::Read,
        summary: "Check remote drift and contract findings against baseline snapshot.",
    },
    ToolSpec {
        name: "rollback_remote_snapshot",
        tier: ToolTier::Mutate,
        summary: "Restore a content-addressed SHA-256 snapshot atomically.",
    },
    ToolSpec {
        name: "service_status",
        tier: ToolTier::Read,
        summary: "Inspect systemd/OpenRC service states and failed units.",
    },
    ToolSpec {
        name: "service_action",
        tier: ToolTier::Mutate,
        summary: "HITL-gated start/stop/restart/reload for allowlisted unit names.",
    },
    ToolSpec {
        name: "journal_tail",
        tier: ToolTier::Read,
        summary: "Tail bounded journald logs with redaction and untrusted wrapper.",
    },
    ToolSpec {
        name: "container_list",
        tier: ToolTier::Read,
        summary: "List Docker/Podman containers with rootless badge.",
    },
    ToolSpec {
        name: "container_logs",
        tier: ToolTier::Read,
        summary: "Read redacted container logs inside untrusted data delimiters.",
    },
    ToolSpec {
        name: "ports_inspect",
        tier: ToolTier::Read,
        summary: "Inspect listening sockets (ss -tulpn) mapped to PID/process.",
    },
    ToolSpec {
        name: "get_host_health_impact",
        tier: ToolTier::Read,
        summary: "Summarize failed units, vitals, OOM state, and recent audit entries.",
    },
    ToolSpec {
        name: "host_vitals",
        tier: ToolTier::Read,
        summary: "Read-only RAM/swap/disk, sysctl panic/forward, SSH OOM score, logrotate, and btmp size.",
    },
    ToolSpec {
        name: "net_inspect",
        tier: ToolTier::Read,
        summary: "Read-only ip_forward, iptables rules, and wg show public status (zero secrets).",
    },
    ToolSpec {
        name: "shell_exec_safe",
        tier: ToolTier::GatedShell,
        summary: "Disabled in prod by default; requires explicit opt-in and HITL approval.",
    },
];

/// Enforces whether `tool_name` may be invoked in the given [`EnvTier`] (`SEC-002`, `TC-16`).
///
/// # Errors
/// Returns [`ErrorCode::ContractViolation`] if the tool is unknown or forbidden in `env`.
pub fn check_tool_allowed(tool_name: &str, env: EnvTier) -> Result<&'static ToolSpec, AtlasError> {
    let spec = TOOL_CATALOG
        .iter()
        .find(|t| t.name == tool_name)
        .ok_or_else(|| {
            AtlasError::new(
                ErrorCode::ContractViolation,
                format!("unknown MCP tool '{tool_name}'"),
            )
        })?;
    if spec.tier == ToolTier::GatedShell && !env.raw_shell_allowed_by_default() {
        return Err(AtlasError::new(
            ErrorCode::ContractViolation,
            format!(
                "tool '{tool_name}' is disabled by default in {env:?} (SEC-002); use typed read-only tools (host_vitals, net_inspect, journal_tail, service_status, ports_inspect, fs_read_range) or request HITL approval"
            ),
        ));
    }
    Ok(spec)
}

/// Generates a zero-secret `.agents/mcp_config.json` snippet (`SEC-001`, `TC-15`).
#[must_use]
pub fn render_zero_secret_mcp_config(workspace_path: &str) -> String {
    let escaped = workspace_path.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        r#"{{
  "mcpServers": {{
    "ssh-atlas": {{
      "command": "ssh-atlas",
      "args": ["mcp", "serve", "--workspace", "{escaped}"]
    }}
  }}
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_raw_shell_in_prod_and_staging() {
        assert_eq!(
            check_tool_allowed("shell_exec_safe", EnvTier::Prod)
                .unwrap_err()
                .code,
            ErrorCode::ContractViolation
        );
        assert_eq!(
            check_tool_allowed("shell_exec_safe", EnvTier::Staging)
                .unwrap_err()
                .code,
            ErrorCode::ContractViolation
        );
        assert!(check_tool_allowed("shell_exec_safe", EnvTier::Dev).is_ok());
    }

    #[test]
    fn generated_mcp_config_contains_zero_secrets() {
        let json = render_zero_secret_mcp_config(r"C:\work\my-app");
        assert!(json.contains("\"ssh-atlas\""));
        assert!(!json.contains("password"));
        assert!(!json.contains("private_key"));
        assert!(!json.contains("id_rsa"));
    }
}
