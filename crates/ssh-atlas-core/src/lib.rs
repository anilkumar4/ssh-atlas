//! Core domain types, error taxonomy, and protocol constants for `ssh-atlas`.
//!
//! Linked specs: `REQ-001`, `REQ-004`, `ADR-001`, `ADR-005`, `SEC-001`.

use std::fmt;

/// Current local IPC JSON-RPC protocol version (`ADR-004`).
pub const PROTOCOL_VERSION: u32 = 1;

/// Canonical product version matching workspace release metadata.
pub const ATLAS_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Environment safety tiers enforced by `.ssh-atlas/*.yaml` contracts (`REQ-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvTier {
    /// Local/ephemeral development environments.
    Dev,
    /// Pre-production verification environments.
    Staging,
    /// Production environments (fail-closed, HITL-gated).
    Prod,
}

impl EnvTier {
    /// Returns the default approval posture for this environment tier (`REQ-010`).
    #[must_use]
    pub const fn default_approval_mode(self) -> ApprovalMode {
        match self {
            Self::Dev => ApprovalMode::AutoExec,
            Self::Staging => ApprovalMode::PlanDiff,
            Self::Prod => ApprovalMode::Approve,
        }
    }

    /// Returns whether raw `shell_exec_safe` is allowed by default (`SEC-002`).
    #[must_use]
    pub const fn raw_shell_allowed_by_default(self) -> bool {
        matches!(self, Self::Dev)
    }
}

/// Human-in-the-loop approval modes for MCP and automated mutations (`REQ-010`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalMode {
    /// Read-only inspection only; mutations always blocked.
    LookOnly,
    /// Emit unified diff and preflight plan; require confirmation before apply.
    PlanDiff,
    /// Explicit human approval bound to host + diff SHA-256 + expiry.
    Approve,
    /// Automatic execution (allowed in ephemeral dev contracts only).
    AutoExec,
}

/// Stable error codes returned across IPC, CLI, and MCP boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// Operation violated `.ssh-atlas/*.yaml` policy or read-only scope.
    ContractViolation,
    /// Remote file SHA-256 changed since baseline snapshot.
    DriftConflict,
    /// Syntax/config preflight validator rejected the staged file.
    PreflightFailed,
    /// Human operator rejected the pending approval request.
    ApprovalDenied,
    /// Approval request expired before execution.
    ApprovalTimeout,
    /// SSH transport or fallback command unavailable.
    TransportUnavailable,
    /// Remote SSH host key unknown or mismatched (`SEC-006`).
    HostKeyMismatch,
    /// Requested Linux subsystem (e.g., `systemctl`, `podman`) missing on host.
    CapabilityMissing,
    /// Rejected forbidden flag or malformed input (`SEC-001`, `SEC-003`).
    InvalidInput,
}

impl ErrorCode {
    /// Returns the stable machine-readable uppercase error identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContractViolation => "CONTRACT_VIOLATION",
            Self::DriftConflict => "DRIFT_CONFLICT",
            Self::PreflightFailed => "PREFLIGHT_FAILED",
            Self::ApprovalDenied => "APPROVAL_DENIED",
            Self::ApprovalTimeout => "APPROVAL_TIMEOUT",
            Self::TransportUnavailable => "TRANSPORT_UNAVAILABLE",
            Self::HostKeyMismatch => "HOST_KEY_MISMATCH",
            Self::CapabilityMissing => "CAPABILITY_MISSING",
            Self::InvalidInput => "INVALID_INPUT",
        }
    }
}

/// Structured domain error carrying a stable [`ErrorCode`] and redacted message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtlasError {
    /// Stable error category.
    pub code: ErrorCode,
    /// Human-readable diagnostic message (must never contain secrets).
    pub message: String,
}

impl AtlasError {
    /// Constructs a new [`AtlasError`].
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for AtlasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for AtlasError {}

/// Returns current Unix epoch timestamp in seconds (`0` if system clock precedes epoch).
#[must_use]
pub fn unix_now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Validates that `s` is a 64-character hexadecimal SHA-256 digest.
///
/// # Errors
/// Returns [`AtlasError`] with [`ErrorCode::InvalidInput`] if empty, wrong length,
/// or contains non-hex characters.
pub fn validate_sha256_hex(s: &str) -> Result<(), AtlasError> {
    let trimmed = s.strip_prefix("sha256:").unwrap_or(s);
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("invalid SHA-256 digest '{s}' (expected 64 hex chars)"),
        ));
    }
    Ok(())
}

/// Returns a real ISO-8601 UTC timestamp string (`YYYY-MM-DDTHH:MM:SSZ`) with zero external crates.
#[must_use]
pub fn utc_now_iso8601() -> String {
    unix_secs_to_iso8601(unix_now_secs())
}

/// Converts Unix epoch seconds to `YYYY-MM-DDTHH:MM:SSZ` (Howard Hinnant civil-from-days algorithm).
#[must_use]
#[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)]
pub fn unix_secs_to_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let hour = tod / 3600;
    let min = (tod % 3600) / 60;
    let sec = tod % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prod_defaults_are_fail_closed() {
        assert_eq!(EnvTier::Prod.default_approval_mode(), ApprovalMode::Approve);
        assert!(!EnvTier::Prod.raw_shell_allowed_by_default());
    }

    #[test]
    fn staging_requires_plan_diff_and_disables_raw_shell() {
        assert_eq!(
            EnvTier::Staging.default_approval_mode(),
            ApprovalMode::PlanDiff
        );
        assert!(!EnvTier::Staging.raw_shell_allowed_by_default());
    }

    #[test]
    fn error_display_formats_stable_code() {
        let err = AtlasError::new(ErrorCode::HostKeyMismatch, "fingerprint changed");
        assert_eq!(err.to_string(), "HOST_KEY_MISMATCH: fingerprint changed");
    }

    #[test]
    fn formats_unix_epoch_to_iso8601_utc() {
        assert_eq!(unix_secs_to_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_secs_to_iso8601(1_767_139_200), "2025-12-31T00:00:00Z");
    }
}
