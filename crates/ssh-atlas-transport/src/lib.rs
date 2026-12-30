//! Hybrid SSH transport routing, PQC posture detection, and strict host-key policy
//! (`TASK-002`, `ADR-003`, `REQ-003`, `SEC-006`).
//!
//! This crate defines the transport-agnostic session contract so upper layers
//! (`ssh-atlas-probe`, `ssh-atlas-mcp`, IDE adapters) stay decoupled from whether
//! a connection uses pooled native `russh` channels or the OpenSSH stdio bridge.

pub mod runner;

use ssh_atlas_core::{AtlasError, ErrorCode};
use ssh_atlas_sshconfig::{HostEntry, TransportHint};

/// Negotiated cryptographic posture badge surfaced in the Explorer UI (`REQ-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KexPosture {
    /// Post-quantum hybrid key exchange (e.g., `mlkem768x25519-sha256` / `sntrup761x25519-sha512`).
    PqcHybrid,
    /// Modern classical AEAD/Ed25519/Curve25519 exchange.
    ClassicalModern,
    /// Legacy weak algorithm — displays UI warning badge (`SEC-006`).
    LegacyWarn,
}

impl KexPosture {
    /// Human-readable UI badge string.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::PqcHybrid => "PQC Hybrid",
            Self::ClassicalModern => "Classical Modern",
            Self::LegacyWarn => "Legacy Warn",
        }
    }
}

/// Classifies a negotiated SSH key exchange algorithm name.
#[must_use]
pub fn classify_kex_algorithm(kex: &str) -> KexPosture {
    let lower = kex.trim().to_ascii_lowercase();
    if lower.starts_with("mlkem768x25519") || lower.starts_with("sntrup761x25519") {
        KexPosture::PqcHybrid
    } else if lower.contains("curve25519-sha256")
        || lower.contains("ecdh-sha2-nistp256")
        || lower.contains("ecdh-sha2-nistp384")
        || lower.contains("ecdh-sha2-nistp521")
    {
        KexPosture::ClassicalModern
    } else {
        KexPosture::LegacyWarn
    }
}

/// Host key verification result against `~/.ssh/known_hosts` (`SEC-006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyStatus {
    /// Exact fingerprint match found in `known_hosts`.
    Matched,
    /// Host not yet present in `known_hosts`.
    Unknown,
    /// Presented fingerprint differs from pinned record (potential MITM).
    Mismatched,
}

/// Enforces fail-closed `StrictHostKeyChecking=yes` by default (`SEC-006`, `TC-05`).
///
/// # Errors
/// Returns [`AtlasError`] with [`ErrorCode::HostKeyMismatch`] when the key is mismatched,
/// or when the key is unknown and `strict_mode` is enabled.
pub fn verify_host_key(
    status: HostKeyStatus,
    host: &str,
    strict_mode: bool,
) -> Result<(), AtlasError> {
    match status {
        HostKeyStatus::Mismatched => Err(AtlasError::new(
            ErrorCode::HostKeyMismatch,
            format!("SSH host key mismatch for '{host}' — connection refused (possible MITM)"),
        )),
        HostKeyStatus::Unknown if strict_mode => Err(AtlasError::new(
            ErrorCode::HostKeyMismatch,
            format!("unknown SSH host key for '{host}' with StrictHostKeyChecking enabled"),
        )),
        HostKeyStatus::Matched | HostKeyStatus::Unknown => Ok(()),
    }
}

/// Resolves the active transport strategy for a host considering OpenSSH version capabilities.
#[must_use]
pub fn select_transport(host: &HostEntry, require_pqc_via_openssh: bool) -> TransportHint {
    if require_pqc_via_openssh {
        return TransportHint::OpenSshStdio;
    }
    host.recommended_transport()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_pqc_modern_and_legacy_kex() {
        assert_eq!(
            classify_kex_algorithm("mlkem768x25519-sha256"),
            KexPosture::PqcHybrid
        );
        assert_eq!(
            classify_kex_algorithm("sntrup761x25519-sha512@openssh.com"),
            KexPosture::PqcHybrid
        );
        assert_eq!(
            classify_kex_algorithm("curve25519-sha256@libssh.org"),
            KexPosture::ClassicalModern
        );
        assert_eq!(
            classify_kex_algorithm("diffie-hellman-group1-sha1"),
            KexPosture::LegacyWarn
        );
    }

    #[test]
    fn host_key_policy_blocks_mismatch_and_unknown_in_strict_mode() {
        assert!(verify_host_key(HostKeyStatus::Matched, "web-01", true).is_ok());
        assert_eq!(
            verify_host_key(HostKeyStatus::Mismatched, "web-01", false)
                .unwrap_err()
                .code,
            ErrorCode::HostKeyMismatch
        );
        assert_eq!(
            verify_host_key(HostKeyStatus::Unknown, "web-01", true)
                .unwrap_err()
                .code,
            ErrorCode::HostKeyMismatch
        );
    }

    #[test]
    fn routes_pqc_override_and_proxycommand_to_openssh_stdio() {
        let mut host = HostEntry::new("prod-01");
        assert_eq!(select_transport(&host, false), TransportHint::NativeMux);
        assert_eq!(select_transport(&host, true), TransportHint::OpenSshStdio);
        host.proxy_command = Some("cloudflared access ssh --hostname %h".to_string());
        assert_eq!(select_transport(&host, false), TransportHint::OpenSshStdio);
    }
}
