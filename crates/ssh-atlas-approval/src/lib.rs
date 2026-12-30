//! Single-use, diff-hash-bound Human-in-the-Loop (HITL) approval broker
//! (`TASK-008`, `REQ-010`, `SEC-008`, `TC-16`).

use ssh_atlas_core::{AtlasError, ErrorCode};
use std::collections::BTreeMap;

/// Lifecycle state of a pending mutation approval ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketState {
    /// Awaiting explicit human decision.
    Pending,
    /// Approved by human actor; ready for single-use consumption.
    Approved,
    /// Rejected by human actor.
    Rejected,
    /// Already consumed by one mutation execution.
    Consumed,
}

/// Approval ticket bound strictly to `(host, target, diff_sha256, expires_at_sec)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalTicket {
    /// Unique approval ID.
    pub approval_id: String,
    /// Target host alias.
    pub host: String,
    /// Target remote path or systemd unit.
    pub target: String,
    /// SHA-256 digest of the exact approved unified diff.
    pub diff_sha256: String,
    /// Expiry epoch timestamp (Unix seconds).
    pub expires_at_sec: u64,
    /// Actor who recorded the decision (if decided).
    pub decided_by: Option<String>,
    /// Current ticket state.
    pub state: TicketState,
}

/// In-memory HITL approval broker preventing replay, tampering, or stale approvals.
#[derive(Debug, Default)]
pub struct ApprovalBroker {
    tickets: BTreeMap<String, ApprovalTicket>,
    next_id: u64,
}

impl ApprovalBroker {
    /// Creates an empty [`ApprovalBroker`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new pending approval request bound to exact host, target, and diff hash.
    pub fn request(
        &mut self,
        host: impl Into<String>,
        target: impl Into<String>,
        diff_sha256: impl Into<String>,
        now_sec: u64,
        ttl_sec: u64,
    ) -> ApprovalTicket {
        self.next_id += 1;
        let approval_id = format!("appr_{:06}", self.next_id);
        let ticket = ApprovalTicket {
            approval_id: approval_id.clone(),
            host: host.into(),
            target: target.into(),
            diff_sha256: diff_sha256.into(),
            expires_at_sec: now_sec.saturating_add(ttl_sec),
            decided_by: None,
            state: TicketState::Pending,
        };
        self.tickets.insert(approval_id, ticket.clone());
        ticket
    }

    /// Records a human decision (approve or reject).
    ///
    /// # Errors
    /// Returns [`ErrorCode::InvalidInput`] if ticket is unknown or not pending,
    /// or [`ErrorCode::ApprovalTimeout`] if expired.
    pub fn decide(
        &mut self,
        approval_id: &str,
        actor: impl Into<String>,
        approve: bool,
        now_sec: u64,
    ) -> Result<ApprovalTicket, AtlasError> {
        let ticket = self.tickets.get_mut(approval_id).ok_or_else(|| {
            AtlasError::new(
                ErrorCode::InvalidInput,
                format!("approval ticket '{approval_id}' not found"),
            )
        })?;
        if ticket.state != TicketState::Pending {
            return Err(AtlasError::new(
                ErrorCode::InvalidInput,
                format!("approval ticket '{approval_id}' is not pending"),
            ));
        }
        if now_sec > ticket.expires_at_sec {
            return Err(AtlasError::new(
                ErrorCode::ApprovalTimeout,
                format!("approval ticket '{approval_id}' expired"),
            ));
        }
        ticket.decided_by = Some(actor.into());
        ticket.state = if approve {
            TicketState::Approved
        } else {
            TicketState::Rejected
        };
        Ok(ticket.clone())
    }

    /// Consumes an approved ticket exactly once if `(host, target, diff_sha256)` all match.
    ///
    /// # Errors
    /// Returns [`ErrorCode::ApprovalDenied`] on state/binding mismatch or replay,
    /// or [`ErrorCode::ApprovalTimeout`] when expired.
    pub fn consume(
        &mut self,
        approval_id: &str,
        host: &str,
        target: &str,
        diff_sha256: &str,
        now_sec: u64,
    ) -> Result<(), AtlasError> {
        let ticket = self.tickets.get_mut(approval_id).ok_or_else(|| {
            AtlasError::new(
                ErrorCode::ApprovalDenied,
                format!("approval ticket '{approval_id}' not found"),
            )
        })?;
        if now_sec > ticket.expires_at_sec {
            return Err(AtlasError::new(
                ErrorCode::ApprovalTimeout,
                format!("approval ticket '{approval_id}' expired"),
            ));
        }
        if ticket.state != TicketState::Approved {
            return Err(AtlasError::new(
                ErrorCode::ApprovalDenied,
                format!("approval ticket '{approval_id}' is not approved or already consumed"),
            ));
        }
        if ticket.host != host || ticket.target != target || ticket.diff_sha256 != diff_sha256 {
            return Err(AtlasError::new(
                ErrorCode::ApprovalDenied,
                "approval ticket binding mismatch (host, target, or diff_sha256 changed)",
            ));
        }
        ticket.state = TicketState::Consumed;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_single_use_and_diff_hash_binding() {
        let mut broker = ApprovalBroker::new();
        let t = broker.request("prod-01", "/etc/nginx/nginx.conf", "sha_v1", 100, 120);
        broker
            .decide(&t.approval_id, "human_ui", true, 110)
            .expect("approved");
        // Tampered diff hash must fail.
        assert_eq!(
            broker
                .consume(
                    &t.approval_id,
                    "prod-01",
                    "/etc/nginx/nginx.conf",
                    "sha_EVIL",
                    115
                )
                .unwrap_err()
                .code,
            ErrorCode::ApprovalDenied
        );
        // Valid consumption succeeds once.
        assert!(
            broker
                .consume(
                    &t.approval_id,
                    "prod-01",
                    "/etc/nginx/nginx.conf",
                    "sha_v1",
                    120
                )
                .is_ok()
        );
        // Replay must fail.
        assert_eq!(
            broker
                .consume(
                    &t.approval_id,
                    "prod-01",
                    "/etc/nginx/nginx.conf",
                    "sha_v1",
                    121
                )
                .unwrap_err()
                .code,
            ErrorCode::ApprovalDenied
        );
    }

    #[test]
    fn rejects_expired_approval() {
        let mut broker = ApprovalBroker::new();
        let t = broker.request("prod-01", "/etc/hosts", "sha_1", 100, 30);
        assert_eq!(
            broker
                .decide(&t.approval_id, "human_cli", true, 131)
                .unwrap_err()
                .code,
            ErrorCode::ApprovalTimeout
        );
    }
}
