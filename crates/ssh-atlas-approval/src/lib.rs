//! Single-use, diff-hash-bound Human-in-the-Loop (HITL) approval broker
//! (`TASK-008`, `REQ-010`, `SEC-008`, `TC-16`).
//!
//! Supports both in-memory testing via [`ApprovalBroker`] and cross-process
//! persisted tickets under `.ssh-atlas/.state/approvals/` so humans can approve
//! MCP `plan_remote_change` tickets via `ssh-atlas approval approve <id>`.

use ssh_atlas_core::{AtlasError, ErrorCode};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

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

impl TicketState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Consumed => "consumed",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            "consumed" => Some(Self::Consumed),
            _ => None,
        }
    }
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

fn validate_approval_id(approval_id: &str) -> Result<(), AtlasError> {
    if approval_id.is_empty()
        || !approval_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("invalid approval ticket id '{approval_id}'"),
        ));
    }
    Ok(())
}

fn ticket_path(state_dir: &Path, approval_id: &str) -> Result<PathBuf, AtlasError> {
    validate_approval_id(approval_id)?;
    Ok(state_dir
        .join("approvals")
        .join(format!("{approval_id}.ticket")))
}

fn write_ticket_file(path: &Path, ticket: &ApprovalTicket) -> Result<(), AtlasError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            AtlasError::new(
                ErrorCode::InvalidInput,
                format!(
                    "unable to create approvals dir '{}': {err}",
                    parent.display()
                ),
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let body = format!(
        "approval_id={}\nhost={}\ntarget={}\ndiff_sha256={}\nexpires_at_sec={}\ndecided_by={}\nstate={}\n",
        ticket.approval_id,
        ticket.host,
        ticket.target,
        ticket.diff_sha256,
        ticket.expires_at_sec,
        ticket.decided_by.as_deref().unwrap_or(""),
        ticket.state.as_str()
    );
    fs::write(path, body).map_err(|err| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!(
                "unable to write approval ticket '{}': {err}",
                path.display()
            ),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn read_ticket_file(path: &Path) -> Result<ApprovalTicket, AtlasError> {
    let raw = fs::read_to_string(path).map_err(|err| {
        AtlasError::new(
            ErrorCode::ApprovalDenied,
            format!("approval ticket unreadable '{}': {err}", path.display()),
        )
    })?;
    let mut approval_id = String::new();
    let mut host = String::new();
    let mut target = String::new();
    let mut diff_sha256 = String::new();
    let mut expires_at_sec = 0u64;
    let mut decided_by = None;
    let mut state = None;
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "approval_id" => approval_id = v.to_string(),
                "host" => host = v.to_string(),
                "target" => target = v.to_string(),
                "diff_sha256" => diff_sha256 = v.to_string(),
                "expires_at_sec" => expires_at_sec = v.parse().unwrap_or(0),
                "decided_by" if !v.is_empty() => decided_by = Some(v.to_string()),
                "state" => state = TicketState::parse(v),
                _ => {}
            }
        }
    }
    let state = state.ok_or_else(|| {
        AtlasError::new(ErrorCode::ApprovalDenied, "corrupt approval ticket state")
    })?;
    Ok(ApprovalTicket {
        approval_id,
        host,
        target,
        diff_sha256,
        expires_at_sec,
        decided_by,
        state,
    })
}

/// Persists a new pending HITL approval ticket under `state_dir/approvals/`.
///
/// # Errors
/// Returns [`AtlasError`] on filesystem error.
pub fn persist_approval_request(
    state_dir: &Path,
    host: &str,
    target: &str,
    diff_sha256: &str,
    now_sec: u64,
    ttl_sec: u64,
) -> Result<ApprovalTicket, AtlasError> {
    let prefix: String = diff_sha256.chars().take(8).collect();
    let approval_id = format!("appr_{now_sec}_{prefix}");
    let ticket = ApprovalTicket {
        approval_id: approval_id.clone(),
        host: host.to_string(),
        target: target.to_string(),
        diff_sha256: diff_sha256.to_string(),
        expires_at_sec: now_sec.saturating_add(ttl_sec),
        decided_by: None,
        state: TicketState::Pending,
    };
    let path = ticket_path(state_dir, &approval_id)?;
    write_ticket_file(&path, &ticket)?;
    Ok(ticket)
}

/// Lists all persisted approval tickets under `state_dir/approvals/`.
///
/// # Errors
/// Returns [`AtlasError`] on unreadable directory.
pub fn list_persisted_tickets(state_dir: &Path) -> Result<Vec<ApprovalTicket>, AtlasError> {
    let dir = state_dir.join("approvals");
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir)
        .map_err(|err| AtlasError::new(ErrorCode::InvalidInput, format!("{err}")))?
        .flatten()
    {
        if entry.path().extension().is_some_and(|e| e == "ticket")
            && let Ok(t) = read_ticket_file(&entry.path())
        {
            out.push(t);
        }
    }
    out.sort_by(|a, b| a.approval_id.cmp(&b.approval_id));
    Ok(out)
}

/// Records an operator approve/reject decision on a persisted ticket.
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if missing/not pending or [`ErrorCode::ApprovalTimeout`] if expired.
pub fn decide_persisted_ticket(
    state_dir: &Path,
    approval_id: &str,
    actor: &str,
    approve: bool,
    now_sec: u64,
) -> Result<ApprovalTicket, AtlasError> {
    let path = ticket_path(state_dir, approval_id)?;
    let mut ticket = read_ticket_file(&path)?;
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
    ticket.decided_by = Some(actor.to_string());
    ticket.state = if approve {
        TicketState::Approved
    } else {
        TicketState::Rejected
    };
    write_ticket_file(&path, &ticket)?;
    Ok(ticket)
}

/// Consumes a persisted approved ticket exactly once if `(host, target, diff_sha256)` all match.
///
/// # Errors
/// Returns [`ErrorCode::ApprovalDenied`] on state/binding mismatch or replay,
/// or [`ErrorCode::ApprovalTimeout`] when expired.
pub fn consume_persisted_ticket(
    state_dir: &Path,
    approval_id: &str,
    host: &str,
    target: &str,
    diff_sha256: &str,
    now_sec: u64,
) -> Result<(), AtlasError> {
    let path = ticket_path(state_dir, approval_id)?;
    let mut ticket = read_ticket_file(&path)?;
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
    write_ticket_file(&path, &ticket)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn enforces_single_use_and_diff_hash_binding() {
        let mut broker = ApprovalBroker::new();
        let t = broker.request("prod-01", "/etc/nginx/nginx.conf", "sha_v1", 100, 120);
        broker
            .decide(&t.approval_id, "human_ui", true, 110)
            .expect("approved");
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
    fn persists_approves_and_consumes_single_use_ticket_on_disk() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ssh_atlas_appr_{unique}"));
        let req = persist_approval_request(&dir, "prod-01", "/etc/hosts", "deadbeef1234", 100, 120)
            .expect("persist");
        assert_eq!(list_persisted_tickets(&dir).expect("list").len(), 1);
        assert_eq!(
            consume_persisted_ticket(
                &dir,
                &req.approval_id,
                "prod-01",
                "/etc/hosts",
                "deadbeef1234",
                105
            )
            .unwrap_err()
            .code,
            ErrorCode::ApprovalDenied
        );
        decide_persisted_ticket(&dir, &req.approval_id, "human_cli", true, 106).expect("approve");
        assert!(
            consume_persisted_ticket(
                &dir,
                &req.approval_id,
                "prod-01",
                "/etc/hosts",
                "deadbeef1234",
                110
            )
            .is_ok()
        );
        // Replay fails.
        assert_eq!(
            consume_persisted_ticket(
                &dir,
                &req.approval_id,
                "prod-01",
                "/etc/hosts",
                "deadbeef1234",
                111
            )
            .unwrap_err()
            .code,
            ErrorCode::ApprovalDenied
        );
        let _ = fs::remove_dir_all(&dir);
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
