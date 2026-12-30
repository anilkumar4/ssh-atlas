//! Single-use, diff-hash-bound Human-in-the-Loop (HITL) approval broker
//! (`TASK-008`, `REQ-010`, `SEC-008`, `TC-16`).
//!
//! Supports both in-memory testing via [`ApprovalBroker`] and cross-process
//! persisted tickets under `.ssh-atlas/.state/approvals/` with atomic writes,
//! collision-free nanosecond IDs, and exclusive lock-guarded single-use consumption.

use ssh_atlas_core::{AtlasError, ErrorCode};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

struct LockGuard {
    path: PathBuf,
}

impl LockGuard {
    fn acquire(target: &Path) -> Result<Self, AtlasError> {
        let mut lock_os = target.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        for attempt in 0..200 {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = write!(f, "{}", std::process::id());
                    return Ok(Self { path: lock_path });
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::AlreadyExists
                        || err.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    if err.kind() == std::io::ErrorKind::AlreadyExists
                        && let Ok(meta) = fs::metadata(&lock_path)
                        && let Ok(modified) = meta.modified()
                        && modified
                            .elapsed()
                            .is_ok_and(|d| d > Duration::from_secs(10))
                    {
                        let _ = fs::remove_file(&lock_path);
                        continue;
                    }
                    if attempt == 199 {
                        return Err(AtlasError::new(
                            ErrorCode::TransportUnavailable,
                            format!(
                                "timed out acquiring approval lock '{}': {err}",
                                lock_path.display()
                            ),
                        ));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => {
                    return Err(AtlasError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "unable to create approval lock '{}': {err}",
                            lock_path.display()
                        ),
                    ));
                }
            }
        }
        Err(AtlasError::new(
            ErrorCode::TransportUnavailable,
            "unable to acquire approval lock",
        ))
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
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

fn reject_control_chars(value: &str, field: &str) -> Result<(), AtlasError> {
    if value.contains('\n') || value.contains('\r') || value.contains('\0') {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("control character not allowed in approval field '{field}'"),
        ));
    }
    Ok(())
}

fn write_ticket_file_atomic(path: &Path, ticket: &ApprovalTicket) -> Result<(), AtlasError> {
    reject_control_chars(&ticket.approval_id, "approval_id")?;
    reject_control_chars(&ticket.host, "host")?;
    reject_control_chars(&ticket.target, "target")?;
    reject_control_chars(&ticket.diff_sha256, "diff_sha256")?;
    if let Some(actor) = &ticket.decided_by {
        reject_control_chars(actor, "decided_by")?;
    }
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
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{nanos}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);
    {
        let mut f = fs::File::create(&tmp_path).map_err(|err| {
            AtlasError::new(
                ErrorCode::InvalidInput,
                format!("unable to stage ticket '{}': {err}", tmp_path.display()),
            )
        })?;
        f.write_all(body.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|err| {
                let _ = fs::remove_file(&tmp_path);
                AtlasError::new(
                    ErrorCode::InvalidInput,
                    format!("unable to write ticket '{}': {err}", tmp_path.display()),
                )
            })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!("unable to commit ticket '{}': {err}", path.display()),
        )
    })?;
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
    let mut seen_keys = std::collections::BTreeSet::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if !seen_keys.insert(k) {
                return Err(AtlasError::new(
                    ErrorCode::ApprovalDenied,
                    format!("duplicate field '{k}' in approval ticket"),
                ));
            }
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

/// Persists a new collision-free pending HITL approval ticket under `state_dir/approvals/`.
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
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let prefix: String = diff_sha256.chars().take(8).collect();
    let approval_id = format!("appr_{nanos:x}_{prefix}");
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
    write_ticket_file_atomic(&path, &ticket)?;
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

/// Records an operator approve/reject decision on a persisted ticket under an exclusive lock.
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
    let _guard = LockGuard::acquire(&path)?;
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
    write_ticket_file_atomic(&path, &ticket)?;
    Ok(ticket)
}

/// Consumes a persisted approved ticket exactly once under an exclusive lock.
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
    let _guard = LockGuard::acquire(&path)?;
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
    write_ticket_file_atomic(&path, &ticket)?;
    Ok(())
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
    fn persists_approves_and_prevents_concurrent_replay() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ssh_atlas_appr_{unique}"));
        let req1 =
            persist_approval_request(&dir, "prod-01", "/etc/hosts", "deadbeef1234", 100, 120)
                .expect("persist 1");
        let req2 =
            persist_approval_request(&dir, "prod-01", "/etc/hosts", "deadbeef1234", 100, 120)
                .expect("persist 2");
        assert_ne!(
            req1.approval_id, req2.approval_id,
            "same-second requests must not collide"
        );
        assert_eq!(list_persisted_tickets(&dir).expect("list").len(), 2);

        decide_persisted_ticket(&dir, &req1.approval_id, "human_cli", true, 106).expect("approve");
        let mut handles = Vec::new();
        for _ in 0..4 {
            let d = dir.clone();
            let id = req1.approval_id.clone();
            handles.push(thread::spawn(move || {
                consume_persisted_ticket(&d, &id, "prod-01", "/etc/hosts", "deadbeef1234", 110)
                    .is_ok()
            }));
        }
        let successes = handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .filter(|&ok| ok)
            .count();
        assert_eq!(successes, 1, "exactly one consumer may win the race");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn blocks_newline_injection_in_ticket_fields() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ssh_atlas_appr_inj_{unique}"));
        let err = persist_approval_request(
            &dir,
            "prod-01",
            "/etc/hosts\nstate=approved",
            "deadbeef1234",
            100,
            120,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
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
