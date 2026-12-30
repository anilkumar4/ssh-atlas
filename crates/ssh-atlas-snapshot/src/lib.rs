//! Content-addressed SHA-256 baseline snapshots, optimistic concurrency checks,
//! unified diff generation, and atomic rollback verification
//! (`TASK-005`, `REQ-005`, `TC-09`, `TC-10`).

use ssh_atlas_audit::sha256_hex;
use ssh_atlas_core::{AtlasError, ErrorCode};
use std::collections::BTreeMap;

/// Remote file ownership, permission mode, and optional `SELinux` context preserved on swap (`REQ-007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMetadata {
    /// Numeric UID owner.
    pub uid: u32,
    /// Numeric GID group.
    pub gid: u32,
    /// Octal permission mode string (e.g., `"0644"`).
    pub mode: String,
    /// Optional `SELinux` label (e.g., `"system_u:object_r:httpd_config_t:s0"`).
    pub selinux_context: Option<String>,
}

/// Captured immutable snapshot record for one remote file version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRecord {
    /// Stable snapshot identifier (`snap_<seq>`).
    pub snapshot_id: String,
    /// Remote host alias.
    pub host: String,
    /// Canonical remote POSIX path.
    pub remote_path: String,
    /// Full lowercase SHA-256 digest of captured bytes.
    pub sha256: String,
    /// Preserved metadata required for atomic `sudo` restore.
    pub metadata: FileMetadata,
    /// Capture timestamp (ISO-8601 UTC).
    pub captured_at: String,
}

/// In-memory content-addressed snapshot store (persisted locally in daemon mode).
#[derive(Debug, Default, Clone)]
pub struct SnapshotStore {
    blobs: BTreeMap<String, Vec<u8>>,
    records: BTreeMap<String, SnapshotRecord>,
    next_seq: u64,
}

impl SnapshotStore {
    /// Creates an empty [`SnapshotStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Captures bytes and metadata under a deterministic content-addressed SHA-256 key.
    pub fn capture(
        &mut self,
        host: impl Into<String>,
        remote_path: impl Into<String>,
        content: &[u8],
        metadata: FileMetadata,
        captured_at: impl Into<String>,
    ) -> SnapshotRecord {
        let sha256 = sha256_hex(content);
        self.blobs
            .entry(sha256.clone())
            .or_insert_with(|| content.to_vec());
        self.next_seq += 1;
        let snapshot_id = format!("snap_{:06}", self.next_seq);
        let record = SnapshotRecord {
            snapshot_id: snapshot_id.clone(),
            host: host.into(),
            remote_path: remote_path.into(),
            sha256,
            metadata,
            captured_at: captured_at.into(),
        };
        self.records.insert(snapshot_id, record.clone());
        record
    }

    /// Retrieves a snapshot record and its exact original bytes for rollback (`TC-10`).
    ///
    /// # Errors
    /// Returns [`ErrorCode::InvalidInput`] if the snapshot ID or blob is missing,
    /// or if blob integrity fails SHA-256 verification.
    pub fn load_for_rollback(
        &self,
        snapshot_id: &str,
    ) -> Result<(SnapshotRecord, &[u8]), AtlasError> {
        let rec = self.records.get(snapshot_id).ok_or_else(|| {
            AtlasError::new(
                ErrorCode::InvalidInput,
                format!("snapshot '{snapshot_id}' not found"),
            )
        })?;
        let blob = self.blobs.get(&rec.sha256).ok_or_else(|| {
            AtlasError::new(
                ErrorCode::ContractViolation,
                format!("snapshot blob '{}' missing for '{snapshot_id}'", rec.sha256),
            )
        })?;
        let actual_sha = sha256_hex(blob);
        if actual_sha != rec.sha256 {
            return Err(AtlasError::new(
                ErrorCode::ContractViolation,
                format!("snapshot '{snapshot_id}' blob integrity check failed"),
            ));
        }
        Ok((rec.clone(), blob.as_slice()))
    }
}

/// Enforces optimistic concurrency check before overwriting a remote file (`TC-09`).
///
/// # Errors
/// Returns [`ErrorCode::DriftConflict`] if `remote_current_sha256 != expected_sha256`.
pub fn check_optimistic_lock(
    remote_path: &str,
    expected_sha256: &str,
    remote_current_sha256: &str,
) -> Result<(), AtlasError> {
    if expected_sha256 != remote_current_sha256 {
        return Err(AtlasError::new(
            ErrorCode::DriftConflict,
            format!(
                "remote file '{remote_path}' changed out-of-band (expected {expected_sha256}, found {remote_current_sha256})"
            ),
        ));
    }
    Ok(())
}

/// Generates a compact deterministic line diff between `before` and `after`.
#[must_use]
pub fn unified_diff(remote_path: &str, before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();
    let max_len = old_lines.len().max(new_lines.len());
    let mut out = format!("--- a{remote_path}\n+++ b{remote_path}\n");
    for i in 0..max_len {
        match (old_lines.get(i), new_lines.get(i)) {
            (Some(a), Some(b)) if a == b => {
                out.push(' ');
                out.push_str(a);
                out.push('\n');
            }
            (Some(a), Some(b)) => {
                out.push('-');
                out.push_str(a);
                out.push('\n');
                out.push('+');
                out.push_str(b);
                out.push('\n');
            }
            (Some(a), None) => {
                out.push('-');
                out.push_str(a);
                out.push('\n');
            }
            (None, Some(b)) => {
                out.push('+');
                out.push_str(b);
                out.push('\n');
            }
            (None, None) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root_0644() -> FileMetadata {
        FileMetadata {
            uid: 0,
            gid: 0,
            mode: "0644".to_string(),
            selinux_context: None,
        }
    }

    #[test]
    fn captures_and_restores_exact_bytes_with_integrity_check() {
        let mut store = SnapshotStore::new();
        let rec = store.capture(
            "prod-web-01",
            "/etc/nginx/nginx.conf",
            b"worker_processes auto;\n",
            root_0644(),
            "2026-12-30T11:20:00Z",
        );
        let (loaded, bytes) = store
            .load_for_rollback(&rec.snapshot_id)
            .expect("valid blob");
        assert_eq!(loaded.metadata.mode, "0644");
        assert_eq!(bytes, b"worker_processes auto;\n");
    }

    #[test]
    fn detects_out_of_band_drift_conflict() {
        let err = check_optimistic_lock("/etc/nginx/nginx.conf", "aaa", "bbb").unwrap_err();
        assert_eq!(err.code, ErrorCode::DriftConflict);
    }

    #[test]
    fn produces_clean_unified_diff() {
        let diff = unified_diff("/etc/hosts", "127.0.0.1 localhost\n", "127.0.0.1 local\n");
        assert!(diff.contains("--- a/etc/hosts"));
        assert!(diff.contains("-127.0.0.1 localhost"));
        assert!(diff.contains("+127.0.0.1 local"));
    }
}
