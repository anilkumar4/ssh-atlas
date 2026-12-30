//! Content-addressed SHA-256 baseline snapshots, optimistic concurrency checks,
//! LCS unified diff generation, disk persistence, and atomic rollback verification
//! (`TASK-005`, `REQ-005`, `TC-09`, `TC-10`).

use ssh_atlas_audit::sha256_hex;
use ssh_atlas_core::{AtlasError, ErrorCode, validate_sha256_hex};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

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
    /// Stable snapshot identifier (`snap_<seq>` or `snap_<unix>_<seq>`).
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

/// In-memory content-addressed snapshot store with optional disk persistence.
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

fn reject_control_chars(value: &str, field: &str) -> Result<(), AtlasError> {
    if value.contains('\n') || value.contains('\r') || value.contains('\0') {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("control character not allowed in snapshot field '{field}'"),
        ));
    }
    Ok(())
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), AtlasError> {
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
                format!("unable to stage snapshot file: {err}"),
            )
        })?;
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|err| {
                let _ = fs::remove_file(&tmp_path);
                AtlasError::new(
                    ErrorCode::InvalidInput,
                    format!("unable to write snapshot file: {err}"),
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
            format!("unable to commit snapshot file: {err}"),
        )
    })?;
    Ok(())
}

/// Persists a single content-addressed snapshot under `state_dir/snapshots/`.
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] on unsafe metadata or filesystem error.
pub fn persist_snapshot(
    state_dir: &Path,
    host: &str,
    remote_path: &str,
    content: &[u8],
    captured_at: &str,
) -> Result<SnapshotRecord, AtlasError> {
    reject_control_chars(host, "host")?;
    reject_control_chars(remote_path, "remote_path")?;
    reject_control_chars(captured_at, "captured_at")?;
    let snap_dir = state_dir.join("snapshots");
    let blob_dir = snap_dir.join("blobs");
    fs::create_dir_all(&blob_dir).map_err(|err| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!(
                "unable to create snapshot dir '{}': {err}",
                blob_dir.display()
            ),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&snap_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&blob_dir, fs::Permissions::from_mode(0o700));
    }
    let sha = sha256_hex(content);
    let blob_path = blob_dir.join(&sha);
    if !blob_path.exists() {
        write_file_atomic(&blob_path, content)?;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let snapshot_id = format!("snap_{nanos:x}_{}", &sha[..8]);
    let meta_path = snap_dir.join(format!("{snapshot_id}.meta"));
    let meta = format!(
        "snapshot_id={snapshot_id}\nhost={host}\nremote_path={remote_path}\nsha256={sha}\ncaptured_at={captured_at}\n"
    );
    write_file_atomic(&meta_path, meta.as_bytes())?;
    Ok(SnapshotRecord {
        snapshot_id,
        host: host.to_string(),
        remote_path: remote_path.to_string(),
        sha256: sha,
        metadata: FileMetadata {
            uid: 0,
            gid: 0,
            mode: "0644".to_string(),
            selinux_context: None,
        },
        captured_at: captured_at.to_string(),
    })
}

/// Loads a persisted snapshot and verifies its SHA-256 blob integrity (`snapshot show`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if missing or [`ErrorCode::ContractViolation`] if corrupt.
pub fn load_persisted_snapshot(
    state_dir: &Path,
    snapshot_id: &str,
) -> Result<(SnapshotRecord, Vec<u8>), AtlasError> {
    if !snapshot_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
        || snapshot_id.is_empty()
    {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("invalid snapshot id '{snapshot_id}'"),
        ));
    }
    let snap_dir = state_dir.join("snapshots");
    let meta_path = snap_dir.join(format!("{snapshot_id}.meta"));
    let meta_raw = fs::read_to_string(&meta_path).map_err(|err| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!("snapshot '{snapshot_id}' not found: {err}"),
        )
    })?;
    let mut host = String::new();
    let mut remote_path = String::new();
    let mut sha256 = String::new();
    let mut captured_at = String::new();
    let mut seen_keys = BTreeSet::new();
    for line in meta_raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if !seen_keys.insert(k) {
                return Err(AtlasError::new(
                    ErrorCode::ContractViolation,
                    format!("duplicate field '{k}' in snapshot meta '{snapshot_id}'"),
                ));
            }
            match k {
                "host" => host = v.to_string(),
                "remote_path" => remote_path = v.to_string(),
                "sha256" => sha256 = v.to_string(),
                "captured_at" => captured_at = v.to_string(),
                _ => {}
            }
        }
    }
    validate_sha256_hex(&sha256).map_err(|_| {
        AtlasError::new(
            ErrorCode::ContractViolation,
            format!("invalid sha256 digest in snapshot meta '{snapshot_id}'"),
        )
    })?;
    let blob = fs::read(snap_dir.join("blobs").join(&sha256)).map_err(|err| {
        AtlasError::new(
            ErrorCode::ContractViolation,
            format!("snapshot blob missing for '{snapshot_id}': {err}"),
        )
    })?;
    if sha256_hex(&blob) != sha256 {
        return Err(AtlasError::new(
            ErrorCode::ContractViolation,
            format!("snapshot '{snapshot_id}' blob integrity check failed"),
        ));
    }
    Ok((
        SnapshotRecord {
            snapshot_id: snapshot_id.to_string(),
            host,
            remote_path,
            sha256,
            metadata: FileMetadata {
                uid: 0,
                gid: 0,
                mode: "0644".to_string(),
                selinux_context: None,
            },
            captured_at,
        },
        blob,
    ))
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

/// Generates a crisp LCS-based unified diff between `before` and `after`.
///
/// Falls back to a linear line-by-index diff only for huge inputs (`> 500 x 500`) to bound memory.
#[must_use]
pub fn unified_diff(remote_path: &str, before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();
    let mut out = format!("--- a{remote_path}\n+++ b{remote_path}\n");

    let n = old_lines.len();
    let m = new_lines.len();
    if n.saturating_mul(m) > 250_000 {
        let max_len = n.max(m);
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
        return out;
    }

    // Standard bottom-up LCS DP table.
    let cols = m + 1;
    let mut dp = vec![0usize; (n + 1) * cols];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * cols + j] = if old_lines[i] == new_lines[j] {
                dp[(i + 1) * cols + (j + 1)] + 1
            } else {
                dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
            };
        }
    }

    let mut i = 0usize;
    let mut j = 0usize;
    while i < n || j < m {
        if i < n && j < m && old_lines[i] == new_lines[j] {
            out.push(' ');
            out.push_str(old_lines[i]);
            out.push('\n');
            i += 1;
            j += 1;
        } else if i < n && (j == m || dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)]) {
            out.push('-');
            out.push_str(old_lines[i]);
            out.push('\n');
            i += 1;
        } else {
            out.push('+');
            out.push_str(new_lines[j]);
            out.push('\n');
            j += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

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
    fn persists_and_verifies_snapshot_on_disk() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ssh_atlas_snap_{unique}"));
        let rec = persist_snapshot(
            &dir,
            "prod-01",
            "/etc/hosts",
            b"127.0.0.1 localhost\n",
            "2026-12-30T00:00:00Z",
        )
        .expect("persist");
        // Same content on another host must not collide with the first snapshot_id.
        let rec2 = persist_snapshot(
            &dir,
            "dev-01",
            "/etc/hosts",
            b"127.0.0.1 localhost\n",
            "2026-12-30T00:00:00Z",
        )
        .expect("persist 2");
        assert_ne!(rec.snapshot_id, rec2.snapshot_id);

        let (loaded, bytes) = load_persisted_snapshot(&dir, &rec.snapshot_id).expect("load");
        assert_eq!(loaded.host, "prod-01");
        assert_eq!(bytes, b"127.0.0.1 localhost\n");

        // Reject newline injection in metadata fields.
        assert_eq!(
            persist_snapshot(
                &dir,
                "prod-01",
                "/etc/a\nsha256=dead",
                b"x",
                "2026-12-30T00:00:00Z"
            )
            .unwrap_err()
            .code,
            ErrorCode::InvalidInput
        );

        // Reject path traversal inside tampered .meta sha256 field.
        fs::write(
            dir.join("snapshots").join("snap_bad.meta"),
            "snapshot_id=snap_bad\nhost=prod-01\nremote_path=/etc/hosts\nsha256=../../secret\ncaptured_at=2026\n",
        )
        .expect("write bad meta");
        assert_eq!(
            load_persisted_snapshot(&dir, "snap_bad").unwrap_err().code,
            ErrorCode::ContractViolation
        );

        // Reject traversal snapshot id.
        assert_eq!(
            load_persisted_snapshot(&dir, "../evil").unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_out_of_band_drift_conflict() {
        let err = check_optimistic_lock("/etc/nginx/nginx.conf", "aaa", "bbb").unwrap_err();
        assert_eq!(err.code, ErrorCode::DriftConflict);
    }

    #[test]
    fn produces_clean_lcs_unified_diff() {
        let diff = unified_diff(
            "/etc/hosts",
            "line1\nline2\nline3\n",
            "inserted\nline1\nline2\nline3\n",
        );
        assert!(diff.contains("--- a/etc/hosts"));
        assert!(diff.contains("+inserted\n line1\n line2\n line3\n"));
        assert!(!diff.contains("-line1"));
    }
}
