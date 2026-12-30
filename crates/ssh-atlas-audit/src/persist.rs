//! Persistent append-only JSONL reader/writer and on-disk tamper verifier
//! (`TASK-007`, `REQ-011`, `SEC-007`, `TC-17`).
//!
//! Uses an atomic exclusive `.lock` sidecar to prevent concurrent multi-process
//! writes (e.g., MCP + IDE save) from breaking the hash chain, and O(1) tail lookup
//! on append instead of re-parsing the full ledger on every write.

use crate::{AuditEntry, AuditLedger, GENESIS_HASH};
use ssh_atlas_core::{AtlasError, ErrorCode};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

/// Parses a single JSONL line produced by [`AuditEntry::to_jsonl`].
///
/// # Errors
/// Returns [`ErrorCode::ContractViolation`] if required fields are missing or malformed.
pub fn parse_entry_jsonl(line: &str) -> Result<AuditEntry, AtlasError> {
    let seq_str = extract_number(line, "seq")
        .ok_or_else(|| corrupt("missing numeric field 'seq'".to_string()))?;
    let seq: u64 = seq_str
        .parse()
        .map_err(|_| corrupt(format!("invalid seq '{seq_str}'")))?;
    let get = |k: &str| {
        extract_string(line, k).ok_or_else(|| corrupt(format!("missing string field '{k}'")))
    };
    Ok(AuditEntry {
        seq,
        ts: get("ts")?,
        prev_hash: get("prev_hash")?,
        caller: get("caller")?,
        actor: get("actor")?,
        tool: get("tool")?,
        host: get("host")?,
        target: get("target")?,
        outcome: get("outcome")?,
        pre_sha256: get("pre_sha256")?,
        post_sha256: get("post_sha256")?,
        entry_hash: get("entry_hash")?,
    })
}

/// Loads an [`AuditLedger`] from a JSONL file on disk (empty ledger if file does not exist).
///
/// # Errors
/// Returns [`ErrorCode::ContractViolation`] if any line is corrupt or fails chain verification.
pub fn load_ledger_file(path: &Path) -> Result<AuditLedger, AtlasError> {
    if !path.exists() {
        return Ok(AuditLedger::new());
    }
    let raw_content = fs::read_to_string(path).map_err(|err| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!("unable to read audit log '{}': {err}", path.display()),
        )
    })?;
    let content = raw_content.strip_prefix('\u{feff}').unwrap_or(&raw_content);
    let mut entries = Vec::new();
    for (idx, raw) in content.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry = parse_entry_jsonl(trimmed).map_err(|err| {
            corrupt(format!(
                "corrupt audit line {} in '{}': {}",
                idx + 1,
                path.display(),
                err.message
            ))
        })?;
        entries.push(entry);
    }
    let ledger = AuditLedger { entries };
    ledger.verify_chain()?;
    Ok(ledger)
}

/// Verifies an on-disk hash-chained JSONL audit file and returns its entry count (`TC-17`).
///
/// # Errors
/// Returns [`ErrorCode::ContractViolation`] on any missing/corrupt/tampered record.
pub fn verify_jsonl_file(path: &Path) -> Result<usize, AtlasError> {
    if !path.exists() {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("audit log file '{}' not found", path.display()),
        ));
    }
    let ledger = load_ledger_file(path)?;
    Ok(ledger.entries().len())
}

/// Returns the last `limit` audit entries, optionally filtered by exact `host`.
///
/// # Errors
/// Returns [`AtlasError`] if the ledger file is unreadable or tampered.
pub fn read_tail_entries(
    path: &Path,
    host_filter: Option<&str>,
    limit: usize,
) -> Result<Vec<AuditEntry>, AtlasError> {
    let ledger = load_ledger_file(path)?;
    let filtered: Vec<AuditEntry> = ledger
        .entries()
        .iter()
        .filter(|e| host_filter.is_none_or(|h| e.host == h))
        .cloned()
        .collect();
    let start = filtered.len().saturating_sub(limit);
    Ok(filtered[start..].to_vec())
}

/// Resolves a `--since` filter accepting either ISO-8601 UTC (`2026-12-30T00:00:00Z`)
/// or relative durations (`30m`, `24h`, `7d`).
#[must_use]
pub fn resolve_since_timestamp(raw: &str, now_secs: u64) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let multiplier = if let Some(num) = trimmed.strip_suffix('m') {
        num.parse::<u64>().ok().map(|n| n.saturating_mul(60))
    } else if let Some(num) = trimmed.strip_suffix('h') {
        num.parse::<u64>().ok().map(|n| n.saturating_mul(3600))
    } else if let Some(num) = trimmed.strip_suffix('d') {
        num.parse::<u64>().ok().map(|n| n.saturating_mul(86_400))
    } else {
        None
    };
    if let Some(delta) = multiplier {
        return ssh_atlas_core::unix_secs_to_iso8601(now_secs.saturating_sub(delta));
    }
    trimmed.to_string()
}

/// Returns all audit entries with ISO-8601 timestamp `>= since_iso` (supports `30m`, `24h`, `7d`).
///
/// # Errors
/// Returns [`AtlasError`] if the ledger file is unreadable or tampered.
pub fn export_entries_since(path: &Path, since_iso: &str) -> Result<Vec<AuditEntry>, AtlasError> {
    let cutoff = resolve_since_timestamp(since_iso, ssh_atlas_core::unix_now_secs());
    let ledger = load_ledger_file(path)?;
    Ok(ledger
        .entries()
        .iter()
        .filter(|e| e.ts.as_str() >= cutoff.as_str())
        .cloned()
        .collect())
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
                    // Recover stale lock files left behind by a SIGKILL crash (> 10 seconds old).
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
                    // On Windows, opening a lock file in delete-pending state yields PermissionDenied.
                    if attempt == 199 {
                        return Err(AtlasError::new(
                            ErrorCode::TransportUnavailable,
                            format!(
                                "timed out acquiring audit lock '{}': {err}",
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
                            "unable to create audit lock '{}': {err}",
                            lock_path.display()
                        ),
                    ));
                }
            }
        }
        Err(AtlasError::new(
            ErrorCode::TransportUnavailable,
            "unable to acquire audit lock",
        ))
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn read_last_entry(path: &Path) -> Result<Option<AuditEntry>, AtlasError> {
    if !path.exists() {
        return Ok(None);
    }
    let mut file = File::open(path).map_err(|err| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!("unable to open audit log '{}': {err}", path.display()),
        )
    })?;
    let len = file
        .metadata()
        .map_err(|err| {
            AtlasError::new(
                ErrorCode::InvalidInput,
                format!("unable to stat audit log '{}': {err}", path.display()),
            )
        })?
        .len();
    if len == 0 {
        return Ok(None);
    }
    // Read trailing 16 KiB window; if last line was truncated by the window, fall back to full load.
    let read_len = len.min(16 * 1024);
    file.seek(SeekFrom::Start(len - read_len)).map_err(|err| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!("unable to seek audit log '{}': {err}", path.display()),
        )
    })?;
    let mut buf = Vec::with_capacity(usize::try_from(read_len).unwrap_or(16 * 1024));
    file.read_to_end(&mut buf).map_err(|err| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!("unable to read audit log '{}': {err}", path.display()),
        )
    })?;
    let text = String::from_utf8_lossy(&buf);
    let cleaned = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let Some(last_line) = cleaned.lines().rev().find(|l| !l.trim().is_empty()) else {
        return Ok(None);
    };
    let entry = if let Ok(parsed) = parse_entry_jsonl(last_line.trim()) {
        parsed
    } else if read_len < len {
        let full = load_ledger_file(path)?;
        return Ok(full.entries().last().cloned());
    } else {
        parse_entry_jsonl(last_line.trim())?
    };
    if entry.entry_hash != entry.compute_hash() {
        return Err(corrupt(format!(
            "audit tail entry_hash tampered at seq {}",
            entry.seq
        )));
    }
    Ok(Some(entry))
}

/// Appends one fsynced hash-chained record to `path` under an exclusive lock (O(1) tail seek).
///
/// # Errors
/// Returns [`ErrorCode::ContractViolation`] if the existing tail is tampered, or
/// [`ErrorCode::InvalidInput`] on filesystem error.
#[allow(clippy::too_many_arguments)]
pub fn append_entry_to_file(
    path: &Path,
    ts: &str,
    caller: &str,
    actor: &str,
    tool: &str,
    host: &str,
    target: &str,
    outcome: &str,
    pre_sha256: &str,
    post_sha256: &str,
) -> Result<AuditEntry, AtlasError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| {
                AtlasError::new(
                    ErrorCode::InvalidInput,
                    format!("unable to create audit dir '{}': {err}", parent.display()),
                )
            })?;
        }
    }
    let _guard = LockGuard::acquire(path)?;
    let (seq, prev_hash) = match read_last_entry(path)? {
        Some(last) => (last.seq.saturating_add(1), last.entry_hash),
        None => (0, GENESIS_HASH.to_string()),
    };
    let mut entry = AuditEntry {
        seq,
        ts: ts.to_string(),
        prev_hash,
        caller: caller.to_string(),
        actor: actor.to_string(),
        tool: tool.to_string(),
        host: host.to_string(),
        target: target.to_string(),
        outcome: outcome.to_string(),
        pre_sha256: pre_sha256.to_string(),
        post_sha256: post_sha256.to_string(),
        entry_hash: String::new(),
    };
    entry.entry_hash = entry.compute_hash();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|err| {
            AtlasError::new(
                ErrorCode::InvalidInput,
                format!("unable to open audit log '{}': {err}", path.display()),
            )
        })?;
    writeln!(file, "{}", entry.to_jsonl())
        .and_then(|()| file.sync_all())
        .map_err(|err| {
            AtlasError::new(
                ErrorCode::InvalidInput,
                format!("unable to write audit log '{}': {err}", path.display()),
            )
        })?;
    Ok(entry)
}

fn corrupt(msg: String) -> AtlasError {
    AtlasError::new(ErrorCode::ContractViolation, msg)
}

fn extract_number<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":");
    let pos = json.find(&needle)?;
    let rest = json[pos + needle.len()..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 { None } else { Some(&rest[..end]) }
}

fn extract_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000c}'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?);
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    let decoded = char::from_u32(code)?;
                    out.push(decoded);
                }
                other => out.push(other),
            },
            '"' => return Some(out),
            other => out.push(other),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn persists_verifies_and_detects_on_disk_tamper() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("ssh_atlas_audit_test_{unique}.jsonl"));

        let e0 = append_entry_to_file(
            &path,
            "2026-12-30T12:00:00Z",
            "mcp:stdio",
            "policy",
            "plan_remote_change",
            "prod-01",
            "/etc/nginx/nginx.conf",
            "ok",
            "aaa",
            "bbb",
        )
        .expect("append 0");
        assert_eq!(e0.seq, 0);

        let e1 = append_entry_to_file(
            &path,
            "2026-12-30T12:00:01Z",
            "mcp:stdio",
            "policy",
            "shell_exec_safe",
            "prod-01",
            "ctrl\u{0007}char",
            "CONTRACT_VIOLATION",
            "",
            "",
        )
        .expect("append 1");
        assert_eq!(e1.seq, 1);
        assert_eq!(verify_jsonl_file(&path).expect("valid"), 2);

        let tail = read_tail_entries(&path, Some("prod-01"), 1).expect("tail");
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].target, "ctrl\u{0007}char");

        let exported = export_entries_since(&path, "2026-12-30T12:00:01Z").expect("export");
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].seq, 1);

        assert_eq!(
            resolve_since_timestamp("24h", 1_767_139_200),
            "2025-12-30T00:00:00Z"
        );
        assert_eq!(
            resolve_since_timestamp("30m", 1_767_139_200),
            "2025-12-30T23:30:00Z"
        );
        assert_eq!(
            resolve_since_timestamp("7d", 1_767_139_200),
            "2025-12-24T00:00:00Z"
        );

        // Tamper 1 field on disk.
        let tampered = fs::read_to_string(&path)
            .expect("read")
            .replace("\"ok\"", "\"TAMPERED\"");
        fs::write(&path, tampered).expect("write tampered");
        assert_eq!(
            verify_jsonl_file(&path).unwrap_err().code,
            ErrorCode::ContractViolation
        );

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn concurrent_appends_preserve_valid_chain() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("ssh_atlas_audit_conc_{unique}.jsonl"));
        let mut handles = Vec::new();
        for i in 0..8 {
            let p = path.clone();
            handles.push(thread::spawn(move || {
                append_entry_to_file(
                    &p,
                    "2026-12-30T12:00:00Z",
                    "test",
                    "thread",
                    &format!("op_{i}"),
                    "dev-01",
                    "/tmp/a",
                    "ok",
                    "",
                    "",
                )
                .expect("append");
            }));
        }
        for h in handles {
            h.join().expect("join");
        }
        assert_eq!(verify_jsonl_file(&path).expect("valid chain"), 8);
        let _ = fs::remove_file(&path);
    }
}
