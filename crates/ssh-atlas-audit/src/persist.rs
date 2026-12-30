//! Persistent append-only JSONL reader/writer and on-disk tamper verifier
//! (`TASK-007`, `REQ-011`, `SEC-007`, `TC-17`).

use crate::{AuditEntry, AuditLedger};
use ssh_atlas_core::{AtlasError, ErrorCode};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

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

/// Appends one fsynced hash-chained record to `path` (creating parent dirs as needed).
///
/// # Errors
/// Returns [`ErrorCode::ContractViolation`] if existing chain is tampered, or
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
    let mut ledger = load_ledger_file(path)?;
    let entry = ledger
        .append(
            ts,
            caller,
            actor,
            tool,
            host,
            target,
            outcome,
            pre_sha256,
            post_sha256,
        )
        .clone();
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
            '\\' => {
                if let Some(esc) = chars.next() {
                    match esc {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        other => out.push(other),
                    }
                }
            }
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
            "",
            "CONTRACT_VIOLATION",
            "",
            "",
        )
        .expect("append 1");
        assert_eq!(e1.seq, 1);
        assert_eq!(verify_jsonl_file(&path).expect("valid"), 2);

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
}
