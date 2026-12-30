//! Safe OpenSSH CLI execution bridge (`ADR-003`, `SEC-001`, `SEC-003`, `SEC-006`, `SEC-010`).
//!
//! Used directly when `TransportHint::OpenSshStdio` is active (including zero-trust
//! `ProxyCommand` gateways, `Match exec`, and OpenSSH 10+ PQC hosts). Enforces
//! `-o BatchMode=yes`, `-o StrictHostKeyChecking=yes`, strict host-alias allowlisting
//! (blocks SSH option injection such as `-oProxyCommand=...`), concurrent pipe reading
//! (deadlock-free), and bounded output capture.

use ssh_atlas_core::{AtlasError, ErrorCode};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;

/// Maximum output bytes captured from a single remote command (`SEC-010`).
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Maximum raw bytes allowed for inline editor reads (`read-raw`).
pub const MAX_RAW_EDIT_BYTES: usize = 2 * 1024 * 1024;

/// Captured UTF-8 result from an OpenSSH stdio command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    /// Process exit code (`0` = success).
    pub exit_code: i32,
    /// Bounded UTF-8 stdout (lossy-decoded if binary bytes appear).
    pub stdout: String,
    /// Bounded UTF-8 stderr (lossy-decoded if binary bytes appear).
    pub stderr: String,
    /// Whether stdout or stderr exceeded the byte limit and was truncated.
    pub truncated: bool,
}

/// Captured raw-byte result from an OpenSSH stdio command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawExecResult {
    /// Process exit code (`0` = success).
    pub exit_code: i32,
    /// Exact bounded stdout bytes (never lossy UTF-8 transcoded).
    pub stdout: Vec<u8>,
    /// Bounded UTF-8 stderr.
    pub stderr: String,
    /// Whether stdout or stderr exceeded the byte limit and was truncated.
    pub truncated: bool,
}

/// Validates an SSH host alias to block option injection (e.g., `-oProxyCommand=...`) (`SEC-003`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if empty, starts with `-`, exceeds 253 chars,
/// or contains unsafe characters.
pub fn validate_host_alias(host: &str) -> Result<(), AtlasError> {
    if host.is_empty() || host.starts_with('-') || host.len() > 253 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("invalid SSH host alias '{host}'"),
        ));
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':'))
    {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("unsafe character in SSH host alias '{host}'"),
        ));
    }
    Ok(())
}

/// Builds a hardened non-interactive OpenSSH command argv vector (`SEC-001`, `SEC-006`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `host` fails allowlist validation or
/// `remote_argv` is empty.
pub fn build_openssh_exec_argv(
    host: &str,
    remote_argv: &[String],
) -> Result<Vec<String>, AtlasError> {
    validate_host_alias(host)?;
    if remote_argv.is_empty() {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "remote command argv must not be empty",
        ));
    }
    let mut argv = vec![
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "--".to_string(),
        host.to_string(),
    ];
    for arg in remote_argv {
        argv.push(posix_single_quote(arg));
    }
    Ok(argv)
}

/// Quotes a single argument safely for POSIX `/bin/sh` (`'` -> `'\''`).
#[must_use]
pub fn posix_single_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn read_bounded_bytes<R: Read>(mut reader: R, limit: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::with_capacity(limit.min(8192));
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = limit.saturating_sub(buf.len());
                if n <= remaining {
                    buf.extend_from_slice(&chunk[..n]);
                } else {
                    buf.extend_from_slice(&chunk[..remaining]);
                    truncated = true;
                    // Drop reader so child receives broken pipe instead of deadlocking.
                    break;
                }
            }
        }
    }
    (buf, truncated)
}

fn read_bounded<R: Read>(reader: R, limit: usize) -> (String, bool) {
    let (bytes, truncated) = read_bounded_bytes(reader, limit);
    (String::from_utf8_lossy(&bytes).into_owned(), truncated)
}

fn spawn_and_collect_raw(
    program: &str,
    argv: &[String],
    stdin_bytes: Option<&[u8]>,
    stdout_limit: usize,
    stderr_limit: usize,
) -> Result<RawExecResult, AtlasError> {
    let mut child = Command::new(program)
        .args(argv)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            AtlasError::new(
                ErrorCode::TransportUnavailable,
                format!("failed to spawn {program} transport: {err}"),
            )
        })?;

    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    // Concurrent stdin writer + stdout/stderr readers eliminate pipe deadlocks.
    let (stdin_err, (stdout, out_trunc), (stderr, err_trunc)) = thread::scope(|scope| {
        let writer = child_stdin.zip(stdin_bytes).map(|(mut stdin, bytes)| {
            scope.spawn(move || {
                let res = stdin.write_all(bytes);
                drop(stdin);
                res
            })
        });
        let out_handle = scope.spawn(move || {
            child_stdout.map_or((Vec::new(), false), |r| read_bounded_bytes(r, stdout_limit))
        });
        let err_handle = scope.spawn(move || {
            child_stderr.map_or((String::new(), false), |r| read_bounded(r, stderr_limit))
        });
        let write_res = writer.and_then(|h| h.join().ok()).and_then(Result::err);
        let out_res = out_handle.join().unwrap_or_default();
        let err_res = err_handle.join().unwrap_or_default();
        (write_res, out_res, err_res)
    });

    if out_trunc || err_trunc {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|err| {
        AtlasError::new(
            ErrorCode::TransportUnavailable,
            format!("failed waiting on {program} process: {err}"),
        )
    })?;
    if let Some(err) = stdin_err {
        // Only treat BrokenPipe as an error when the remote process also exited cleanly?
        // Actually report non-zero exit status cleanly when remote closed stdin early.
        if err.kind() != std::io::ErrorKind::BrokenPipe {
            return Err(AtlasError::new(
                ErrorCode::TransportUnavailable,
                format!("failed streaming payload over {program} stdin: {err}"),
            ));
        }
    }
    Ok(RawExecResult {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
        truncated: out_trunc || err_trunc,
    })
}

/// Executes a pre-validated remote argv via the local system `ssh` binary.
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] on invalid alias/argv, or
/// [`ErrorCode::TransportUnavailable`] if spawning `ssh` fails.
pub fn run_openssh_command(host: &str, remote_argv: &[String]) -> Result<ExecResult, AtlasError> {
    let argv = build_openssh_exec_argv(host, remote_argv)?;
    let raw = spawn_and_collect_raw("ssh", &argv, None, MAX_OUTPUT_BYTES, MAX_OUTPUT_BYTES)?;
    Ok(ExecResult {
        exit_code: raw.exit_code,
        stdout: String::from_utf8_lossy(&raw.stdout).into_owned(),
        stderr: raw.stderr,
        truncated: raw.truncated,
    })
}

/// Executes a pre-validated remote argv returning exact stdout bytes (for `read-raw`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] on invalid alias/argv, or
/// [`ErrorCode::TransportUnavailable`] if spawning `ssh` fails.
pub fn run_openssh_command_raw(
    host: &str,
    remote_argv: &[String],
    max_stdout_bytes: usize,
) -> Result<RawExecResult, AtlasError> {
    let argv = build_openssh_exec_argv(host, remote_argv)?;
    spawn_and_collect_raw("ssh", &argv, None, max_stdout_bytes, MAX_OUTPUT_BYTES)
}

/// Executes a pre-validated remote argv via system `ssh`, streaming `stdin_bytes` safely.
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] on invalid alias/argv, or
/// [`ErrorCode::TransportUnavailable`] if spawning or writing to `ssh` fails.
pub fn run_openssh_command_with_stdin(
    host: &str,
    remote_argv: &[String],
    stdin_bytes: &[u8],
) -> Result<ExecResult, AtlasError> {
    let argv = build_openssh_exec_argv(host, remote_argv)?;
    let raw = spawn_and_collect_raw(
        "ssh",
        &argv,
        Some(stdin_bytes),
        MAX_OUTPUT_BYTES,
        MAX_OUTPUT_BYTES,
    )?;
    Ok(ExecResult {
        exit_code: raw.exit_code,
        stdout: String::from_utf8_lossy(&raw.stdout).into_owned(),
        stderr: raw.stderr,
        truncated: raw.truncated,
    })
}

/// Builds a hardened non-interactive `scp` argv vector (`BatchMode=yes`, `StrictHostKeyChecking=yes`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `host` fails allowlist validation or paths are empty.
pub fn build_scp_argv(
    host: &str,
    local_path: &str,
    remote_path: &str,
    upload: bool,
) -> Result<Vec<String>, AtlasError> {
    validate_host_alias(host)?;
    if local_path.is_empty() || remote_path.is_empty() {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "local and remote paths must be non-empty",
        ));
    }
    let remote_spec = format!("{host}:{remote_path}");
    let mut argv = vec![
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "--".to_string(),
    ];
    if upload {
        argv.push(local_path.to_string());
        argv.push(remote_spec);
    } else {
        argv.push(remote_spec);
        argv.push(local_path.to_string());
    }
    Ok(argv)
}

/// Runs a hardened `scp` upload or download transfer.
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] on invalid host/paths, or
/// [`ErrorCode::TransportUnavailable`] if spawning `scp` fails.
pub fn run_scp_transfer(
    host: &str,
    local_path: &str,
    remote_path: &str,
    upload: bool,
) -> Result<ExecResult, AtlasError> {
    let argv = build_scp_argv(host, local_path, remote_path, upload)?;
    let raw = spawn_and_collect_raw("scp", &argv, None, MAX_OUTPUT_BYTES, MAX_OUTPUT_BYTES)?;
    Ok(ExecResult {
        exit_code: raw.exit_code,
        stdout: String::from_utf8_lossy(&raw.stdout).into_owned(),
        stderr: raw.stderr,
        truncated: raw.truncated,
    })
}

/// Builds a hardened local TCP port-forward SSH argv (`-N -L local:remote_host:remote_port`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] on invalid host alias, zero port, or unsafe `remote_host`.
pub fn build_local_forward_argv(
    host: &str,
    local_port: u16,
    remote_host: &str,
    remote_port: u16,
    x11: bool,
) -> Result<Vec<String>, AtlasError> {
    validate_host_alias(host)?;
    validate_host_alias(remote_host)?;
    if local_port == 0 || remote_port == 0 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "forwarded ports must be between 1 and 65535",
        ));
    }
    let spec = format!("127.0.0.1:{local_port}:{remote_host}:{remote_port}");
    let mut argv = vec![
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "-o".to_string(),
        "ExitOnForwardFailure=yes".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
    ];
    if x11 {
        argv.push("-X".to_string());
    } else {
        argv.push("-N".to_string());
        argv.push("-L".to_string());
        argv.push(spec);
    }
    argv.push("--".to_string());
    argv.push(host.to_string());
    Ok(argv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ssh_option_injection_in_host_alias() {
        assert_eq!(
            validate_host_alias("-oProxyCommand=evil").unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            validate_host_alias("web-01;rm -rf /").unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert!(validate_host_alias("deploy@prod-web-01.internal").is_ok());
    }

    #[test]
    fn builds_hardened_argv_with_posix_single_quoting() {
        let remote = vec![
            "systemctl".to_string(),
            "status".to_string(),
            "it's".to_string(),
        ];
        let argv = build_openssh_exec_argv("prod-01", &remote).expect("valid");
        assert!(argv.contains(&"BatchMode=yes".to_string()));
        assert!(argv.contains(&"StrictHostKeyChecking=yes".to_string()));
        assert!(argv.contains(&"ForwardAgent=no".to_string()));
        assert_eq!(argv.last().map(String::as_str), Some("'it'\\''s'"));
    }

    #[test]
    fn bounded_reader_truncates_large_output() {
        let data = vec![b'a'; 128];
        let (text, truncated) = read_bounded(data.as_slice(), 32);
        assert_eq!(text.len(), 32);
        assert!(truncated);
    }

    #[test]
    fn builds_hardened_scp_upload_and_download_argv() {
        let up = build_scp_argv("web-01", "local.txt", "/tmp/local.txt", true).expect("valid");
        assert!(up.contains(&"StrictHostKeyChecking=yes".to_string()));
        assert_eq!(up.last().map(String::as_str), Some("web-01:/tmp/local.txt"));

        let dn = build_scp_argv("web-01", "local.txt", "/tmp/local.txt", false).expect("valid");
        assert_eq!(dn.last().map(String::as_str), Some("local.txt"));

        assert_eq!(
            build_scp_argv("-oEvil=1", "a", "/b", true)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn builds_hardened_local_forward_argv() {
        let fwd = build_local_forward_argv("prod-01", 8080, "127.0.0.1", 80, false).expect("valid");
        assert!(fwd.contains(&"127.0.0.1:8080:127.0.0.1:80".to_string()));
        assert!(fwd.contains(&"ExitOnForwardFailure=yes".to_string()));
        assert_eq!(
            build_local_forward_argv("prod-01", 0, "127.0.0.1", 80, false)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }

    #[cfg(windows)]
    #[test]
    fn concurrent_reader_handles_large_stderr_without_deadlock() {
        let args = vec![
            "/C".to_string(),
            "for /L %i in (1,1,500) do @echo err_line_%i 1>&2 & echo out_line_%i".to_string(),
        ];
        let res = spawn_and_collect_raw("cmd", &args, None, 65536, 65536).expect("cmd ok");
        assert_ne!(res.stdout, [] as [u8; 0]);
        assert_ne!(res.stderr, "");
    }
}
