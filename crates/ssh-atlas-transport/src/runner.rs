//! Safe OpenSSH CLI execution bridge (`ADR-003`, `SEC-001`, `SEC-003`, `SEC-006`, `SEC-010`).
//!
//! Used directly when `TransportHint::OpenSshStdio` is active (including zero-trust
//! `ProxyCommand` gateways, `Match exec`, and OpenSSH 10+ PQC hosts). Enforces
//! `-o BatchMode=yes`, `-o StrictHostKeyChecking=yes`, strict host-alias allowlisting
//! (blocks SSH option injection such as `-oProxyCommand=...`), and bounded output capture.

use ssh_atlas_core::{AtlasError, ErrorCode};
use std::io::{Read, Write};
use std::process::{Command, Stdio};

/// Maximum output bytes captured from a single remote command (`SEC-010`).
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Captured result from an OpenSSH stdio command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    /// Process exit code (`0` = success).
    pub exit_code: i32,
    /// Bounded UTF-8 stdout (lossy-decoded if binary bytes appear).
    pub stdout: String,
    /// Bounded UTF-8 stderr (lossy-decoded if binary bytes appear).
    pub stderr: String,
    /// Whether stdout or stderr exceeded [`MAX_OUTPUT_BYTES`] and was truncated.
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
    // Single-quote each POSIX remote argument safely so remote shell never interprets metachars.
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

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> (String, bool) {
    let mut buf = vec![0u8; limit.saturating_add(1)];
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
    let truncated = total > limit;
    let take = total.min(limit);
    (
        String::from_utf8_lossy(&buf[..take]).into_owned(),
        truncated,
    )
}

/// Executes a pre-validated remote argv via the local system `ssh` binary.
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] on invalid alias/argv, or
/// [`ErrorCode::TransportUnavailable`] if spawning `ssh` fails.
pub fn run_openssh_command(host: &str, remote_argv: &[String]) -> Result<ExecResult, AtlasError> {
    let argv = build_openssh_exec_argv(host, remote_argv)?;
    let mut child = Command::new("ssh")
        .args(&argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            AtlasError::new(
                ErrorCode::TransportUnavailable,
                format!("failed to spawn ssh transport: {err}"),
            )
        })?;

    let (stdout, out_trunc) = child.stdout.take().map_or((String::new(), false), |r| {
        read_bounded(r, MAX_OUTPUT_BYTES)
    });
    let (stderr, err_trunc) = child.stderr.take().map_or((String::new(), false), |r| {
        read_bounded(r, MAX_OUTPUT_BYTES)
    });

    let status = child.wait().map_err(|err| {
        AtlasError::new(
            ErrorCode::TransportUnavailable,
            format!("failed waiting on ssh process: {err}"),
        )
    })?;
    Ok(ExecResult {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
        truncated: out_trunc || err_trunc,
    })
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
    let mut child = Command::new("ssh")
        .args(&argv)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            AtlasError::new(
                ErrorCode::TransportUnavailable,
                format!("failed to spawn ssh transport: {err}"),
            )
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes).map_err(|err| {
            AtlasError::new(
                ErrorCode::TransportUnavailable,
                format!("failed streaming payload over ssh stdin: {err}"),
            )
        })?;
    }

    let (stdout, out_trunc) = child.stdout.take().map_or((String::new(), false), |r| {
        read_bounded(r, MAX_OUTPUT_BYTES)
    });
    let (stderr, err_trunc) = child.stderr.take().map_or((String::new(), false), |r| {
        read_bounded(r, MAX_OUTPUT_BYTES)
    });

    let status = child.wait().map_err(|err| {
        AtlasError::new(
            ErrorCode::TransportUnavailable,
            format!("failed waiting on ssh process: {err}"),
        )
    })?;
    Ok(ExecResult {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
        truncated: out_trunc || err_trunc,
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
    let mut child = Command::new("scp")
        .args(&argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            AtlasError::new(
                ErrorCode::TransportUnavailable,
                format!("failed to spawn scp transport: {err}"),
            )
        })?;

    let (stdout, out_trunc) = child.stdout.take().map_or((String::new(), false), |r| {
        read_bounded(r, MAX_OUTPUT_BYTES)
    });
    let (stderr, err_trunc) = child.stderr.take().map_or((String::new(), false), |r| {
        read_bounded(r, MAX_OUTPUT_BYTES)
    });
    let status = child.wait().map_err(|err| {
        AtlasError::new(
            ErrorCode::TransportUnavailable,
            format!("failed waiting on scp process: {err}"),
        )
    })?;
    Ok(ExecResult {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
        truncated: out_trunc || err_trunc,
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
}
