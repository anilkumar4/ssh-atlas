//! Local IPC daemon lifecycle & Unix domain socket listener
//! (`ADR-004`, `SEC-008`, `REQ-001`, `07_ops_runbook_and_slo.md`).
//!
//! Runs zero-TCP local IPC strictly inside user-owned `0700` state directories
//! (`0600` Unix socket on Linux/macOS; Win32 Named Pipe endpoint tracking on Windows).

use ssh_atlas_core::{ATLAS_VERSION, AtlasError, ErrorCode, PROTOCOL_VERSION, utc_now_iso8601};
use ssh_atlas_ipc::{IpcHeader, default_ipc_endpoint, validate_frame};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn daemon_state_dir(workspace: &Path) -> PathBuf {
    let base = workspace.join(".ssh-atlas").join(".state");
    let _ = fs::create_dir_all(&base);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&base, fs::Permissions::from_mode(0o700));
    }
    base
}

fn pid_file_path(workspace: &Path) -> PathBuf {
    daemon_state_dir(workspace).join("daemon.pid")
}

fn current_endpoint() -> String {
    let user = env::var("USERNAME")
        .or_else(|_| env::var("USER"))
        .unwrap_or_else(|_| "user".to_string());
    let home = env::var("USERPROFILE").or_else(|_| env::var("HOME")).ok();
    default_ipc_endpoint(&user, home.as_deref())
}

/// Dispatches `ssh-atlas daemon [start|status|restart|stop]`.
///
/// # Errors
/// Returns [`AtlasError`] on invalid subcommand or IPC socket setup error.
pub fn cmd_daemon(rest: &[String], workspace: &Path) -> Result<(), AtlasError> {
    let sub = rest.first().map_or("status", String::as_str);
    match sub {
        "status" => {
            let pid_path = pid_file_path(workspace);
            let ep = current_endpoint();
            if let Ok(raw) = fs::read_to_string(&pid_path) {
                println!(
                    "ssh-atlasd status: tracked (endpoint={ep}, version={ATLAS_VERSION}, protocol={PROTOCOL_VERSION})\n{}",
                    raw.trim()
                );
            } else {
                println!(
                    "ssh-atlasd status: stopped (endpoint={ep}, version={ATLAS_VERSION}, protocol={PROTOCOL_VERSION})"
                );
            }
            Ok(())
        }
        "stop" => {
            let pid_path = pid_file_path(workspace);
            if pid_path.exists() {
                let _ = fs::remove_file(&pid_path);
                println!("ssh-atlasd: state cleared (stopped)");
            } else {
                println!("ssh-atlasd: already stopped");
            }
            Ok(())
        }
        "restart" => {
            let _ = fs::remove_file(pid_file_path(workspace));
            start_daemon(workspace, rest.iter().any(|a| a == "--oneshot"))
        }
        "start" => start_daemon(workspace, rest.iter().any(|a| a == "--oneshot")),
        other => Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!(
                "unknown daemon subcommand '{other}' (expected start | status | restart | stop)"
            ),
        )),
    }
}

fn start_daemon(workspace: &Path, oneshot: bool) -> Result<(), AtlasError> {
    let ep = current_endpoint();
    let pid_path = pid_file_path(workspace);
    let pid = std::process::id();
    let meta = format!(
        "pid={pid}\nendpoint={ep}\nversion={ATLAS_VERSION}\nprotocol={PROTOCOL_VERSION}\nstarted_at={}\n",
        utc_now_iso8601()
    );
    fs::write(&pid_path, meta).map_err(|err| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!(
                "unable to write daemon pid file '{}': {err}",
                pid_path.display()
            ),
        )
    })?;

    // Validate IPC envelope contract at startup (`SEC-008`).
    let startup_hdr = IpcHeader {
        protocol_version: PROTOCOL_VERSION,
        caller: "daemon:self".to_string(),
        method: "daemon.boot".to_string(),
    };
    validate_frame(&startup_hdr, 1)?;

    #[cfg(unix)]
    {
        if !oneshot {
            return run_unix_socket_daemon(Path::new(&ep), &pid_path);
        }
    }

    if oneshot {
        println!(
            "ssh-atlasd ready (oneshot check): endpoint={ep} pid={pid} protocol={PROTOCOL_VERSION}"
        );
        return Ok(());
    }

    #[cfg(windows)]
    {
        println!(
            "ssh-atlasd registered: endpoint={ep} pid={pid} protocol={PROTOCOL_VERSION}\n\
             (note: zero-dep Windows build uses direct OpenSSH stdio + MCP stdio transport; enable tokio named_pipe for persistent Win32 pipe server)"
        );
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        Ok(())
    }
}

#[cfg(unix)]
fn run_unix_socket_daemon(sock_path: &Path, pid_path: &Path) -> Result<(), AtlasError> {
    use ssh_atlas_mcp::protocol::{extract_json_id, extract_json_string, json_escape};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            AtlasError::new(
                ErrorCode::InvalidInput,
                format!("unable to create socket dir '{}': {err}", parent.display()),
            )
        })?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if sock_path.exists() {
        let _ = fs::remove_file(sock_path);
    }
    let listener = UnixListener::bind(sock_path).map_err(|err| {
        AtlasError::new(
            ErrorCode::TransportUnavailable,
            format!(
                "unable to bind Unix socket '{}': {err}",
                sock_path.display()
            ),
        )
    })?;
    let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600));
    println!(
        "ssh-atlasd listening on {} (mode=0600, protocol={PROTOCOL_VERSION})",
        sock_path.display()
    );

    for stream_res in listener.incoming() {
        let Ok(stream) = stream_res else {
            continue;
        };
        let mut writer = match stream.try_clone() {
            Ok(w) => w,
            Err(_) => continue,
        };
        std::thread::spawn(move || {
            let reader = BufReader::new(stream);
            for line_res in reader.lines() {
                let Ok(line) = line_res else { break };
                if line.len() > ssh_atlas_ipc::MAX_FRAME_BYTES {
                    let _ = writeln!(
                        writer,
                        r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":-32600,"message":"frame too large"}}}}"#
                    );
                    break;
                }
                let method = extract_json_string(&line, "method").unwrap_or_default();
                let id = extract_json_id(&line).unwrap_or_else(|| "null".to_string());
                let hdr = IpcHeader {
                    protocol_version: PROTOCOL_VERSION,
                    caller: "ipc:unix".to_string(),
                    method: method.clone(),
                };
                if let Err(err) = validate_frame(&hdr, line.len()) {
                    let msg = json_escape(&err.to_string());
                    let _ = writeln!(
                        writer,
                        r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32600,"message":"{msg}"}}}}"#
                    );
                    continue;
                }
                let reply = match method.as_str() {
                    "ping" => format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{"ok":true}}}}"#),
                    "version" => format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"result":{{"version":"{ATLAS_VERSION}","protocol":{PROTOCOL_VERSION}}}}}"#
                    ),
                    other => format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32601,"message":"unknown method: {}"}}}}"#,
                        json_escape(other)
                    ),
                };
                let _ = writeln!(writer, "{reply}");
                let _ = writer.flush();
            }
        });
    }
    let _ = fs::remove_file(pid_path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn daemon_status_start_oneshot_and_stop_work() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let ws = std::env::temp_dir().join(format!("ssh_atlas_daemon_{unique}"));
        assert!(cmd_daemon(&["status".to_string()], &ws).is_ok());
        assert!(cmd_daemon(&["start".to_string(), "--oneshot".to_string()], &ws).is_ok());
        assert!(pid_file_path(&ws).exists());
        assert!(cmd_daemon(&["stop".to_string()], &ws).is_ok());
        assert!(!pid_file_path(&ws).exists());
        let _ = fs::remove_dir_all(&ws);
    }
}
