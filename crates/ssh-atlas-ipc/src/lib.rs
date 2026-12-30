//! Local IPC framing and OS-isolated endpoint resolution (`ADR-004`, `SEC-008`).
//!
//! Uses a Unix domain socket (`0600` inside `0700` dir) on Linux/macOS and a
//! current-user Win32 Named Pipe on Windows — never a localhost TCP port.

use ssh_atlas_core::{AtlasError, ErrorCode, PROTOCOL_VERSION};

/// Maximum single IPC frame size (4 MiB) to guard against `DoS` payloads (`SEC-010`).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Validated IPC envelope metadata for JSON-RPC 2.0 local requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcHeader {
    /// Wire protocol version; must match [`PROTOCOL_VERSION`].
    pub protocol_version: u32,
    /// Caller identity (`ide:vscode`, `cli`, `mcp:claude-code`, etc.).
    pub caller: String,
    /// Target RPC method (e.g., `host.list`, `fs.read_range`).
    pub method: String,
}

/// Validates an incoming IPC frame size and protocol version.
///
/// # Errors
/// Returns [`AtlasError`] with [`ErrorCode::InvalidInput`] if the frame is empty,
/// exceeds [`MAX_FRAME_BYTES`], or uses an unsupported protocol version.
pub fn validate_frame(header: &IpcHeader, payload_len: usize) -> Result<(), AtlasError> {
    if header.protocol_version != PROTOCOL_VERSION {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!(
                "unsupported IPC protocol version {} (expected {PROTOCOL_VERSION})",
                header.protocol_version
            ),
        ));
    }
    if header.caller.trim().is_empty() || header.method.trim().is_empty() {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "IPC caller and method must be non-empty",
        ));
    }
    if payload_len == 0 || payload_len > MAX_FRAME_BYTES {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("IPC payload size {payload_len} outside allowed range 1..={MAX_FRAME_BYTES}"),
        ));
    }
    Ok(())
}

/// Resolves the OS-isolated local IPC endpoint for the given sanitized username.
///
/// On Windows, returns a named pipe path (`\\.\pipe\ssh-atlas-<user>`).
/// On Unix platforms, returns `~/.ssh-atlas/daemon.sock` (or `/tmp/ssh-atlas-<user>/daemon.sock`
/// when `HOME` is unset).
#[must_use]
pub fn default_ipc_endpoint(username: &str, home_dir: Option<&str>) -> String {
    let safe_user = sanitize_identifier(username);
    if cfg!(windows) {
        format!(r"\\.\pipe\ssh-atlas-{safe_user}")
    } else if let Some(home) = home_dir.filter(|h| !h.is_empty()) {
        format!("{}/.ssh-atlas/daemon.sock", home.trim_end_matches('/'))
    } else {
        format!("/tmp/ssh-atlas-{safe_user}/daemon.sock")
    }
}

/// Keeps only ASCII alphanumeric, `-`, and `_` characters to prevent path injection (`SEC-003`).
#[must_use]
pub fn sanitize_identifier(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if cleaned.is_empty() {
        "user".to_string()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_frame() {
        let hdr = IpcHeader {
            protocol_version: PROTOCOL_VERSION,
            caller: "mcp:claude-code".to_string(),
            method: "host.list".to_string(),
        };
        assert!(validate_frame(&hdr, 128).is_ok());
    }

    #[test]
    fn rejects_wrong_protocol_version() {
        let hdr = IpcHeader {
            protocol_version: 99,
            caller: "cli".to_string(),
            method: "host.list".to_string(),
        };
        assert_eq!(
            validate_frame(&hdr, 64).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn rejects_oversized_frame() {
        let hdr = IpcHeader {
            protocol_version: PROTOCOL_VERSION,
            caller: "ide:vscode".to_string(),
            method: "fs.read_range".to_string(),
        };
        assert_eq!(
            validate_frame(&hdr, MAX_FRAME_BYTES + 1).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn sanitize_strips_path_traversal() {
        assert_eq!(sanitize_identifier("../evil user!"), "eviluser");
        assert_eq!(sanitize_identifier("///"), "user");
    }

    #[test]
    fn endpoint_never_uses_tcp() {
        let ep = default_ipc_endpoint("anil", Some("/home/anil"));
        assert!(!ep.starts_with("http://"));
        assert!(!ep.starts_with("tcp://"));
    }
}
