//! Opt-in Phase 1B "Dev Mode" launcher builders and safety checks
//! (`code-server` / `openvscode-server`, `SEC-001`, `SEC-003`).
//!
//! Zero remote root required, zero `0.0.0.0` binds, zero CLI secret flags:
//! tokens and `code-server` YAML configs are streamed strictly over SSH `stdin`
//! into `0600` files inside `$HOME/.local/share/ssh-atlas/devmode/`.

use crate::validate_repo_path;
use ssh_atlas_core::{AtlasError, ErrorCode};

/// Minimum recommended available RAM (MiB) before launching a remote VS Code web backend.
pub const MIN_DEVMODE_RAM_MIB: u64 = 2048;

/// Minimum recommended free root disk (MiB) before installing/launching a remote VS Code web backend.
pub const MIN_DEVMODE_DISK_MIB: u64 = 2048;

/// Relative directory under `$HOME` storing Dev Mode state, binaries, and `0600` auth files.
pub const DEVMODE_REL_DIR: &str = ".local/share/ssh-atlas/devmode";

/// Supported opt-in remote IDE web server backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevModeBackend {
    /// Coder `code-server` (default port `8080`, `config.yaml` auth).
    CodeServer,
    /// Gitpod `openvscode-server` (default port `3000`, `--connection-token-file`).
    OpenVsCodeServer,
}

impl DevModeBackend {
    /// Parses a CLI backend token strictly.
    ///
    /// # Errors
    /// Returns [`ErrorCode::InvalidInput`] for any unsupported backend name.
    pub fn parse(raw: &str) -> Result<Self, AtlasError> {
        match raw {
            "code-server" => Ok(Self::CodeServer),
            "openvscode-server" => Ok(Self::OpenVsCodeServer),
            other => Err(AtlasError::new(
                ErrorCode::InvalidInput,
                format!(
                    "unsupported devmode backend '{other}' (expected 'code-server' or 'openvscode-server')"
                ),
            )),
        }
    }

    /// Canonical binary / CLI identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CodeServer => "code-server",
            Self::OpenVsCodeServer => "openvscode-server",
        }
    }

    /// Default localhost port for this backend.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::CodeServer => 8080,
            Self::OpenVsCodeServer => 3000,
        }
    }

    /// Auth filename stored inside `$HOME/.local/share/ssh-atlas/devmode/` with mode `0600`.
    #[must_use]
    pub const fn secret_filename(self) -> &'static str {
        match self {
            Self::CodeServer => "code-server.yaml",
            Self::OpenVsCodeServer => "openvscode.token",
        }
    }
}

/// Pre-flight RAM/disk assessment parsed from `build_host_vitals_argv()` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevModeResourceCheck {
    /// Available RAM in MiB (`MemAvailable`), if reported.
    pub mem_avail_mib: Option<u64>,
    /// Free space on `/` in MiB, if reported.
    pub disk_avail_mib: Option<u64>,
    /// Human-readable reasons why the host falls below recommended thresholds.
    pub warnings: Vec<String>,
}

impl DevModeResourceCheck {
    /// Returns `true` when both available RAM and free root disk meet Dev Mode minimums.
    #[must_use]
    pub fn is_safe(&self) -> bool {
        self.warnings.is_empty()
    }
}

/// Validates an unprivileged TCP port (`1024..=65535`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] for privileged or zero ports.
pub fn validate_devmode_port(port: u16) -> Result<(), AtlasError> {
    if port < 1024 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("invalid devmode port {port} (must be unprivileged: 1024..=65535)"),
        ));
    }
    Ok(())
}

/// Validates an ephemeral Dev Mode auth token before encoding it into `stdin` (`SEC-001`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if shorter than 16 chars, longer than 256 chars,
/// or contains non-URL-safe characters (blocking YAML/newline injection).
pub fn validate_devmode_token(token: &str) -> Result<(), AtlasError> {
    if token.len() < 16 || token.len() > 256 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "devmode auth token must be between 16 and 256 characters",
        ));
    }
    if !token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "devmode auth token must contain only URL-safe characters [A-Za-z0-9._-]",
        ));
    }
    Ok(())
}

/// Evaluates `build_host_vitals_argv()` output against Dev Mode RAM/disk thresholds.
#[must_use]
pub fn evaluate_vitals_for_devmode(vitals_output: &str) -> DevModeResourceCheck {
    let mut raw_mem_kib: Option<u64> = None;
    let mut raw_disk_kib: Option<u64> = None;
    let mut section = "mem";

    for raw in vitals_output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(sec) = line.strip_prefix("---").and_then(|s| s.strip_suffix("---")) {
            section = sec;
            continue;
        }
        if section == "mem" {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                raw_mem_kib = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok());
            }
        } else if section == "disk" {
            for tok in line.split_whitespace() {
                if let Some(val) = tok.strip_prefix("avail=") {
                    let clean = val.trim_end_matches(['K', 'k']);
                    raw_disk_kib = clean.parse::<u64>().ok();
                }
            }
        }
    }

    let mem_avail_mib = raw_mem_kib.map(|k| k / 1024);
    let disk_avail_mib = raw_disk_kib.map(|k| k / 1024);
    let mut warnings = Vec::new();

    match mem_avail_mib {
        Some(avail) if avail < MIN_DEVMODE_RAM_MIB => warnings.push(format!(
            "MemAvailable is {avail} MiB (< {MIN_DEVMODE_RAM_MIB} MiB minimum — high OOM risk)"
        )),
        None => warnings.push("MemAvailable could not be determined from host vitals".to_string()),
        Some(_) => {}
    }
    match disk_avail_mib {
        Some(avail) if avail < MIN_DEVMODE_DISK_MIB => warnings.push(format!(
            "free root disk is {avail} MiB (< {MIN_DEVMODE_DISK_MIB} MiB minimum)"
        )),
        None => {
            warnings.push("free root disk could not be determined from host vitals".to_string());
        }
        Some(_) => {}
    }

    DevModeResourceCheck {
        mem_avail_mib,
        disk_avail_mib,
        warnings,
    }
}

/// Builds the exact `0600` config or token payload streamed over SSH `stdin` (`SEC-001`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `port` or `token` fails validation.
pub fn build_devmode_secret_payload(
    backend: DevModeBackend,
    port: u16,
    token: &str,
) -> Result<String, AtlasError> {
    validate_devmode_port(port)?;
    validate_devmode_token(token)?;
    Ok(match backend {
        DevModeBackend::CodeServer => {
            format!("bind-addr: 127.0.0.1:{port}\nauth: password\npassword: {token}\ncert: false\n")
        }
        DevModeBackend::OpenVsCodeServer => format!("{token}\n"),
    })
}

/// Builds a strictly read-only Dev Mode status probe (never reads auth files).
#[must_use]
pub fn build_devmode_status_argv() -> Vec<String> {
    let script = concat!(
        "d=\"$HOME/.local/share/ssh-atlas/devmode\"; ",
        "echo \"dir_exists=$([ -d \"$d\" ] && echo yes || echo no)\"; ",
        "cs=$(command -v code-server 2>/dev/null || ([ -x \"$d/code-server/bin/code-server\" ] && echo \"$d/code-server/bin/code-server\") || true); ",
        "ov=$(command -v openvscode-server 2>/dev/null || ([ -x \"$d/openvscode-server/bin/openvscode-server\" ] && echo \"$d/openvscode-server/bin/openvscode-server\") || true); ",
        "echo \"code_server_bin=${cs:-missing}\"; ",
        "echo \"openvscode_bin=${ov:-missing}\"; ",
        "pid=$(cat \"$d/devmode.pid\" 2>/dev/null || true); ",
        "if [ -n \"$pid\" ] && [ \"$pid\" -gt 0 ] 2>/dev/null && kill -0 \"$pid\" 2>/dev/null; then ",
        "  args=$(tr '\\0' ' ' < \"/proc/$pid/cmdline\" 2>/dev/null || ps -p \"$pid\" -o args= 2>/dev/null || true); ",
        "  case \"$args\" in ",
        "    *code-server*|*openvscode-server*) echo \"running_pid=$pid\"; cat \"$d/devmode.meta\" 2>/dev/null || true ;; ",
        "    *) echo 'running_pid=none' ;; ",
        "  esac; ",
        "else echo 'running_pid=none'; fi"
    );
    vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()]
}

/// Builds a safe POSIX command writing `stdin` into a `0600` secret file under `0700` dir.
///
/// Never passes the secret token on argv or prints it back.
#[must_use]
pub fn build_devmode_write_secret_argv(backend: DevModeBackend) -> Vec<String> {
    let script = concat!(
        "set -eu; ",
        "umask 077; ",
        "d=\"$HOME/.local/share/ssh-atlas/devmode\"; ",
        "mkdir -p -- \"$d\"; ",
        "chmod 700 -- \"$d\"; ",
        "target=\"$d/$1\"; ",
        "tmp=$(mktemp \"$d/.secret.XXXXXX\"); ",
        "cat > \"$tmp\" || { rm -f -- \"$tmp\"; exit 1; }; ",
        "chmod 600 -- \"$tmp\"; ",
        "mv -f -- \"$tmp\" \"$target\"; ",
        "echo 'SECRET_WRITTEN'"
    );
    vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        script.to_string(),
        "_".to_string(),
        backend.secret_filename().to_string(),
    ]
}

/// Builds a safe POSIX command launching `code-server` or `openvscode-server` detached,
/// bound strictly to `127.0.0.1`, using `0600` file-based auth (never `--password` or
/// `--connection-token` CLI flags — `SEC-001`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `port` or `workspace_path` fails validation.
pub fn build_devmode_start_argv(
    backend: DevModeBackend,
    port: u16,
    workspace_path: &str,
) -> Result<Vec<String>, AtlasError> {
    validate_devmode_port(port)?;
    validate_repo_path(workspace_path)?;
    let port_str = port.to_string();
    let script = match backend {
        DevModeBackend::CodeServer => concat!(
            "set -eu; ",
            "d=\"$HOME/.local/share/ssh-atlas/devmode\"; ",
            "cfg=\"$d/code-server.yaml\"; ",
            "if [ ! -f \"$cfg\" ]; then echo 'MISSING_CONFIG' >&2; exit 2; fi; ",
            "bin=$(command -v code-server 2>/dev/null || ([ -x \"$d/code-server/bin/code-server\" ] && echo \"$d/code-server/bin/code-server\") || true); ",
            "if [ -z \"$bin\" ]; then echo 'MISSING_BACKEND: install code-server first into PATH or ~/.local/share/ssh-atlas/devmode/code-server' >&2; exit 3; fi; ",
            "old=$(cat \"$d/devmode.pid\" 2>/dev/null || true); ",
            "if [ -n \"$old\" ] && [ \"$old\" -gt 0 ] 2>/dev/null && kill -0 \"$old\" 2>/dev/null; then ",
            "  args=$(tr '\\0' ' ' < \"/proc/$old/cmdline\" 2>/dev/null || ps -p \"$old\" -o args= 2>/dev/null || true); ",
            "  case \"$args\" in *code-server*|*openvscode-server*) echo \"ALREADY_RUNNING pid=$old\" >&2; exit 7 ;; esac; ",
            "fi; ",
            "nohup \"$bin\" --config \"$cfg\" --bind-addr \"127.0.0.1:$1\" -- \"$2\" </dev/null >\"$d/devmode.log\" 2>&1 & ",
            "pid=$!; ",
            "sleep 1; ",
            "if ! kill -0 \"$pid\" 2>/dev/null; then tail -n 10 \"$d/devmode.log\" >&2 || true; rm -f -- \"$d/devmode.pid\" \"$d/devmode.meta\"; exit 6; fi; ",
            "printf '%s\\n' \"$pid\" > \"$d/devmode.pid\"; ",
            "printf 'backend=code-server\\nport=%s\\nworkspace=%s\\n' \"$1\" \"$2\" > \"$d/devmode.meta\"; ",
            "echo \"STARTED pid=$pid backend=code-server port=$1\""
        ),
        DevModeBackend::OpenVsCodeServer => concat!(
            "set -eu; ",
            "d=\"$HOME/.local/share/ssh-atlas/devmode\"; ",
            "tok=\"$d/openvscode.token\"; ",
            "if [ ! -f \"$tok\" ]; then echo 'MISSING_TOKEN_FILE' >&2; exit 2; fi; ",
            "bin=$(command -v openvscode-server 2>/dev/null || ([ -x \"$d/openvscode-server/bin/openvscode-server\" ] && echo \"$d/openvscode-server/bin/openvscode-server\") || true); ",
            "if [ -z \"$bin\" ]; then echo 'MISSING_BACKEND: install openvscode-server first into PATH or ~/.local/share/ssh-atlas/devmode/openvscode-server' >&2; exit 3; fi; ",
            "old=$(cat \"$d/devmode.pid\" 2>/dev/null || true); ",
            "if [ -n \"$old\" ] && [ \"$old\" -gt 0 ] 2>/dev/null && kill -0 \"$old\" 2>/dev/null; then ",
            "  args=$(tr '\\0' ' ' < \"/proc/$old/cmdline\" 2>/dev/null || ps -p \"$old\" -o args= 2>/dev/null || true); ",
            "  case \"$args\" in *code-server*|*openvscode-server*) echo \"ALREADY_RUNNING pid=$old\" >&2; exit 7 ;; esac; ",
            "fi; ",
            "nohup \"$bin\" --host 127.0.0.1 --port \"$1\" --connection-token-file \"$tok\" --user-data-dir \"$d/openvscode-data\" </dev/null >\"$d/devmode.log\" 2>&1 & ",
            "pid=$!; ",
            "sleep 1; ",
            "if ! kill -0 \"$pid\" 2>/dev/null; then tail -n 10 \"$d/devmode.log\" >&2 || true; rm -f -- \"$d/devmode.pid\" \"$d/devmode.meta\"; exit 6; fi; ",
            "printf '%s\\n' \"$pid\" > \"$d/devmode.pid\"; ",
            "printf 'backend=openvscode-server\\nport=%s\\nworkspace=%s\\n' \"$1\" \"$2\" > \"$d/devmode.meta\"; ",
            "echo \"STARTED pid=$pid backend=openvscode-server port=$1\""
        ),
    };
    Ok(vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        script.to_string(),
        "_".to_string(),
        port_str,
        workspace_path.to_string(),
    ])
}

/// Builds a safe POSIX command that checks the PID's command line before terminating it.
#[must_use]
pub fn build_devmode_stop_argv() -> Vec<String> {
    let script = concat!(
        "d=\"$HOME/.local/share/ssh-atlas/devmode\"; ",
        "pid=$(cat \"$d/devmode.pid\" 2>/dev/null || true); ",
        "if [ -n \"$pid\" ] && [ \"$pid\" -gt 0 ] 2>/dev/null && kill -0 \"$pid\" 2>/dev/null; then ",
        "  args=$(tr '\\0' ' ' < \"/proc/$pid/cmdline\" 2>/dev/null || ps -p \"$pid\" -o args= 2>/dev/null || true); ",
        "  case \"$args\" in ",
        "    *code-server*|*openvscode-server*) kill \"$pid\" 2>/dev/null || true; sleep 1; echo \"STOPPED pid=$pid\" ;; ",
        "    *) echo \"REFUSED_PID_MISMATCH pid=$pid\" >&2; exit 4 ;; ",
        "  esac; ",
        "else echo 'NOT_RUNNING'; fi; ",
        "rm -f -- \"$d/devmode.pid\" \"$d/devmode.meta\""
    );
    vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()]
}

/// Builds a safe POSIX command stopping any matching Dev Mode process and deleting all state.
#[must_use]
pub fn build_devmode_uninstall_argv() -> Vec<String> {
    let script = concat!(
        "set -eu; ",
        "if [ -z \"${HOME:-}\" ] || [ \"$HOME\" = \"/\" ]; then echo 'UNSAFE_HOME' >&2; exit 5; fi; ",
        "d=\"$HOME/.local/share/ssh-atlas/devmode\"; ",
        "pid=$(cat \"$d/devmode.pid\" 2>/dev/null || true); ",
        "if [ -n \"$pid\" ] && [ \"$pid\" -gt 0 ] 2>/dev/null && kill -0 \"$pid\" 2>/dev/null; then ",
        "  args=$(tr '\\0' ' ' < \"/proc/$pid/cmdline\" 2>/dev/null || ps -p \"$pid\" -o args= 2>/dev/null || true); ",
        "  case \"$args\" in ",
        "    *code-server*|*openvscode-server*) kill \"$pid\" 2>/dev/null || true; sleep 1 ;; ",
        "    *) echo \"REFUSED_PID_MISMATCH pid=$pid\" >&2; exit 4 ;; ",
        "  esac; ",
        "fi; ",
        "rm -rf -- \"$d\"; ",
        "echo 'UNINSTALLED'"
    );
    vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_low_ram_and_healthy_vitals() {
        let micro = "MemTotal: 975092 kB\nMemAvailable: 788480 kB\n---disk---\nroot_used_pct=8% avail=42647612K\n";
        let res = evaluate_vitals_for_devmode(micro);
        assert!(!res.is_safe());
        assert_eq!(res.mem_avail_mib, Some(770));
        assert!(res.warnings[0].contains("2048 MiB"));

        let beefy = "MemTotal: 8192000 kB\nMemAvailable: 6144000 kB\n---disk---\nroot_used_pct=20% avail=10485760K\n";
        let ok = evaluate_vitals_for_devmode(beefy);
        assert!(ok.is_safe());
        assert_eq!(ok.mem_avail_mib, Some(6000));
        assert_eq!(ok.disk_avail_mib, Some(10240));
    }

    #[test]
    fn start_argv_enforces_localhost_and_zero_cli_secrets() {
        let cs = build_devmode_start_argv(DevModeBackend::CodeServer, 8080, "/srv/app")
            .expect("code-server");
        assert!(cs[2].contains("127.0.0.1:$1"));
        assert!(!cs[2].contains("0.0.0.0"));
        assert!(!cs[2].contains("--password"));
        assert!(cs[2].contains("</dev/null"));
        assert!(cs[2].contains("ALREADY_RUNNING"));
        assert!(cs[2].contains("sleep 1"));
        assert!(build_devmode_status_argv()[2].contains("*code-server*|*openvscode-server*"));

        let ov = build_devmode_start_argv(DevModeBackend::OpenVsCodeServer, 3000, "/srv/app")
            .expect("openvscode");
        assert!(ov[2].contains("--host 127.0.0.1"));
        assert!(ov[2].contains("--connection-token-file"));
        assert!(!ov[2].contains("--connection-token "));
        assert!(!ov[2].contains("0.0.0.0"));
    }

    #[test]
    fn rejects_privileged_ports_and_unsafe_tokens() {
        assert_eq!(
            validate_devmode_port(80).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            validate_devmode_token("short").unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            validate_devmode_token("goodtoken12345678\nauth: none")
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        let payload = build_devmode_secret_payload(
            DevModeBackend::CodeServer,
            8080,
            "abcdefghijklmnop_12345",
        )
        .expect("payload");
        assert!(payload.contains("bind-addr: 127.0.0.1:8080"));
        assert!(payload.contains("auth: password"));
    }

    #[test]
    fn stop_and_uninstall_check_pid_cmdline_before_killing() {
        let stop = build_devmode_stop_argv();
        assert!(stop[2].contains("REFUSED_PID_MISMATCH"));
        assert!(stop[2].contains("*code-server*|*openvscode-server*"));

        let uninstall = build_devmode_uninstall_argv();
        assert!(uninstall[2].contains("UNSAFE_HOME"));
        assert!(uninstall[2].contains("REFUSED_PID_MISMATCH"));
    }
}
