//! Agentless POSIX probe command builders and parsers (`TASK-003`, `ADR-002`, `REQ-002`, `REQ-008`, `SEC-003`).
//!
//! Zero remote binary installation required — works on Alpine (`musl`), legacy `glibc`,
//! `BusyBox`, `noexec` `/home`, air-gapped hosts, and `AllowTcpForwarding no`.
//! Every user-supplied identifier is strictly allowlist-validated or passed via POSIX
//! positional argv (`"$1"`) to prevent command injection (`SEC-003`).

pub mod os_detect;

use ssh_atlas_core::{AtlasError, ErrorCode};

/// Container runtime detected on the target host (`REQ-008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerRuntime {
    /// Docker daemon.
    Docker,
    /// Rootless or rootful Podman.
    Podman,
}

/// Parsed listening socket row from `ss -tulpn` (`REQ-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningSocket {
    /// Protocol (`tcp` / `udp`).
    pub proto: String,
    /// Bound local address:port (e.g., `0.0.0.0:443`).
    pub local_addr: String,
    /// Process name and PID when visible.
    pub process: String,
}

/// Parsed `systemd` unit summary row (`REQ-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdUnit {
    /// Unit name (e.g., `nginx.service`).
    pub name: String,
    /// Active state (`active`, `failed`, `inactive`).
    pub active_state: String,
    /// Sub-state (`running`, `exited`, `dead`).
    pub sub_state: String,
    /// Human-readable description.
    pub description: String,
}

/// Validates a systemd unit name or container ID strictly (`SEC-003`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if empty, starts with `-`, or contains unsafe characters.
pub fn validate_identifier(name: &str, label: &str) -> Result<(), AtlasError> {
    if name.is_empty() || name.starts_with('-') || name.len() > 128 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("invalid {label} identifier '{name}'"),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':'))
    {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("unsafe character in {label} identifier '{name}'"),
        ));
    }
    Ok(())
}

/// Builds a safe POSIX argv invocation for `systemctl` status/action (`SEC-003`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `unit` fails allowlist validation or `action` is invalid.
pub fn build_service_argv(action: &str, unit: &str) -> Result<Vec<String>, AtlasError> {
    validate_identifier(unit, "systemd unit")?;
    match action {
        "status" | "start" | "stop" | "restart" | "reload" => Ok(vec![
            "systemctl".to_string(),
            "--no-pager".to_string(),
            action.to_string(),
            "--".to_string(),
            unit.to_string(),
        ]),
        _ => Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("unsupported service action '{action}'"),
        )),
    }
}

/// Builds a safe argv invocation for ranged `journalctl` log tailing (`REQ-008`, `SEC-003`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `unit` fails allowlist validation or `lines == 0`.
pub fn build_journal_tail_argv(unit: Option<&str>, lines: u32) -> Result<Vec<String>, AtlasError> {
    let clamped = lines.clamp(1, 5000);
    if lines == 0 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "journal lines must be >= 1",
        ));
    }
    let mut argv = vec![
        "journalctl".to_string(),
        "--no-pager".to_string(),
        "-n".to_string(),
        clamped.to_string(),
    ];
    if let Some(u) = unit {
        validate_identifier(u, "systemd unit")?;
        argv.push("-u".to_string());
        argv.push(u.to_string());
    }
    Ok(argv)
}

/// Builds a safe argv invocation for listing containers (`docker` or `podman`).
#[must_use]
pub fn build_container_list_argv(runtime: ContainerRuntime) -> Vec<String> {
    let bin = match runtime {
        ContainerRuntime::Docker => "docker",
        ContainerRuntime::Podman => "podman",
    };
    vec![
        bin.to_string(),
        "ps".to_string(),
        "-a".to_string(),
        "--format".to_string(),
        "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}".to_string(),
    ]
}

/// Builds a safe argv invocation for tailing container logs (`docker` or `podman`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `container_id` fails allowlist validation or `tail == 0`.
pub fn build_container_logs_argv(
    runtime: ContainerRuntime,
    container_id: &str,
    tail: u32,
) -> Result<Vec<String>, AtlasError> {
    validate_identifier(container_id, "container")?;
    if tail == 0 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "container log tail lines must be >= 1",
        ));
    }
    let bin = match runtime {
        ContainerRuntime::Docker => "docker",
        ContainerRuntime::Podman => "podman",
    };
    Ok(vec![
        bin.to_string(),
        "logs".to_string(),
        "--tail".to_string(),
        tail.clamp(1, 5000).to_string(),
        "--".to_string(),
        container_id.to_string(),
    ])
}

/// Builds a safe POSIX argv returning detailed file metadata (mode, links, uid, gid, size, name/symlink).
#[must_use]
pub fn build_fs_list_detailed_argv(remote_path: &str) -> Vec<String> {
    vec![
        "ls".to_string(),
        "-la".to_string(),
        "--".to_string(),
        remote_path.to_string(),
    ]
}

/// Builds a safe POSIX script using positional argv (`$1` = target, `$2` = backup, `$3` = `timeout_sec`)
/// that arms a background auto-revert timer if the marker file `$4` is not removed before timeout.
#[must_use]
pub fn build_dead_man_arm_argv() -> Vec<String> {
    vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "nohup /bin/sh -c 'sleep \"$3\"; if [ -f \"$4\" ]; then cp -pf -- \"$2\" \"$1\"; rm -f -- \"$4\"; (command -v sshd >/dev/null 2>&1 && sshd -t -f \"$1\" && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || service ssh reload 2>/dev/null || true)) >/dev/null 2>&1; fi' _ \"$1\" \"$2\" \"$3\" \"$4\" </dev/null >/dev/null 2>&1 & echo $!"
            .to_string(),
        "_".to_string(),
    ]
}

/// Builds a safe POSIX script using positional argv (`$1`) for atomic `sudo` temp staging (`REQ-007`, `SEC-004`).
///
/// Never interpolates `remote_path` into the shell command text.
#[must_use]
pub fn build_same_dir_stage_argv() -> Vec<String> {
    vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "dir=$(dirname -- \"$1\"); umask 077; mktemp \"$dir/.ssh-atlas-stage.XXXXXX\"".to_string(),
        "_".to_string(),
    ]
}

/// Parses simplified output from `systemctl list-units --type=service --all --no-legend --plain`.
#[must_use]
pub fn parse_systemd_units(output: &str) -> Vec<SystemdUnit> {
    let mut units = Vec::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let Some(_load) = parts.next() else {
            continue;
        };
        let Some(active_state) = parts.next() else {
            continue;
        };
        let Some(sub_state) = parts.next() else {
            continue;
        };
        let description = parts.collect::<Vec<&str>>().join(" ");
        units.push(SystemdUnit {
            name: name.to_string(),
            active_state: active_state.to_string(),
            sub_state: sub_state.to_string(),
            description,
        });
    }
    units
}

/// Parses listening sockets from `ss -tulpnH`.
#[must_use]
pub fn parse_ss_listening(output: &str) -> Vec<ListeningSocket> {
    let mut sockets = Vec::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let process = if cols.len() >= 7 {
            cols[6..].join(" ")
        } else {
            String::new()
        };
        sockets.push(ListeningSocket {
            proto: cols[0].to_string(),
            local_addr: cols[4].to_string(),
            process,
        });
    }
    sockets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_shell_injection_in_unit_name() {
        assert_eq!(
            build_service_argv("restart", "nginx; rm -rf /")
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            build_service_argv("restart", "--root").unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn builds_safe_service_and_journal_argv() {
        assert_eq!(
            build_service_argv("reload", "nginx.service").expect("valid"),
            vec!["systemctl", "--no-pager", "reload", "--", "nginx.service"]
        );
        assert_eq!(
            build_journal_tail_argv(Some("sshd.service"), 100).expect("valid"),
            vec![
                "journalctl",
                "--no-pager",
                "-n",
                "100",
                "-u",
                "sshd.service"
            ]
        );
    }

    #[test]
    fn dead_man_switch_script_closes_stdin_to_prevent_ssh_hang() {
        let argv = build_dead_man_arm_argv();
        assert!(argv[2].contains("</dev/null >/dev/null 2>&1 &"));
    }

    #[test]
    fn parses_systemd_and_ss_outputs() {
        let units = parse_systemd_units(
            "nginx.service loaded active running A high performance web server\n\
             broken.service loaded failed failed Broken worker\n",
        );
        assert_eq!(units.len(), 2);
        assert_eq!(units[1].active_state, "failed");

        let socks = parse_ss_listening(
            "tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=123,fd=6))\n",
        );
        assert_eq!(socks.len(), 1);
        assert_eq!(socks[0].local_addr, "0.0.0.0:443");
        assert!(socks[0].process.contains("nginx"));
    }
}
