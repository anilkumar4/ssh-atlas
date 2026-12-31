//! Agentless POSIX probe command builders and parsers (`TASK-003`, `ADR-002`, `REQ-002`, `REQ-008`, `SEC-003`).
//!
//! Zero remote binary installation required — works on Alpine (`musl`), legacy `glibc`,
//! `BusyBox`, `noexec` `/home`, air-gapped hosts, and `AllowTcpForwarding no`.
//! Every user-supplied identifier is strictly allowlist-validated or passed via POSIX
//! positional argv (`"$1"`) to prevent command injection (`SEC-003`).

pub mod devmode;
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
    build_journal_tail_filtered_argv(unit, lines, false, None)
}

/// Builds a safe argv invocation for `journalctl` with optional kernel (`-k`) and boot (`-b`) filters.
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `unit` fails allowlist validation or `lines == 0`.
pub fn build_journal_tail_filtered_argv(
    unit: Option<&str>,
    lines: u32,
    kernel_only: bool,
    boot_offset: Option<i32>,
) -> Result<Vec<String>, AtlasError> {
    let clamped = lines.clamp(1, 5000);
    if lines == 0 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "journal lines must be >= 1",
        ));
    }
    let mut argv = vec!["journalctl".to_string(), "--no-pager".to_string()];
    if kernel_only {
        argv.push("-k".to_string());
    }
    if let Some(offset) = boot_offset {
        argv.push("-b".to_string());
        argv.push(offset.clamp(-100, 0).to_string());
    }
    argv.push("-n".to_string());
    argv.push(clamped.to_string());
    if let Some(u) = unit {
        validate_identifier(u, "systemd unit")?;
        argv.push("-u".to_string());
        argv.push(u.to_string());
    }
    Ok(argv)
}

/// Builds a safe argv invocation listing `systemd` timers (`systemctl list-timers`).
#[must_use]
pub fn build_timers_argv() -> Vec<String> {
    vec![
        "systemctl".to_string(),
        "list-timers".to_string(),
        "--all".to_string(),
        "--no-legend".to_string(),
        "--no-pager".to_string(),
    ]
}

/// Builds a safe argv invocation showing unit metadata (`Type`, `OOMScoreAdjust`, `DropInPaths`, etc.).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `unit` fails allowlist validation.
pub fn build_unit_show_argv(unit: &str) -> Result<Vec<String>, AtlasError> {
    validate_identifier(unit, "systemd unit")?;
    Ok(vec![
        "systemctl".to_string(),
        "show".to_string(),
        "-p".to_string(),
        "Type".to_string(),
        "-p".to_string(),
        "ActiveState".to_string(),
        "-p".to_string(),
        "UnitFileState".to_string(),
        "-p".to_string(),
        "Restart".to_string(),
        "-p".to_string(),
        "OOMScoreAdjust".to_string(),
        "-p".to_string(),
        "MainPID".to_string(),
        "-p".to_string(),
        "DropInPaths".to_string(),
        "--".to_string(),
        unit.to_string(),
    ])
}

/// Builds a safe argv invocation listing `snap` services (e.g., `oracle-cloud-agent` on Ubuntu OCI).
#[must_use]
pub fn build_snap_services_argv() -> Vec<String> {
    vec!["snap".to_string(), "services".to_string()]
}

/// Builds a read-only POSIX script inspecting host vitals (RAM/swap/disk, sysctl, SSH OOM score,
/// OOM daemons, `logrotate.timer`, `/var/log/btmp` size, and recent kernel OOM hits).
#[must_use]
pub fn build_host_vitals_argv() -> Vec<String> {
    let script = concat!(
        "awk '/^(MemTotal|MemAvailable|SwapTotal|SwapFree):/{print $1 \" \" $2 \" \" $3}' /proc/meminfo 2>/dev/null; ",
        "echo '---disk---'; df -P / 2>/dev/null | awk 'NR==2{print \"root_used_pct=\" $5 \" avail=\" $4 \"K\"}'; ",
        "echo '---sysctl---'; sysctl kernel.panic vm.panic_on_oom vm.swappiness net.ipv4.ip_forward 2>/dev/null || true; ",
        "echo '---ssh_oom---'; ",
        "if command -v systemctl >/dev/null 2>&1; then ",
        "  p=$(systemctl show -p MainPID --value ssh.service 2>/dev/null || systemctl show -p MainPID --value sshd.service 2>/dev/null || echo 0); ",
        "  echo \"ssh_unit_oom=$(systemctl show -p OOMScoreAdjust --value ssh.service 2>/dev/null || echo n/a)\"; ",
        "  echo \"ssh_main_pid=$p\"; ",
        "  if [ -n \"$p\" ] && [ \"$p\" -gt 0 ] 2>/dev/null && [ -r \"/proc/$p/oom_score_adj\" ]; then echo \"ssh_live_oom=$(cat /proc/$p/oom_score_adj)\"; fi; ",
        "  echo '---services---'; ",
        "  for u in earlyoom systemd-oomd logrotate.timer vpn-healthcheck.timer wg-quick@wg0 snap.oracle-cloud-agent.oracle-cloud-agent.service; do ",
        "    st=$(systemctl is-active \"$u\" 2>/dev/null || true); echo \"$u=${st:-inactive}\"; ",
        "  done; ",
        "fi; ",
        "echo '---btmp---'; ",
        "if [ -e /var/log/btmp ]; then echo \"btmp_bytes=$(stat -c '%s' /var/log/btmp 2>/dev/null || stat -f '%z' /var/log/btmp 2>/dev/null || echo n/a)\"; else echo 'btmp_bytes=absent'; fi; ",
        "echo '---oom_recent---'; ",
        "if command -v journalctl >/dev/null 2>&1; then echo \"kernel_oom_hits=$(journalctl -k --no-pager -n 200 2>/dev/null | grep -ciE 'Out of memory:|Killed process [0-9]+' || true)\"; fi"
    );
    vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()]
}

/// Builds a strictly read-only firewall & `WireGuard` inspection script (`SEC-001`).
///
/// Only prints public interface/port/peer metadata via `wg show`; never reads
/// `wg showconf`, private keys, or preshared keys.
#[must_use]
pub fn build_net_inspect_argv() -> Vec<String> {
    let script = concat!(
        "echo '---ip_forward---'; sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 'n/a'; ",
        "echo '---iptables---'; ",
        "if command -v iptables >/dev/null 2>&1; then ",
        "  (iptables -S INPUT 2>/dev/null || sudo -n iptables -S INPUT 2>/dev/null || echo '(iptables INPUT requires sudo)'); ",
        "  (iptables -S FORWARD 2>/dev/null || sudo -n iptables -S FORWARD 2>/dev/null || echo '(iptables FORWARD requires sudo)'); ",
        "  (iptables -t nat -S POSTROUTING 2>/dev/null || sudo -n iptables -t nat -S POSTROUTING 2>/dev/null || echo '(iptables nat requires sudo)'); ",
        "else echo '(iptables not installed)'; fi; ",
        "echo '---wireguard---'; ",
        "if command -v wg >/dev/null 2>&1; then (wg show 2>/dev/null || sudo -n wg show 2>/dev/null || echo '(wg requires sudo)'); else echo '(wg not installed)'; fi"
    );
    vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()]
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

/// Validates an absolute POSIX repository path (rejects empty, relative, NUL, or control chars).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if invalid.
pub fn validate_repo_path(path: &str) -> Result<(), AtlasError> {
    if path.is_empty()
        || !path.starts_with('/')
        || path.len() > 1024
        || path.chars().any(char::is_control)
    {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("invalid remote repository path '{path}' (expected absolute POSIX path)"),
        ));
    }
    Ok(())
}

/// Validates a relative file path inside a Git repository (blocks option injection & `..` traversal).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if empty, starts with `-` or `/`, contains `..`, or control chars.
pub fn validate_git_rel_path(rel_path: &str) -> Result<(), AtlasError> {
    if rel_path.is_empty()
        || rel_path.starts_with('-')
        || rel_path.starts_with('/')
        || rel_path.len() > 1024
        || rel_path.chars().any(char::is_control)
        || rel_path.split('/').any(|seg| seg == "..")
    {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("invalid relative git path '{rel_path}'"),
        ));
    }
    Ok(())
}

/// Builds a safe read-only `git status --porcelain=v1 --branch` argv (`SEC-003`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `repo_path` fails validation.
pub fn build_git_status_argv(repo_path: &str) -> Result<Vec<String>, AtlasError> {
    validate_repo_path(repo_path)?;
    Ok(vec![
        "git".to_string(),
        "-C".to_string(),
        repo_path.to_string(),
        "status".to_string(),
        "--porcelain=v1".to_string(),
        "--branch".to_string(),
    ])
}

/// Builds a safe read-only `git log` argv (`SEC-003`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `repo_path` fails validation or `count == 0`.
pub fn build_git_log_argv(repo_path: &str, count: u32) -> Result<Vec<String>, AtlasError> {
    validate_repo_path(repo_path)?;
    if count == 0 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "git log count must be >= 1",
        ));
    }
    Ok(vec![
        "git".to_string(),
        "-C".to_string(),
        repo_path.to_string(),
        "log".to_string(),
        "-n".to_string(),
        count.clamp(1, 100).to_string(),
        "--oneline".to_string(),
        "--no-decorate".to_string(),
    ])
}

/// Builds a safe read-only `git diff --no-ext-diff --no-color` argv (`SEC-003`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `repo_path` or `rel_file` fails validation.
pub fn build_git_diff_argv(
    repo_path: &str,
    rel_file: Option<&str>,
) -> Result<Vec<String>, AtlasError> {
    validate_repo_path(repo_path)?;
    let mut argv = vec![
        "git".to_string(),
        "-C".to_string(),
        repo_path.to_string(),
        "diff".to_string(),
        "--no-ext-diff".to_string(),
        "--no-color".to_string(),
    ];
    if let Some(f) = rel_file {
        validate_git_rel_path(f)?;
        argv.push("--".to_string());
        argv.push(f.to_string());
    }
    Ok(argv)
}

/// Builds a safe read-only `git diff --cached --no-ext-diff --no-color` argv (`SEC-003`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `repo_path` or `rel_file` fails validation.
pub fn build_git_diff_staged_argv(
    repo_path: &str,
    rel_file: Option<&str>,
) -> Result<Vec<String>, AtlasError> {
    validate_repo_path(repo_path)?;
    let mut argv = vec![
        "git".to_string(),
        "-C".to_string(),
        repo_path.to_string(),
        "diff".to_string(),
        "--cached".to_string(),
        "--no-ext-diff".to_string(),
        "--no-color".to_string(),
    ];
    if let Some(f) = rel_file {
        validate_git_rel_path(f)?;
        argv.push("--".to_string());
        argv.push(f.to_string());
    }
    Ok(argv)
}

/// Builds a safe read-only `git show` argv for `HEAD:<rel>` or `:<rel>` (index) in-memory diffs.
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `repo_path`, `rev`, or `rel_file` fails validation.
pub fn build_git_show_argv(
    repo_path: &str,
    rev: &str,
    rel_file: &str,
) -> Result<Vec<String>, AtlasError> {
    validate_repo_path(repo_path)?;
    validate_git_rel_path(rel_file)?;
    let spec = match rev {
        "head" => format!("HEAD:{rel_file}"),
        "index" => format!(":{rel_file}"),
        other => {
            return Err(AtlasError::new(
                ErrorCode::InvalidInput,
                format!("unsupported git show revision '{other}' (expected 'head' or 'index')"),
            ));
        }
    };
    Ok(vec![
        "git".to_string(),
        "-C".to_string(),
        repo_path.to_string(),
        "show".to_string(),
        spec,
    ])
}

/// Builds a safe `git add -- <rel>` argv (`SEC-003`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `repo_path` or `rel_file` fails validation.
pub fn build_git_stage_argv(repo_path: &str, rel_file: &str) -> Result<Vec<String>, AtlasError> {
    validate_repo_path(repo_path)?;
    validate_git_rel_path(rel_file)?;
    Ok(vec![
        "git".to_string(),
        "-C".to_string(),
        repo_path.to_string(),
        "add".to_string(),
        "--".to_string(),
        rel_file.to_string(),
    ])
}

/// Builds a safe `git reset HEAD -- <rel>` argv (never exposes `--hard`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `repo_path` or `rel_file` fails validation.
pub fn build_git_unstage_argv(repo_path: &str, rel_file: &str) -> Result<Vec<String>, AtlasError> {
    validate_repo_path(repo_path)?;
    validate_git_rel_path(rel_file)?;
    Ok(vec![
        "git".to_string(),
        "-C".to_string(),
        repo_path.to_string(),
        "reset".to_string(),
        "HEAD".to_string(),
        "--".to_string(),
        rel_file.to_string(),
    ])
}

/// Builds a safe `git checkout -- <rel>` argv for discarding working-tree edits.
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `repo_path` or `rel_file` fails validation.
pub fn build_git_discard_argv(repo_path: &str, rel_file: &str) -> Result<Vec<String>, AtlasError> {
    validate_repo_path(repo_path)?;
    validate_git_rel_path(rel_file)?;
    Ok(vec![
        "git".to_string(),
        "-C".to_string(),
        repo_path.to_string(),
        "checkout".to_string(),
        "--".to_string(),
        rel_file.to_string(),
    ])
}

/// Builds a safe `git commit -F -` argv (commit message streamed via `stdin`, zero CLI quoting).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `repo_path` fails validation.
pub fn build_git_commit_argv(repo_path: &str) -> Result<Vec<String>, AtlasError> {
    validate_repo_path(repo_path)?;
    Ok(vec![
        "git".to_string(),
        "-C".to_string(),
        repo_path.to_string(),
        "commit".to_string(),
        "-F".to_string(),
        "-".to_string(),
    ])
}

/// Builds a safe `git push` argv (`SEC-003`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `repo_path` fails validation.
pub fn build_git_push_argv(repo_path: &str) -> Result<Vec<String>, AtlasError> {
    validate_repo_path(repo_path)?;
    Ok(vec![
        "git".to_string(),
        "-C".to_string(),
        repo_path.to_string(),
        "push".to_string(),
    ])
}

/// Builds a safe fast-forward-only `git pull --ff-only` argv (`SEC-003`).
///
/// # Errors
/// Returns [`ErrorCode::InvalidInput`] if `repo_path` fails validation.
pub fn build_git_pull_argv(repo_path: &str) -> Result<Vec<String>, AtlasError> {
    validate_repo_path(repo_path)?;
    Ok(vec![
        "git".to_string(),
        "-C".to_string(),
        repo_path.to_string(),
        "pull".to_string(),
        "--ff-only".to_string(),
    ])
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

    #[test]
    fn builds_kernel_boot_journal_timers_unit_show_and_snap_argv() {
        assert_eq!(
            build_journal_tail_filtered_argv(None, 200, true, Some(-1)).expect("valid"),
            vec!["journalctl", "--no-pager", "-k", "-b", "-1", "-n", "200"]
        );
        assert_eq!(build_timers_argv()[1], "list-timers");
        assert_eq!(build_snap_services_argv(), vec!["snap", "services"]);
        let show = build_unit_show_argv("ssh.service").expect("show");
        assert!(show.contains(&"OOMScoreAdjust".to_string()));
        assert!(show.contains(&"DropInPaths".to_string()));
        assert_eq!(show[show.len() - 2], "--");
        assert_eq!(show[show.len() - 1], "ssh.service");
        assert_eq!(
            build_unit_show_argv("ssh.service;id").unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn vitals_and_net_inspect_stay_read_only_and_secret_free() {
        let vitals = build_host_vitals_argv();
        assert!(vitals[2].contains("oom_score_adj"));
        assert!(vitals[2].contains("btmp"));
        assert!(vitals[2].contains("kernel.panic"));

        let net = build_net_inspect_argv();
        let lower = net[2].to_ascii_lowercase();
        assert!(lower.contains("wg show"));
        assert!(lower.contains("iptables -s input"));
        assert!(!lower.contains("showconf"));
        assert!(!lower.contains("private-key"));
        assert!(!lower.contains("preshared-key"));
    }

    #[test]
    fn builds_safe_git_bridge_argv_and_blocks_traversal_and_options() {
        assert_eq!(
            build_git_status_argv("/srv/app").expect("status"),
            vec![
                "git",
                "-C",
                "/srv/app",
                "status",
                "--porcelain=v1",
                "--branch"
            ]
        );
        assert_eq!(
            build_git_log_argv("/srv/app", 200).expect("log"),
            vec![
                "git",
                "-C",
                "/srv/app",
                "log",
                "-n",
                "100",
                "--oneline",
                "--no-decorate"
            ]
        );
        let diff = build_git_diff_argv("/srv/app", Some("src/main.rs")).expect("diff");
        assert!(diff.contains(&"--no-ext-diff".to_string()));
        assert_eq!(diff[diff.len() - 2], "--");
        assert_eq!(diff[diff.len() - 1], "src/main.rs");

        assert_eq!(
            build_git_status_argv("relative/path").unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            build_git_diff_argv("/srv/app", Some("../.env"))
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            build_git_diff_argv("/srv/app", Some("--ext-diff"))
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn builds_safe_git_scm_mutation_argv_and_blocks_unsafe_paths() {
        assert_eq!(
            build_git_stage_argv("/srv/app", "src/lib.rs").expect("stage"),
            vec!["git", "-C", "/srv/app", "add", "--", "src/lib.rs"]
        );
        let unstage = build_git_unstage_argv("/srv/app", "src/lib.rs").expect("unstage");
        assert_eq!(
            unstage,
            vec!["git", "-C", "/srv/app", "reset", "HEAD", "--", "src/lib.rs"]
        );
        assert!(!unstage.contains(&"--hard".to_string()));
        assert_eq!(
            build_git_discard_argv("/srv/app", "src/lib.rs").expect("discard"),
            vec!["git", "-C", "/srv/app", "checkout", "--", "src/lib.rs"]
        );
        assert_eq!(
            build_git_commit_argv("/srv/app").expect("commit"),
            vec!["git", "-C", "/srv/app", "commit", "-F", "-"]
        );
        assert_eq!(
            build_git_pull_argv("/srv/app").expect("pull"),
            vec!["git", "-C", "/srv/app", "pull", "--ff-only"]
        );
        assert_eq!(
            build_git_push_argv("/srv/app").expect("push"),
            vec!["git", "-C", "/srv/app", "push"]
        );
        let staged_diff =
            build_git_diff_staged_argv("/srv/app", Some("src/lib.rs")).expect("diff-staged");
        assert!(staged_diff.contains(&"--cached".to_string()));
        assert!(staged_diff.contains(&"--no-ext-diff".to_string()));
        assert_eq!(
            build_git_show_argv("/srv/app", "head", "src/lib.rs").expect("show head"),
            vec!["git", "-C", "/srv/app", "show", "HEAD:src/lib.rs"]
        );
        assert_eq!(
            build_git_show_argv("/srv/app", "index", "src/lib.rs").expect("show index"),
            vec!["git", "-C", "/srv/app", "show", ":src/lib.rs"]
        );
        assert_eq!(
            build_git_show_argv("/srv/app", "evil", "src/lib.rs")
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            build_git_stage_argv("/srv/app", "../.env")
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }
}
