//! Automatic preflight config validators and zero-lockout dead-man's switch state machine
//! (`TASK-006`, `REQ-006`, `SEC-003`, `SEC-004`, `TC-11`, `TC-12`).
//!
//! Validator commands use strict argv slices (never raw interpolated shell strings)
//! and run against staged temporary files in the same directory prior to atomic swap.

use ssh_atlas_core::{AtlasError, ErrorCode};

/// Recognized remote config validator type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidatorKind {
    /// `nginx -t -c <staged>`
    Nginx,
    /// `apachectl -t -f <staged>`
    Apache,
    /// `visudo -cf <staged>`
    Sudoers,
    /// `sshd -t -f <staged>`
    Sshd,
    /// `systemd-analyze verify <staged>`
    SystemdUnit,
    /// `caddy validate --config <staged>`
    Caddy,
    /// `haproxy -c -f <staged>`
    Haproxy,
    /// `docker compose -f <staged> config -q`
    DockerCompose,
    /// `logrotate -d <staged>`
    Logrotate,
    /// `iptables-restore --test <staged>`
    Iptables,
    /// `ip6tables-restore --test <staged>`
    Ip6tables,
    /// Read-only `sysctl` key=value syntax check via `awk`.
    Sysctl,
    /// Read-only `systemd` drop-in INI syntax check via `awk`.
    SystemdDropIn,
}

impl ValidatorKind {
    /// Builds the safe argv vector for validating `staged_path` without shell interpolation (`SEC-003`).
    #[must_use]
    pub fn argv(self, staged_path: &str) -> Vec<String> {
        match self {
            Self::Nginx => vec!["nginx", "-t", "-c", staged_path],
            Self::Apache => vec!["apachectl", "-t", "-f", staged_path],
            Self::Sudoers => vec!["visudo", "-cf", staged_path],
            Self::Sshd => vec!["sshd", "-t", "-f", staged_path],
            Self::SystemdUnit => vec!["systemd-analyze", "verify", staged_path],
            Self::Caddy => vec!["caddy", "validate", "--config", staged_path],
            Self::Haproxy => vec!["haproxy", "-c", "-f", staged_path],
            Self::DockerCompose => vec!["docker", "compose", "-f", staged_path, "config", "-q"],
            Self::Logrotate => vec!["logrotate", "-d", staged_path],
            Self::Iptables => vec!["iptables-restore", "--test", staged_path],
            Self::Ip6tables => vec!["ip6tables-restore", "--test", staged_path],
            Self::Sysctl => vec![
                "/bin/sh",
                "-c",
                "awk '/^[[:space:]]*($|[#;])/{next} !/^[[:space:]]*[A-Za-z0-9_.-]+[[:space:]]*=/ {print \"invalid sysctl line \" NR \": \" $0 > \"/dev/stderr\"; exit 1}' \"$1\"",
                "_",
                staged_path,
            ],
            Self::SystemdDropIn => vec![
                "/bin/sh",
                "-c",
                "awk '/^[[:space:]]*($|[#;])/{next} /^\\[[A-Za-z][A-Za-z0-9_ -]*\\][[:space:]]*$/{s=1; next} s && /^[[:space:]]*[A-Za-z][A-Za-z0-9_-]*[[:space:]]*=/{next} {print \"invalid drop-in line \" NR \": \" $0 > \"/dev/stderr\"; exit 1}' \"$1\"",
                "_",
                staged_path,
            ],
        }
        .into_iter()
        .map(ToString::to_string)
        .collect()
    }

    /// Returns `true` for lockout-sensitive configs requiring a dead-man's switch timer.
    #[must_use]
    pub const fn requires_dead_man_switch(self) -> bool {
        matches!(
            self,
            Self::Sshd | Self::Sudoers | Self::Iptables | Self::Ip6tables
        )
    }
}

/// Normalizes a POSIX path by collapsing `//`, `.`, and `..` segments before rule matching.
fn normalize_posix_path(raw: &str) -> String {
    let absolute = raw.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    if absolute {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}

/// Detects the appropriate [`ValidatorKind`] for a remote POSIX path (normalized first).
#[must_use]
pub fn detect_validator(remote_path: &str) -> Option<ValidatorKind> {
    let lower = normalize_posix_path(remote_path).to_ascii_lowercase();
    let has_ext = |ext: &str| {
        std::path::Path::new(&lower)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case(ext))
    };
    if lower.starts_with("/etc/nginx/") && has_ext("conf") {
        Some(ValidatorKind::Nginx)
    } else if (lower.starts_with("/etc/apache2/") || lower.starts_with("/etc/httpd/"))
        && (has_ext("conf") || lower.ends_with(".conf.d"))
    {
        Some(ValidatorKind::Apache)
    } else if lower == "/etc/sudoers" || lower.starts_with("/etc/sudoers.d/") {
        Some(ValidatorKind::Sudoers)
    } else if lower == "/etc/ssh/sshd_config" || lower.starts_with("/etc/ssh/sshd_config.d/") {
        Some(ValidatorKind::Sshd)
    } else if lower.starts_with("/etc/systemd/system/")
        && (has_ext("service") || has_ext("timer") || has_ext("socket"))
    {
        Some(ValidatorKind::SystemdUnit)
    } else if lower.starts_with("/etc/systemd/system/") && lower.contains(".d/") && has_ext("conf")
    {
        Some(ValidatorKind::SystemdDropIn)
    } else if lower == "/etc/logrotate.conf" || lower.starts_with("/etc/logrotate.d/") {
        Some(ValidatorKind::Logrotate)
    } else if lower == "/etc/iptables/rules.v4" {
        Some(ValidatorKind::Iptables)
    } else if lower == "/etc/iptables/rules.v6" {
        Some(ValidatorKind::Ip6tables)
    } else if lower == "/etc/sysctl.conf"
        || (lower.starts_with("/etc/sysctl.d/") && has_ext("conf"))
    {
        Some(ValidatorKind::Sysctl)
    } else if lower.ends_with("caddyfile") {
        Some(ValidatorKind::Caddy)
    } else if lower.starts_with("/etc/haproxy/") && has_ext("cfg") {
        Some(ValidatorKind::Haproxy)
    } else if lower.ends_with("docker-compose.yml")
        || lower.ends_with("docker-compose.yaml")
        || lower.ends_with("compose.yml")
        || lower.ends_with("compose.yaml")
    {
        Some(ValidatorKind::DockerCompose)
    } else {
        None
    }
}

/// Evaluates whether a path is a lockout-critical firewall or auth config (normalized first).
#[must_use]
pub fn is_lockout_sensitive_path(remote_path: &str) -> bool {
    let lower = normalize_posix_path(remote_path).to_ascii_lowercase();
    lower == "/etc/nftables.conf"
        || lower.starts_with("/etc/ufw/")
        || detect_validator(&lower).is_some_and(ValidatorKind::requires_dead_man_switch)
}

/// Dead-man's switch lifecycle state (`REQ-006`, `TC-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchState {
    /// Timer armed on remote host awaiting a fresh SSH verification probe.
    Armed,
    /// Fresh probe succeeded; change committed and rollback timer disarmed.
    Committed,
    /// Probe timed out or failed; snapshot restored automatically.
    Reverted,
}

/// Tracks a single dead-man's switch operation for SSH/sudoers/firewall edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadManSwitch {
    /// Remote host alias.
    pub host: String,
    /// Backup snapshot ID to restore on timeout.
    pub snapshot_id: String,
    /// Armed epoch timestamp (Unix seconds).
    pub armed_at_sec: u64,
    /// Timeout window before auto-revert (seconds).
    pub timeout_sec: u64,
    /// Current lifecycle state.
    pub state: SwitchState,
}

impl DeadManSwitch {
    /// Arms a new dead-man's switch with a minimum 15s grace window.
    ///
    /// # Errors
    /// Returns [`ErrorCode::InvalidInput`] if `timeout_sec < 15`.
    pub fn arm(
        host: impl Into<String>,
        snapshot_id: impl Into<String>,
        armed_at_sec: u64,
        timeout_sec: u64,
    ) -> Result<Self, AtlasError> {
        if timeout_sec < 15 {
            return Err(AtlasError::new(
                ErrorCode::InvalidInput,
                "dead-man's switch timeout must be at least 15 seconds",
            ));
        }
        Ok(Self {
            host: host.into(),
            snapshot_id: snapshot_id.into(),
            armed_at_sec,
            timeout_sec,
            state: SwitchState::Armed,
        })
    }

    /// Evaluates deadline or probe confirmation to advance state deterministically.
    pub fn resolve(&mut self, now_sec: u64, fresh_probe_ok: bool) -> SwitchState {
        if self.state != SwitchState::Armed {
            return self.state;
        }
        if now_sec >= self.armed_at_sec.saturating_add(self.timeout_sec) {
            self.state = SwitchState::Reverted;
        } else if fresh_probe_ok {
            self.state = SwitchState::Committed;
        }
        self.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_validators_and_builds_safe_argv() {
        let v = detect_validator("/etc/nginx/nginx.conf").expect("nginx");
        assert_eq!(
            v.argv("/etc/nginx/.ssh-atlas-stage-1"),
            vec!["nginx", "-t", "-c", "/etc/nginx/.ssh-atlas-stage-1"]
        );
        let apache = detect_validator("/etc/apache2/sites-enabled/app.conf").expect("apache");
        assert_eq!(apache, ValidatorKind::Apache);
        assert_eq!(
            apache.argv("/tmp/stage"),
            vec!["apachectl", "-t", "-f", "/tmp/stage"]
        );
        assert_eq!(
            detect_validator("/etc/sudoers"),
            Some(ValidatorKind::Sudoers)
        );
        assert!(is_lockout_sensitive_path("/etc/ssh/sshd_config"));
        assert!(is_lockout_sensitive_path("/etc/nftables.conf"));
        assert_eq!(detect_validator("/home/user/notes.txt"), None);
    }

    #[test]
    fn normalizes_paths_to_prevent_validator_bypass() {
        assert_eq!(
            detect_validator("/etc/nginx/../nginx/nginx.conf"),
            Some(ValidatorKind::Nginx)
        );
        assert_eq!(
            detect_validator("/etc//ssh///sshd_config"),
            Some(ValidatorKind::Sshd)
        );
        assert!(is_lockout_sensitive_path("/etc/foo/../ssh/sshd_config"));
        assert!(is_lockout_sensitive_path("/etc/ufw/../nftables.conf"));
    }

    #[test]
    fn detects_sre_validators_for_dropin_logrotate_iptables_and_sysctl() {
        let dropin = detect_validator("/etc/systemd/system/ssh.service.d/10-oom-protect.conf")
            .expect("drop-in");
        assert_eq!(dropin, ValidatorKind::SystemdDropIn);
        assert_eq!(dropin.argv("/tmp/s")[0], "/bin/sh");

        let lr = detect_validator("/etc/logrotate.d/btmp").expect("logrotate");
        assert_eq!(lr, ValidatorKind::Logrotate);
        assert_eq!(lr.argv("/tmp/s"), vec!["logrotate", "-d", "/tmp/s"]);

        let v4 = detect_validator("/etc/iptables/rules.v4").expect("iptables v4");
        assert_eq!(
            v4.argv("/tmp/s"),
            vec!["iptables-restore", "--test", "/tmp/s"]
        );
        assert!(is_lockout_sensitive_path("/etc/iptables/rules.v4"));

        let v6 = detect_validator("/etc/iptables/rules.v6").expect("iptables v6");
        assert_eq!(
            v6.argv("/tmp/s"),
            vec!["ip6tables-restore", "--test", "/tmp/s"]
        );
        assert!(is_lockout_sensitive_path("/etc/iptables/rules.v6"));

        let sc = detect_validator("/etc/sysctl.d/99-panic-recovery.conf").expect("sysctl");
        assert_eq!(sc, ValidatorKind::Sysctl);
        assert!(!is_lockout_sensitive_path(
            "/etc/sysctl.d/99-panic-recovery.conf"
        ));
    }

    #[test]
    fn dead_man_switch_commits_on_fresh_probe_and_reverts_on_timeout() {
        let mut sw = DeadManSwitch::arm("prod-01", "snap_000001", 100, 60).expect("armed");
        assert_eq!(sw.resolve(120, true), SwitchState::Committed);

        let mut sw2 = DeadManSwitch::arm("prod-01", "snap_000002", 100, 60).expect("armed");
        assert_eq!(sw2.resolve(161, true), SwitchState::Reverted);
    }

    #[test]
    fn rejects_too_short_dead_man_timeout() {
        assert_eq!(
            DeadManSwitch::arm("prod-01", "snap_1", 0, 5)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }
}
