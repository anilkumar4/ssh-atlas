//! Remote OS and init-system auto-detection (`REQ-002`, `REQ-008`).
//!
//! Lets `Server X-Ray` adapt automatically across Ubuntu/Debian/RHEL (`systemd`),
//! Alpine/BusyBox (`OpenRC`), macOS (`launchd`), BSD, and Windows OpenSSH targets.

/// Detected remote host operating system and service manager family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteOs {
    /// Linux with `systemd`.
    LinuxSystemd,
    /// Alpine or minimal Linux with `OpenRC`.
    LinuxOpenRc,
    /// Linux or embedded `BusyBox` without `systemd`/`OpenRC`.
    LinuxMinimal,
    /// macOS (`Darwin`, `launchd`).
    MacOs,
    /// FreeBSD / OpenBSD / NetBSD.
    Bsd,
    /// Windows running OpenSSH Server (`cmd` / `PowerShell`).
    Windows,
    /// Could not determine OS family.
    Unknown,
}

impl RemoteOs {
    /// Human-readable display badge shown in `Server X-Ray`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::LinuxSystemd => "Linux (systemd)",
            Self::LinuxOpenRc => "Linux (OpenRC / Alpine)",
            Self::LinuxMinimal => "Linux (minimal / BusyBox)",
            Self::MacOs => "macOS (launchd)",
            Self::Bsd => "BSD",
            Self::Windows => "Windows (OpenSSH)",
            Self::Unknown => "Unknown OS",
        }
    }
}

/// Classifies the output of a portable OS probe string (`uname -s` + init marker).
#[must_use]
pub fn classify_remote_os(probe_output: &str) -> RemoteOs {
    let lower = probe_output.to_ascii_lowercase();
    if lower.contains("windows")
        || lower.contains("msys")
        || lower.contains("microsoft") && lower.contains("powershell")
    {
        return RemoteOs::Windows;
    }
    if lower.contains("darwin") {
        return RemoteOs::MacOs;
    }
    if lower.contains("freebsd") || lower.contains("openbsd") || lower.contains("netbsd") {
        return RemoteOs::Bsd;
    }
    if lower.contains("linux") {
        if lower.contains("init=systemd") {
            return RemoteOs::LinuxSystemd;
        }
        if lower.contains("init=openrc") || lower.contains("alpine") {
            return RemoteOs::LinuxOpenRc;
        }
        return RemoteOs::LinuxMinimal;
    }
    RemoteOs::Unknown
}

/// Builds a portable POSIX probe command that identifies OS + init system cleanly.
#[must_use]
pub fn build_os_detect_argv() -> Vec<String> {
    vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "uname -s; if command -v systemctl >/dev/null 2>&1; then echo init=systemd; elif command -v rc-status >/dev/null 2>&1; then echo init=openrc; else echo init=other; fi".to_string(),
    ]
}

/// Builds an OS-adaptive command to list services/daemons across Linux, Alpine, macOS, and Windows.
#[must_use]
pub fn build_units_argv(os: RemoteOs) -> Vec<String> {
    match os {
        RemoteOs::LinuxOpenRc => vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "rc-status -a 2>/dev/null || service --status-all 2>&1".to_string(),
        ],
        RemoteOs::LinuxMinimal | RemoteOs::Bsd => vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "ps -eo pid,comm,args 2>/dev/null | head -n 60 || ps".to_string(),
        ],
        RemoteOs::MacOs => vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "launchctl list | head -n 100".to_string(),
        ],
        RemoteOs::Windows => vec![
            "powershell".to_string(),
            "-NoProfile".to_string(),
            "-Command".to_string(),
            "Get-Service | Select-Object -First 100 Name,Status,DisplayName | Format-Table -HideTableHeaders".to_string(),
        ],
        RemoteOs::LinuxSystemd | RemoteOs::Unknown => vec![
            "systemctl".to_string(),
            "list-units".to_string(),
            "--type=service".to_string(),
            "--all".to_string(),
            "--no-legend".to_string(),
            "--plain".to_string(),
        ],
    }
}

/// Builds an OS-adaptive command to inspect listening TCP/UDP sockets across Unix & Windows.
#[must_use]
pub fn build_ports_argv(os: RemoteOs) -> Vec<String> {
    match os {
        RemoteOs::LinuxOpenRc | RemoteOs::LinuxMinimal => vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "ss -tulpnH 2>/dev/null || netstat -tulpn 2>/dev/null || netstat -an".to_string(),
        ],
        RemoteOs::MacOs | RemoteOs::Bsd => vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null || netstat -an -p tcp".to_string(),
        ],
        RemoteOs::Windows => vec![
            "powershell".to_string(),
            "-NoProfile".to_string(),
            "-Command".to_string(),
            "Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table -HideTableHeaders".to_string(),
        ],
        RemoteOs::LinuxSystemd | RemoteOs::Unknown => {
            vec!["ss".to_string(), "-tulpnH".to_string()]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_linux_alpine_macos_bsd_and_windows() {
        assert_eq!(
            classify_remote_os("Linux\ninit=systemd\n"),
            RemoteOs::LinuxSystemd
        );
        assert_eq!(
            classify_remote_os("Linux\ninit=openrc\n"),
            RemoteOs::LinuxOpenRc
        );
        assert_eq!(
            classify_remote_os("Linux\ninit=other\n"),
            RemoteOs::LinuxMinimal
        );
        assert_eq!(classify_remote_os("Darwin\n"), RemoteOs::MacOs);
        assert_eq!(classify_remote_os("FreeBSD\n"), RemoteOs::Bsd);
        assert_eq!(classify_remote_os("Windows_NT\n"), RemoteOs::Windows);
    }

    #[test]
    fn builds_os_adaptive_units_and_ports_commands() {
        assert_eq!(build_units_argv(RemoteOs::LinuxSystemd)[0], "systemctl");
        assert!(build_units_argv(RemoteOs::LinuxOpenRc)[2].contains("rc-status"));
        assert!(build_units_argv(RemoteOs::MacOs)[2].contains("launchctl"));
        assert_eq!(build_units_argv(RemoteOs::Windows)[0], "powershell");

        assert_eq!(build_ports_argv(RemoteOs::LinuxSystemd)[0], "ss");
        assert!(build_ports_argv(RemoteOs::LinuxOpenRc)[2].contains("netstat"));
        assert!(build_ports_argv(RemoteOs::MacOs)[2].contains("lsof"));
        assert_eq!(build_ports_argv(RemoteOs::Windows)[0], "powershell");
    }
}
