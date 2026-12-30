//! Phase 2 convenience & sysadmin commands (`forward`, `multiexec`, `key convert-ppk`).
//!
//! Enforces strict host-alias validation, contract checks (blocking `prod` broadcast
//! unless explicitly opted in with `--allow-prod`), redacted audit logging, and
//! safe key conversion overwrite protection.

use ssh_atlas_audit::persist::append_entry_to_file;
use ssh_atlas_contract::load_policy_with_extends;
use ssh_atlas_core::{AtlasError, EnvTier, ErrorCode, utc_now_iso8601};
use ssh_atlas_redact::redact_secrets;
use ssh_atlas_transport::runner::{
    build_local_forward_argv, run_openssh_command, validate_host_alias,
};
use std::path::Path;
use std::process::Command;

fn parse_forward_spec(spec: &str) -> Result<(u16, String, u16), AtlasError> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 3 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "forward spec must be <local_port>:<remote_host>:<remote_port>",
        ));
    }
    let local_port: u16 = parts[0].parse().map_err(|_| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!("invalid local port '{}'", parts[0]),
        )
    })?;
    let remote_host = parts[1].to_string();
    validate_host_alias(&remote_host)?;
    let remote_port: u16 = parts[2].parse().map_err(|_| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!("invalid remote port '{}'", parts[2]),
        )
    })?;
    if local_port == 0 || remote_port == 0 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "ports must be between 1 and 65535",
        ));
    }
    Ok((local_port, remote_host, remote_port))
}

/// Validates and prints a hardened local port-forward tunnel command.
///
/// # Errors
/// Returns [`AtlasError`] on invalid host alias, port, or spec format.
pub fn cmd_forward(rest: &[String]) -> Result<(), AtlasError> {
    let (Some(host), Some(spec)) = (rest.first(), rest.get(1)) else {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "usage: ssh-atlas forward <host> <local_port>:<remote_host>:<remote_port>",
        ));
    };
    let (local_port, remote_host, remote_port) = parse_forward_spec(spec)?;
    let argv = build_local_forward_argv(host, local_port, &remote_host, remote_port, false)?;
    println!("ssh {}", argv.join(" "));
    Ok(())
}

/// Runs a command across multiple hosts (stop-on-first-failure) with contract gating.
///
/// # Errors
/// Returns [`AtlasError`] on invalid syntax, blocked `prod` host without `--allow-prod`,
/// or first remote command failure.
#[allow(clippy::too_many_lines)]
pub fn cmd_multiexec(rest: &[String], workspace: &Path) -> Result<(), AtlasError> {
    let hosts_raw = rest.first().ok_or_else(|| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            "usage: ssh-atlas multiexec <host1,host2,...> [--allow-prod] -- <cmd...>",
        )
    })?;
    let mut allow_prod = false;
    let mut sep_idx = None;
    for (i, arg) in rest.iter().enumerate().skip(1) {
        if arg == "--allow-prod" {
            allow_prod = true;
        } else if arg == "--" {
            sep_idx = Some(i);
            break;
        }
    }
    let Some(idx) = sep_idx else {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "missing '--' separator before command argv",
        ));
    };
    let remote_cmd = &rest[idx + 1..];
    if remote_cmd.is_empty() {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "multiexec command must not be empty",
        ));
    }

    let policy_path = workspace.join(".ssh-atlas").join("policy.yaml");
    let policy = if policy_path.exists() {
        Some(load_policy_with_extends(&policy_path)?)
    } else {
        None
    };

    let audit_path = workspace
        .join(".ssh-atlas")
        .join(".state")
        .join("audit.jsonl");
    let (redacted_cmd, _) = redact_secrets(&remote_cmd.join(" "));

    for host in hosts_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_host_alias(host)?;
        let env_tier = policy
            .as_ref()
            .map_or(EnvTier::Prod, |p| p.classify_host(host).0);
        if env_tier == EnvTier::Prod && !allow_prod {
            if let Err(err) = append_entry_to_file(
                &audit_path,
                &utc_now_iso8601(),
                "cli",
                "human_cli",
                "multiexec",
                host,
                &redacted_cmd,
                "CONTRACT_VIOLATION",
                "",
                "",
            ) {
                eprintln!("warning: failed to persist audit entry: {err}");
            }
            return Err(AtlasError::new(
                ErrorCode::ContractViolation,
                format!("multiexec blocked on Prod host '{host}' (pass --allow-prod to override)"),
            ));
        }

        let res = run_openssh_command(host, remote_cmd)?;
        let (clean_out, _) = redact_secrets(&res.stdout);
        let (clean_err, _) = redact_secrets(&res.stderr);
        let outcome = if res.exit_code == 0 { "ok" } else { "FAILED" };
        if let Err(err) = append_entry_to_file(
            &audit_path,
            &utc_now_iso8601(),
            "cli",
            "human_cli",
            "multiexec",
            host,
            &redacted_cmd,
            outcome,
            "",
            "",
        ) {
            eprintln!("warning: failed to persist audit entry: {err}");
        }
        println!("=== {host} (exit={}) ===", res.exit_code);
        if !clean_out.trim().is_empty() {
            println!("{}", clean_out.trim_end());
        }
        if res.exit_code != 0 {
            if !clean_err.trim().is_empty() {
                eprintln!("{}", clean_err.trim_end());
            }
            return Err(AtlasError::new(
                ErrorCode::TransportUnavailable,
                format!("multiexec halted at '{host}' (exit={})", res.exit_code),
            ));
        }
    }
    Ok(())
}

/// Converts a `PuTTY` `.ppk` key to OpenSSH format using local `puttygen` if available.
///
/// Refuses to overwrite an existing output key unless `--force` is passed.
///
/// # Errors
/// Returns [`AtlasError`] on missing args, existing target without `--force`, or conversion failure.
pub fn cmd_key(rest: &[String]) -> Result<(), AtlasError> {
    let sub = rest.first().map_or("", String::as_str);
    if sub != "convert-ppk" || rest.len() < 3 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "usage: ssh-atlas key convert-ppk <input.ppk> <output_openssh> [--force]",
        ));
    }
    let input = &rest[1];
    let output = &rest[2];
    let force = rest.iter().skip(3).any(|a| a == "--force");
    if !Path::new(input).exists() {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("PPK file '{input}' not found"),
        ));
    }
    if Path::new(output).exists() && !force {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("output key '{output}' already exists (pass --force to overwrite)"),
        ));
    }
    let status = Command::new("puttygen")
        .args([input, "-O", "private-openssh", "-o", output])
        .status();
    match status {
        Ok(s) if s.success() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(output, std::fs::Permissions::from_mode(0o600));
            }
            println!("Converted '{input}' -> OpenSSH key '{output}'");
            Ok(())
        }
        Ok(s) => Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("puttygen exited with code {:?}", s.code()),
        )),
        Err(_) => Err(AtlasError::new(
            ErrorCode::CapabilityMissing,
            format!(
                "puttygen not found. Install PuTTY tools (`winget install PuTTY.PuTTY`) or export '{input}' as OpenSSH format via PuTTYgen GUI."
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn parses_valid_and_rejects_bad_forward_specs() {
        assert_eq!(
            parse_forward_spec("8080:127.0.0.1:80").expect("valid"),
            (8080, "127.0.0.1".to_string(), 80)
        );
        assert_eq!(
            parse_forward_spec("0:127.0.0.1:80").unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            parse_forward_spec("8080:-oEvil:80").unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn multiexec_blocks_prod_without_opt_in_in_temp_workspace() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let ws = std::env::temp_dir().join(format!("ssh_atlas_multiexec_{unique}"));
        let args = vec![
            "prod-web-01".to_string(),
            "--".to_string(),
            "uptime".to_string(),
        ];
        let err = cmd_multiexec(&args, &ws).unwrap_err();
        assert_eq!(err.code, ErrorCode::ContractViolation);
        let _ = std::fs::remove_dir_all(&ws);
    }
}
