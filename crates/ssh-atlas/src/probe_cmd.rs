//! Live agentless remote X-Ray probe, safe atomic write, and SCP transfer commands
//! (`REQ-002`, `REQ-005..REQ-008`, `SEC-003..SEC-005`, `SEC-007`).

use ssh_atlas_audit::persist::append_entry_to_file;
use ssh_atlas_audit::sha256_hex;
use ssh_atlas_contract::{ContractDecision, parse_policy_yaml};
use ssh_atlas_core::{AtlasError, ErrorCode, utc_now_iso8601};
use ssh_atlas_preflight::detect_validator;
use ssh_atlas_probe::os_detect::{
    RemoteOs, build_os_detect_argv, build_ports_argv, build_units_argv, classify_remote_os,
};
use ssh_atlas_probe::{
    ContainerRuntime, build_container_list_argv, build_journal_tail_argv, parse_ss_listening,
    parse_systemd_units,
};
use ssh_atlas_redact::redact_secrets;
use ssh_atlas_transport::runner::{
    run_openssh_command, run_openssh_command_with_stdin, run_scp_transfer, validate_host_alias,
};
use std::fs;
use std::io::{self, Read};
use std::path::Path;

/// Loads `.ssh-atlas/policy.yaml` fail-closed: returns `Ok(None)` only when absent,
/// and `Err(CONTRACT_VIOLATION)` if the file exists but cannot be read or parsed (`TC-08`).
fn load_policy_strict(
    workspace: &Path,
) -> Result<Option<ssh_atlas_contract::ContractPolicy>, AtlasError> {
    let path = workspace.join(".ssh-atlas").join("policy.yaml");
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).map_err(|err| {
        AtlasError::new(
            ErrorCode::ContractViolation,
            format!("cannot read policy '{}': {err}", path.display()),
        )
    })?;
    parse_policy_yaml(&raw).map(Some)
}

fn format_failure(exit_code: i32, stderr: &str) -> AtlasError {
    let (clean, _) = redact_secrets(stderr.trim());
    AtlasError::new(
        ErrorCode::TransportUnavailable,
        format!("remote ssh exit {exit_code}: {clean}"),
    )
}

fn record_audit(workspace: &Path, tool: &str, host: &str, target: &str, outcome: &str, post: &str) {
    let audit_path = workspace
        .join(".ssh-atlas")
        .join(".state")
        .join("audit.jsonl");
    let _ = append_entry_to_file(
        &audit_path,
        &utc_now_iso8601(),
        "cli",
        "human_cli",
        tool,
        host,
        target,
        outcome,
        "",
        post,
    );
}

fn detect_os_quick(host: &str) -> RemoteOs {
    let cmd = build_os_detect_argv();
    run_openssh_command(host, &cmd)
        .ok()
        .filter(|r| r.exit_code == 0)
        .map_or(RemoteOs::LinuxSystemd, |r| classify_remote_os(&r.stdout))
}

fn handle_detect(host: &str) -> Result<(), AtlasError> {
    let remote_cmd = build_os_detect_argv();
    let res = run_openssh_command(host, &remote_cmd)?;
    if res.exit_code != 0 {
        return Err(format_failure(res.exit_code, &res.stderr));
    }
    let os = classify_remote_os(&res.stdout);
    println!("{}", os.label());
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn handle_write(host: &str, rest: &[String], workspace: &Path) -> Result<(), AtlasError> {
    let path = rest.get(2).ok_or_else(|| {
        AtlasError::new(ErrorCode::InvalidInput, "missing <remote_path> for write")
    })?;
    let mut use_sudo = false;
    let mut expected_sha: Option<String> = None;
    let mut i = 3usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--sudo" => {
                use_sudo = true;
                i += 1;
            }
            "--expected-sha256" => {
                expected_sha = rest.get(i + 1).cloned();
                i += 2;
            }
            other => {
                return Err(AtlasError::new(
                    ErrorCode::InvalidInput,
                    format!("unknown write flag '{other}'"),
                ));
            }
        }
    }

    if let Some(policy) = load_policy_strict(workspace)? {
        if let ContractDecision::Deny { reason } = policy.evaluate_write(host, path) {
            record_audit(
                workspace,
                "probe_write",
                host,
                path,
                "CONTRACT_VIOLATION",
                "",
            );
            return Err(AtlasError::new(ErrorCode::ContractViolation, reason));
        }
    }

    let mut payload = Vec::new();
    io::stdin().read_to_end(&mut payload).map_err(|err| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!("failed reading stdin: {err}"),
        )
    })?;
    let new_sha = sha256_hex(&payload);

    // Portable optimistic concurrency drift check (Linux sha256sum / macOS shasum).
    if let Some(exp) = expected_sha.as_deref() {
        let sha_cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "if [ -f \"$1\" ]; then (command -v sha256sum >/dev/null 2>&1 && sha256sum -- \"$1\" || shasum -a 256 -- \"$1\"); fi".to_string(),
            "_".to_string(),
            path.clone(),
        ];
        let check = run_openssh_command(host, &sha_cmd)?;
        if check.exit_code != 0 {
            return Err(format_failure(check.exit_code, &check.stderr));
        }
        let remote_sha = check.stdout.split_whitespace().next().unwrap_or("");
        if !remote_sha.is_empty() && remote_sha != exp {
            record_audit(workspace, "probe_write", host, path, "DRIFT_CONFLICT", "");
            return Err(AtlasError::new(
                ErrorCode::DriftConflict,
                format!("remote file changed out-of-band (expected {exp}, found {remote_sha})"),
            ));
        }
    }

    // Stage to a restricted temp file in the SAME directory and preserve mode/owner when replacing (SEC-004).
    let stage_cmd = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "dir=$(dirname -- \"$1\"); umask 077; t=$(mktemp \"$dir/.ssh-atlas-stage.XXXXXX\"); cat > \"$t\" || { rm -f -- \"$t\"; exit 1; }; if [ -e \"$1\" ]; then chmod --reference=\"$1\" \"$t\" 2>/dev/null || { m=$(stat -c '%a' \"$1\" 2>/dev/null || stat -f '%Lp' \"$1\" 2>/dev/null); [ -n \"$m\" ] && chmod \"$m\" \"$t\" 2>/dev/null; } || true; chown --reference=\"$1\" \"$t\" 2>/dev/null || true; fi; printf '%s' \"$t\"".to_string(),
        "_".to_string(),
        path.clone(),
    ];
    let stage_res = run_openssh_command_with_stdin(host, &stage_cmd, &payload)?;
    if stage_res.exit_code != 0 {
        return Err(format_failure(stage_res.exit_code, &stage_res.stderr));
    }
    let staged = stage_res.stdout.trim().to_string();

    // Run auto-detected preflight validator before atomic swap (REQ-006).
    if let Some(validator) = detect_validator(path) {
        let val_cmd = validator.argv(&staged);
        let val_res = run_openssh_command(host, &val_cmd)?;
        if val_res.exit_code != 0 {
            let rm_cmd = vec!["rm".to_string(), "-f".to_string(), "--".to_string(), staged];
            let _ = run_openssh_command(host, &rm_cmd);
            let (clean, _) = redact_secrets(&val_res.stderr);
            record_audit(workspace, "probe_write", host, path, "PREFLIGHT_FAILED", "");
            return Err(AtlasError::new(
                ErrorCode::PreflightFailed,
                format!("preflight failed (live file untouched): {}", clean.trim()),
            ));
        }
    }

    let swap_cmd = if use_sudo {
        vec![
            "sudo".to_string(),
            "-n".to_string(),
            "mv".to_string(),
            "-f".to_string(),
            "--".to_string(),
            staged.clone(),
            path.clone(),
        ]
    } else {
        vec![
            "mv".to_string(),
            "-f".to_string(),
            "--".to_string(),
            staged.clone(),
            path.clone(),
        ]
    };
    let swap_res = run_openssh_command(host, &swap_cmd)?;
    if swap_res.exit_code != 0 {
        let rm_cmd = vec!["rm".to_string(), "-f".to_string(), "--".to_string(), staged];
        let _ = run_openssh_command(host, &rm_cmd);
        return Err(format_failure(swap_res.exit_code, &swap_res.stderr));
    }
    record_audit(workspace, "probe_write", host, path, "ok", &new_sha);
    println!("SAVED {path} sha256={new_sha}");
    Ok(())
}

fn handle_transfer(
    host: &str,
    rest: &[String],
    workspace: &Path,
    upload: bool,
) -> Result<(), AtlasError> {
    let (arg_a, arg_b) = (rest.get(2), rest.get(3));
    let (Some(a), Some(b)) = (arg_a, arg_b) else {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            if upload {
                "usage: ssh-atlas probe upload <host> <local_path> <remote_path>"
            } else {
                "usage: ssh-atlas probe download <host> <remote_path> <local_path>"
            },
        ));
    };
    let (local_path, remote_path) = if upload { (a, b) } else { (b, a) };
    if let Some(policy) = load_policy_strict(workspace)? {
        let decision = if upload {
            policy.evaluate_write(host, remote_path)
        } else {
            policy.evaluate_read(host, remote_path)
        };
        if let ContractDecision::Deny { reason } = decision {
            return Err(AtlasError::new(ErrorCode::ContractViolation, reason));
        }
    }
    let res = run_scp_transfer(host, local_path, remote_path, upload)?;
    if res.exit_code != 0 {
        return Err(format_failure(res.exit_code, &res.stderr));
    }
    record_audit(
        workspace,
        if upload {
            "probe_upload"
        } else {
            "probe_download"
        },
        host,
        remote_path,
        "ok",
        "",
    );
    println!(
        "{} {host}:{remote_path} <-> {local_path}",
        if upload { "UPLOADED" } else { "DOWNLOADED" }
    );
    Ok(())
}

/// Dispatches `ssh-atlas probe <subcommand> ...`.
///
/// # Errors
/// Returns [`AtlasError`] on invalid input, contract denial, preflight error, or SSH failure.
#[allow(clippy::too_many_lines)]
pub fn cmd_probe(rest: &[String], workspace: &Path) -> Result<(), AtlasError> {
    let sub = rest.first().map_or("", String::as_str);
    let host = rest.get(1).ok_or_else(|| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            "usage: ssh-atlas probe <detect|fs|read|write|upload|download|units|journal|containers|ports> <host> [args]",
        )
    })?;
    validate_host_alias(host)?;

    match sub {
        "detect" => handle_detect(host),
        "write" => handle_write(host, rest, workspace),
        "upload" => handle_transfer(host, rest, workspace, true),
        "download" => handle_transfer(host, rest, workspace, false),
        "fs" => {
            let path = rest.get(2).map_or("/", String::as_str);
            let cmd = vec![
                "ls".to_string(),
                "-1ap".to_string(),
                "--".to_string(),
                path.to_string(),
            ];
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            for entry in res.stdout.lines() {
                if entry != "./" && entry != "../" && !entry.is_empty() {
                    println!("{entry}");
                }
            }
            Ok(())
        }
        "read" | "read-raw" => {
            let raw_mode = sub == "read-raw";
            let path = rest
                .get(2)
                .ok_or_else(|| AtlasError::new(ErrorCode::InvalidInput, "missing <remote_path>"))?;
            if let Some(policy) = load_policy_strict(workspace)? {
                if let ContractDecision::Deny { reason } = policy.evaluate_read(host, path) {
                    return Err(AtlasError::new(ErrorCode::ContractViolation, reason));
                }
            }
            if raw_mode {
                let sz_cmd = vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "wc -c < \"$1\"".to_string(),
                    "_".to_string(),
                    path.clone(),
                ];
                let sz_res = run_openssh_command(host, &sz_cmd)?;
                if sz_res.exit_code != 0 {
                    return Err(format_failure(sz_res.exit_code, &sz_res.stderr));
                }
                let size_bytes: usize = sz_res.stdout.trim().parse().unwrap_or(usize::MAX);
                if size_bytes > ssh_atlas_transport::runner::MAX_OUTPUT_BYTES {
                    return Err(AtlasError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "file is {size_bytes} bytes (safe inline edit cap is {} bytes); use Download instead to avoid truncation",
                            ssh_atlas_transport::runner::MAX_OUTPUT_BYTES
                        ),
                    ));
                }
                let cmd = vec!["cat".to_string(), "--".to_string(), path.clone()];
                let res = run_openssh_command(host, &cmd)?;
                if res.exit_code != 0 {
                    return Err(format_failure(res.exit_code, &res.stderr));
                }
                if res.truncated {
                    return Err(AtlasError::new(
                        ErrorCode::InvalidInput,
                        "remote read truncated; refusing unsafe edit open",
                    ));
                }
                print!("{}", res.stdout);
                return Ok(());
            }
            let cmd = vec![
                "head".to_string(),
                "-c".to_string(),
                "65536".to_string(),
                "--".to_string(),
                path.clone(),
            ];
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            let (redacted, _) = redact_secrets(&res.stdout);
            print!("{redacted}");
            Ok(())
        }
        "units" => {
            let os = detect_os_quick(host);
            let cmd = build_units_argv(os);
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            if matches!(os, RemoteOs::LinuxSystemd | RemoteOs::Unknown) {
                for unit in parse_systemd_units(&res.stdout) {
                    println!(
                        "{}\t{}\t{}\t{}",
                        unit.name, unit.active_state, unit.sub_state, unit.description
                    );
                }
            } else {
                print!("{}", res.stdout);
            }
            Ok(())
        }
        "journal" => {
            let unit = rest
                .get(2)
                .map(String::as_str)
                .filter(|u| !u.is_empty() && *u != "-");
            let lines: u32 = rest.get(3).and_then(|s| s.parse().ok()).unwrap_or(100);
            let cmd = build_journal_tail_argv(unit, lines)?;
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            let (redacted, _) = redact_secrets(&res.stdout);
            print!("{redacted}");
            Ok(())
        }
        "containers" => {
            let rt = match rest.get(2).map(String::as_str) {
                Some("podman") => ContainerRuntime::Podman,
                _ => ContainerRuntime::Docker,
            };
            let cmd = build_container_list_argv(rt);
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            print!("{}", res.stdout);
            Ok(())
        }
        "ports" => {
            let os = detect_os_quick(host);
            let cmd = build_ports_argv(os);
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            if matches!(os, RemoteOs::LinuxSystemd | RemoteOs::Unknown) {
                for sock in parse_ss_listening(&res.stdout) {
                    println!("{}\t{}\t{}", sock.proto, sock.local_addr, sock.process);
                }
            } else {
                print!("{}", res.stdout);
            }
            Ok(())
        }
        other => Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("unknown probe subcommand '{other}'"),
        )),
    }
}
