//! Live agentless remote X-Ray probe, safe atomic write, rollback, and SCP transfer commands
//! (`REQ-002`, `REQ-005..REQ-008`, `SEC-003..SEC-005`, `SEC-007`).

use ssh_atlas_audit::persist::append_entry_to_file;
use ssh_atlas_audit::sha256_hex;
use ssh_atlas_contract::{ContractDecision, load_policy_with_extends};
use ssh_atlas_core::{
    ApprovalMode, AtlasError, EnvTier, ErrorCode, unix_now_secs, utc_now_iso8601,
    validate_sha256_hex,
};
use ssh_atlas_preflight::{DeadManSwitch, detect_validator, is_lockout_sensitive_path};
use ssh_atlas_probe::devmode::{
    DevModeBackend, build_devmode_secret_payload, build_devmode_start_argv,
    build_devmode_status_argv, build_devmode_stop_argv, build_devmode_uninstall_argv,
    build_devmode_write_secret_argv, evaluate_vitals_for_devmode, validate_devmode_port,
};
use ssh_atlas_probe::os_detect::{
    RemoteOs, build_os_detect_argv, build_ports_argv, build_units_argv, classify_remote_os,
};
use ssh_atlas_probe::{
    ContainerRuntime, build_container_list_argv, build_dead_man_arm_argv,
    build_fs_list_detailed_argv, build_git_commit_argv, build_git_diff_argv,
    build_git_diff_staged_argv, build_git_discard_argv, build_git_log_argv, build_git_pull_argv,
    build_git_push_argv, build_git_show_argv, build_git_stage_argv, build_git_status_argv,
    build_git_unstage_argv, build_host_vitals_argv, build_journal_tail_filtered_argv,
    build_net_inspect_argv, build_snap_services_argv, build_timers_argv, build_unit_show_argv,
    parse_ss_listening, parse_systemd_units,
};
use ssh_atlas_redact::redact_secrets;
use ssh_atlas_snapshot::{load_persisted_snapshot, persist_snapshot};
use ssh_atlas_transport::runner::{
    MAX_RAW_EDIT_BYTES, run_openssh_command, run_openssh_command_raw,
    run_openssh_command_with_stdin, run_scp_transfer, validate_host_alias,
};
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

/// Loads `.ssh-atlas/policy.yaml` (resolving `extends`) fail-closed:
/// returns `Ok(None)` only when absent, and `Err(CONTRACT_VIOLATION)` when invalid (`TC-08`).
pub(crate) fn load_policy_strict(
    workspace: &Path,
) -> Result<Option<ssh_atlas_contract::ContractPolicy>, AtlasError> {
    let path = workspace.join(".ssh-atlas").join("policy.yaml");
    if !path.exists() {
        return Ok(None);
    }
    load_policy_with_extends(&path).map(Some)
}

fn format_failure(exit_code: i32, stderr: &str) -> AtlasError {
    let (clean, _) = redact_secrets(stderr.trim());
    AtlasError::new(
        ErrorCode::TransportUnavailable,
        format!("remote ssh exit {exit_code}: {clean}"),
    )
}

fn state_dir(workspace: &Path) -> std::path::PathBuf {
    workspace.join(".ssh-atlas").join(".state")
}

fn record_audit(
    workspace: &Path,
    tool: &str,
    host: &str,
    target: &str,
    outcome: &str,
    pre: &str,
    post: &str,
) {
    let audit_path = state_dir(workspace).join("audit.jsonl");
    let (safe_target, _) = redact_secrets(target);
    if let Err(err) = append_entry_to_file(
        &audit_path,
        &utc_now_iso8601(),
        "cli",
        "human_cli",
        tool,
        host,
        &safe_target,
        outcome,
        pre,
        post,
    ) {
        eprintln!("warning: failed to persist audit entry: {err}");
    }
}

fn os_cache_file(workspace: &Path, host: &str) -> std::path::PathBuf {
    let safe: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    state_dir(workspace).join("os_cache").join(safe)
}

fn parse_cached_os(label: &str) -> Option<RemoteOs> {
    match label.trim() {
        "Linux (systemd)" => Some(RemoteOs::LinuxSystemd),
        "Linux (OpenRC / Alpine)" => Some(RemoteOs::LinuxOpenRc),
        "Linux (minimal / BusyBox)" => Some(RemoteOs::LinuxMinimal),
        "macOS (launchd)" => Some(RemoteOs::MacOs),
        "BSD" => Some(RemoteOs::Bsd),
        "Windows (OpenSSH)" => Some(RemoteOs::Windows),
        _ => None,
    }
}

fn detect_os_cached(workspace: &Path, host: &str) -> RemoteOs {
    let cache = os_cache_file(workspace, host);
    if let Ok(raw) = fs::read_to_string(&cache) {
        if let Some(os) = parse_cached_os(&raw) {
            return os;
        }
    }
    let cmd = build_os_detect_argv();
    let detected = run_openssh_command(host, &cmd)
        .ok()
        .filter(|r| r.exit_code == 0)
        .map_or(RemoteOs::LinuxSystemd, |r| classify_remote_os(&r.stdout));
    if let Some(parent) = cache.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&cache, detected.label());
    detected
}

fn handle_detect(workspace: &Path, host: &str) -> Result<(), AtlasError> {
    let remote_cmd = build_os_detect_argv();
    let res = run_openssh_command(host, &remote_cmd)?;
    if res.exit_code != 0 {
        return Err(format_failure(res.exit_code, &res.stderr));
    }
    let os = classify_remote_os(&res.stdout);
    let cache = os_cache_file(workspace, host);
    if let Some(parent) = cache.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&cache, os.label());
    println!("{}", os.label());
    Ok(())
}

/// Core atomic remote write pipeline reused by CLI `probe write`, `probe rollback`, and MCP.
///
/// # Errors
/// Returns [`AtlasError`] on contract denial, missing approval, drift conflict,
/// preflight failure, or SSH transport error.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(crate) fn perform_atomic_write(
    workspace: &Path,
    host: &str,
    path: &str,
    payload: &[u8],
    use_sudo: bool,
    expected_sha: Option<&str>,
    approve_prod: bool,
    caller: &str,
) -> Result<(String, String, Option<String>), AtlasError> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("remote path must be absolute POSIX path (got '{path}')"),
        ));
    }
    if let Some(exp) = expected_sha {
        validate_sha256_hex(exp)?;
    }

    let mut dms_sec = 0u32;
    if let Some(policy) = load_policy_strict(workspace)? {
        match policy.evaluate_write(host, path) {
            ContractDecision::Deny { reason } => {
                record_audit(workspace, caller, host, path, "CONTRACT_VIOLATION", "", "");
                return Err(AtlasError::new(ErrorCode::ContractViolation, reason));
            }
            ContractDecision::RequireGate {
                approval,
                dead_man_switch_sec,
                ..
            } => {
                dms_sec = dead_man_switch_sec;
                if matches!(approval, ApprovalMode::Approve | ApprovalMode::LookOnly)
                    && !approve_prod
                {
                    record_audit(workspace, caller, host, path, "APPROVAL_DENIED", "", "");
                    return Err(AtlasError::new(
                        ErrorCode::ApprovalDenied,
                        format!(
                            "write to '{host}:{path}' requires explicit approval ({approval:?}); pass --approve-prod or use MCP HITL ticket"
                        ),
                    ));
                }
            }
            ContractDecision::Allow { .. } => {}
        }
    }

    let new_sha = sha256_hex(payload);

    // Fetch existing remote bytes (bounded) for drift lock + local content-addressed backup snapshot.
    let mut pre_sha = String::new();
    let mut snapshot_id: Option<String> = None;
    let existing_cmd = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "if [ -f \"$1\" ]; then cat -- \"$1\"; fi".to_string(),
        "_".to_string(),
        path.to_string(),
    ];
    let existing_res = run_openssh_command_raw(host, &existing_cmd, MAX_RAW_EDIT_BYTES)?;
    if existing_res.exit_code == 0 && !existing_res.truncated {
        let remote_exists_cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "test -f \"$1\"".to_string(),
            "_".to_string(),
            path.to_string(),
        ];
        if !existing_res.stdout.is_empty()
            || run_openssh_command(host, &remote_exists_cmd).is_ok_and(|r| r.exit_code == 0)
        {
            pre_sha = sha256_hex(&existing_res.stdout);
            if let Some(exp) = expected_sha {
                let norm_exp = exp.strip_prefix("sha256:").unwrap_or(exp);
                if !pre_sha.eq_ignore_ascii_case(norm_exp) {
                    record_audit(
                        workspace,
                        caller,
                        host,
                        path,
                        "DRIFT_CONFLICT",
                        &pre_sha,
                        "",
                    );
                    return Err(AtlasError::new(
                        ErrorCode::DriftConflict,
                        format!(
                            "remote file changed out-of-band (expected {norm_exp}, found {pre_sha})"
                        ),
                    ));
                }
            }
            if let Ok(rec) = persist_snapshot(
                &state_dir(workspace),
                host,
                path,
                &existing_res.stdout,
                &utc_now_iso8601(),
            ) {
                snapshot_id = Some(rec.snapshot_id);
            }
        }
    } else if let Some(exp) = expected_sha {
        // Fallback checksum probe when file exceeds inline snapshot cap.
        let sha_cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "if [ -f \"$1\" ]; then (command -v sha256sum >/dev/null 2>&1 && sha256sum -- \"$1\" || shasum -a 256 -- \"$1\"); fi".to_string(),
            "_".to_string(),
            path.to_string(),
        ];
        let check = run_openssh_command(host, &sha_cmd)?;
        if check.exit_code != 0 {
            return Err(format_failure(check.exit_code, &check.stderr));
        }
        let remote_sha = check.stdout.split_whitespace().next().unwrap_or("");
        let norm_exp = exp.strip_prefix("sha256:").unwrap_or(exp);
        if !remote_sha.is_empty() && !remote_sha.eq_ignore_ascii_case(norm_exp) {
            record_audit(
                workspace,
                caller,
                host,
                path,
                "DRIFT_CONFLICT",
                remote_sha,
                "",
            );
            return Err(AtlasError::new(
                ErrorCode::DriftConflict,
                format!(
                    "remote file changed out-of-band (expected {norm_exp}, found {remote_sha})"
                ),
            ));
        }
        pre_sha = remote_sha.to_string();
    }

    // Stage in the SAME directory (using sudo -n when requested) preserving mode, owner & SELinux context (SEC-004).
    let stage_script = "dir=$(dirname -- \"$1\"); umask 077; t=$(mktemp \"$dir/.ssh-atlas-stage.XXXXXX\"); cat > \"$t\" || { rm -f -- \"$t\"; exit 1; }; if [ -e \"$1\" ]; then chmod --reference=\"$1\" \"$t\" 2>/dev/null || { m=$(stat -c '%a' \"$1\" 2>/dev/null || stat -f '%Lp' \"$1\" 2>/dev/null); [ -n \"$m\" ] && chmod \"$m\" \"$t\" 2>/dev/null; } || true; chown --reference=\"$1\" \"$t\" 2>/dev/null || true; (command -v chcon >/dev/null 2>&1 && chcon --reference=\"$1\" \"$t\" 2>/dev/null) || true; fi; printf '%s' \"$t\"";
    let stage_cmd = if use_sudo {
        vec![
            "sudo".to_string(),
            "-n".to_string(),
            "/bin/sh".to_string(),
            "-c".to_string(),
            stage_script.to_string(),
            "_".to_string(),
            path.to_string(),
        ]
    } else {
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            stage_script.to_string(),
            "_".to_string(),
            path.to_string(),
        ]
    };
    let stage_res = run_openssh_command_with_stdin(host, &stage_cmd, payload)?;
    if stage_res.exit_code != 0 {
        return Err(format_failure(stage_res.exit_code, &stage_res.stderr));
    }
    let staged = stage_res.stdout.trim().to_string();
    if staged.is_empty() {
        return Err(AtlasError::new(
            ErrorCode::TransportUnavailable,
            "staging returned empty temp path",
        ));
    }

    // Run auto-detected preflight validator before atomic swap (REQ-006).
    if let Some(validator) = detect_validator(path) {
        let mut val_cmd = validator.argv(&staged);
        if use_sudo {
            val_cmd.insert(0, "-n".to_string());
            val_cmd.insert(0, "sudo".to_string());
        }
        let val_res = run_openssh_command(host, &val_cmd)?;
        if val_res.exit_code != 0 {
            let rm_cmd = if use_sudo {
                vec![
                    "sudo".to_string(),
                    "-n".to_string(),
                    "rm".to_string(),
                    "-f".to_string(),
                    "--".to_string(),
                    staged,
                ]
            } else {
                vec!["rm".to_string(), "-f".to_string(), "--".to_string(), staged]
            };
            let _ = run_openssh_command(host, &rm_cmd);
            let (clean, _) = redact_secrets(&val_res.stderr);
            record_audit(
                workspace,
                caller,
                host,
                path,
                "PREFLIGHT_FAILED",
                &pre_sha,
                "",
            );
            return Err(AtlasError::new(
                ErrorCode::PreflightFailed,
                format!("preflight failed (live file untouched): {}", clean.trim()),
            ));
        }
    }

    // Arm remote dead-man's switch for lockout-sensitive configs (sshd_config, sudoers, nftables, ufw).
    let mut armed_marker: Option<String> = None;
    let mut armed_backup: Option<String> = None;
    let mut switch = if is_lockout_sensitive_path(path) && dms_sec >= 15 {
        let backup_tmp = format!("{path}.ssh-atlas-bak");
        let marker_tmp = format!("{path}.ssh-atlas-armed");
        let cp_cmd = if use_sudo {
            vec![
                "sudo".to_string(),
                "-n".to_string(),
                "/bin/sh".to_string(),
                "-c".to_string(),
                "if [ -f \"$1\" ]; then cp -pf -- \"$1\" \"$2\"; touch -- \"$3\"; fi".to_string(),
                "_".to_string(),
                path.to_string(),
                backup_tmp.clone(),
                marker_tmp.clone(),
            ]
        } else {
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "if [ -f \"$1\" ]; then cp -pf -- \"$1\" \"$2\"; touch -- \"$3\"; fi".to_string(),
                "_".to_string(),
                path.to_string(),
                backup_tmp.clone(),
                marker_tmp.clone(),
            ]
        };
        if run_openssh_command(host, &cp_cmd).is_ok_and(|r| r.exit_code == 0) {
            let mut arm_argv = build_dead_man_arm_argv();
            arm_argv.push(path.to_string());
            arm_argv.push(backup_tmp.clone());
            arm_argv.push(dms_sec.to_string());
            arm_argv.push(marker_tmp.clone());
            if use_sudo {
                arm_argv.insert(0, "-n".to_string());
                arm_argv.insert(0, "sudo".to_string());
            }
            if run_openssh_command(host, &arm_argv).is_ok_and(|r| r.exit_code == 0) {
                armed_marker = Some(marker_tmp);
                armed_backup = Some(backup_tmp);
            } else {
                let cleanup = if use_sudo {
                    vec![
                        "sudo".to_string(),
                        "-n".to_string(),
                        "rm".to_string(),
                        "-f".to_string(),
                        "--".to_string(),
                        marker_tmp,
                        backup_tmp,
                    ]
                } else {
                    vec![
                        "rm".to_string(),
                        "-f".to_string(),
                        "--".to_string(),
                        marker_tmp,
                        backup_tmp,
                    ]
                };
                let _ = run_openssh_command(host, &cleanup);
            }
        }
        DeadManSwitch::arm(
            host,
            snapshot_id.as_deref().unwrap_or("none"),
            unix_now_secs(),
            u64::from(dms_sec),
        )
        .ok()
    } else {
        None
    };

    let swap_cmd = if use_sudo {
        vec![
            "sudo".to_string(),
            "-n".to_string(),
            "mv".to_string(),
            "-f".to_string(),
            "--".to_string(),
            staged.clone(),
            path.to_string(),
        ]
    } else {
        vec![
            "mv".to_string(),
            "-f".to_string(),
            "--".to_string(),
            staged.clone(),
            path.to_string(),
        ]
    };
    let swap_res = run_openssh_command(host, &swap_cmd)?;
    if swap_res.exit_code != 0 {
        let rm_cmd = if use_sudo {
            vec![
                "sudo".to_string(),
                "-n".to_string(),
                "rm".to_string(),
                "-f".to_string(),
                "--".to_string(),
                staged,
            ]
        } else {
            vec!["rm".to_string(), "-f".to_string(), "--".to_string(), staged]
        };
        let _ = run_openssh_command(host, &rm_cmd);
        return Err(format_failure(swap_res.exit_code, &swap_res.stderr));
    }

    // Disarm dead-man's switch only after a FRESH SSH probe succeeds (REQ-006).
    if let (Some(sw), Some(marker), Some(backup)) = (switch.as_mut(), armed_marker, armed_backup) {
        let probe_ok =
            run_openssh_command(host, &["true".to_string()]).is_ok_and(|r| r.exit_code == 0);
        let state = sw.resolve(unix_now_secs(), probe_ok);
        if state == ssh_atlas_preflight::SwitchState::Committed {
            let disarm = if use_sudo {
                vec![
                    "sudo".to_string(),
                    "-n".to_string(),
                    "rm".to_string(),
                    "-f".to_string(),
                    "--".to_string(),
                    marker,
                    backup,
                ]
            } else {
                vec![
                    "rm".to_string(),
                    "-f".to_string(),
                    "--".to_string(),
                    marker,
                    backup,
                ]
            };
            let _ = run_openssh_command(host, &disarm);
        } else {
            record_audit(
                workspace,
                caller,
                host,
                path,
                "DEAD_MAN_REVERT_PENDING",
                &pre_sha,
                &new_sha,
            );
            return Err(AtlasError::new(
                ErrorCode::TransportUnavailable,
                format!(
                    "fresh SSH probe failed after lockout-sensitive edit; dead-man's switch left armed ({dms_sec}s)"
                ),
            ));
        }
    }

    record_audit(workspace, caller, host, path, "ok", &pre_sha, &new_sha);
    Ok((pre_sha, new_sha, snapshot_id))
}

fn handle_write(host: &str, rest: &[String], workspace: &Path) -> Result<(), AtlasError> {
    let path = rest.get(2).ok_or_else(|| {
        AtlasError::new(ErrorCode::InvalidInput, "missing <remote_path> for write")
    })?;
    let mut use_sudo = false;
    let mut approve_prod = false;
    let mut expected_sha: Option<String> = None;
    let mut i = 3usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--sudo" => {
                use_sudo = true;
                i += 1;
            }
            "--approve-prod" => {
                approve_prod = true;
                i += 1;
            }
            "--expected-sha256" => {
                let val = rest.get(i + 1).ok_or_else(|| {
                    AtlasError::new(
                        ErrorCode::InvalidInput,
                        "missing digest value after --expected-sha256",
                    )
                })?;
                validate_sha256_hex(val)?;
                expected_sha = Some(val.clone());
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

    let mut payload = Vec::new();
    io::stdin().read_to_end(&mut payload).map_err(|err| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!("failed reading stdin: {err}"),
        )
    })?;
    let (_pre, new_sha, snap_id) = perform_atomic_write(
        workspace,
        host,
        path,
        &payload,
        use_sudo,
        expected_sha.as_deref(),
        approve_prod,
        "probe_write",
    )?;
    if let Some(sid) = snap_id {
        println!("SAVED {path} sha256={new_sha} snapshot_id={sid}");
    } else {
        println!("SAVED {path} sha256={new_sha}");
    }
    Ok(())
}

fn handle_rollback(host: &str, rest: &[String], workspace: &Path) -> Result<(), AtlasError> {
    let snapshot_id = rest.get(2).ok_or_else(|| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            "usage: ssh-atlas probe rollback <host> <snapshot_id> [--sudo] [--approve-prod]",
        )
    })?;
    let use_sudo = rest.iter().skip(3).any(|a| a == "--sudo");
    let approve_prod = rest.iter().skip(3).any(|a| a == "--approve-prod");
    let (rec, bytes) = load_persisted_snapshot(&state_dir(workspace), snapshot_id)?;
    if rec.host != host {
        return Err(AtlasError::new(
            ErrorCode::ContractViolation,
            format!(
                "snapshot '{snapshot_id}' belongs to host '{}', not '{host}'",
                rec.host
            ),
        ));
    }
    let (_pre, new_sha, _) = perform_atomic_write(
        workspace,
        host,
        &rec.remote_path,
        &bytes,
        use_sudo,
        None,
        approve_prod,
        "probe_rollback",
    )?;
    println!(
        "ROLLED_BACK {} to {snapshot_id} sha256={new_sha}",
        rec.remote_path
    );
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
                "usage: ssh-atlas probe upload <host> <local_path> <remote_path> [--approve-prod]"
            } else {
                "usage: ssh-atlas probe download <host> <remote_path> <local_path>"
            },
        ));
    };
    let approve_prod = rest.iter().skip(4).any(|x| x == "--approve-prod");
    let (local_path, remote_path) = if upload { (a, b) } else { (b, a) };
    if upload && !Path::new(local_path).exists() {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("local upload file '{local_path}' not found"),
        ));
    }
    if let Some(policy) = load_policy_strict(workspace)? {
        let decision = if upload {
            policy.evaluate_write(host, remote_path)
        } else {
            policy.evaluate_read(host, remote_path)
        };
        match decision {
            ContractDecision::Deny { reason } => {
                return Err(AtlasError::new(ErrorCode::ContractViolation, reason));
            }
            ContractDecision::RequireGate { approval, .. }
                if upload
                    && matches!(approval, ApprovalMode::Approve | ApprovalMode::LookOnly)
                    && !approve_prod =>
            {
                return Err(AtlasError::new(
                    ErrorCode::ApprovalDenied,
                    format!(
                        "upload to '{host}:{remote_path}' requires approval ({approval:?}); pass --approve-prod"
                    ),
                ));
            }
            _ => {}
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
        "",
    );
    println!(
        "{} {host}:{remote_path} <-> {local_path}",
        if upload { "UPLOADED" } else { "DOWNLOADED" }
    );
    Ok(())
}

fn classify_host_fallback(host: &str) -> EnvTier {
    let low = host.to_ascii_lowercase();
    if low.starts_with("dev") || low.contains("-dev") || low.contains("local") {
        EnvTier::Dev
    } else if low.starts_with("stag") || low.contains("-stag") {
        EnvTier::Staging
    } else {
        EnvTier::Prod
    }
}

fn check_git_read_policy(
    policy_opt: Option<&ssh_atlas_contract::ContractPolicy>,
    host: &str,
    repo: &str,
    rel_file: Option<&str>,
) -> Result<(), AtlasError> {
    if let Some(policy) = policy_opt {
        let target = match rel_file {
            Some(rf) => format!("{}/{}", repo.trim_end_matches('/'), rf),
            None => repo.to_string(),
        };
        if let ContractDecision::Deny { reason } = policy.evaluate_read(host, &target) {
            return Err(AtlasError::new(ErrorCode::ContractViolation, reason));
        }
    }
    Ok(())
}

fn check_mutation_policy(
    workspace: &Path,
    policy_opt: Option<&ssh_atlas_contract::ContractPolicy>,
    host: &str,
    target: &str,
    approve_prod: bool,
    caller: &str,
    check_read_block: bool,
) -> Result<(), AtlasError> {
    let Some(policy) = policy_opt else {
        return Ok(());
    };
    if check_read_block {
        if let ContractDecision::Deny { reason } = policy.evaluate_read(host, target) {
            record_audit(
                workspace,
                caller,
                host,
                target,
                "CONTRACT_VIOLATION",
                "",
                "",
            );
            return Err(AtlasError::new(ErrorCode::ContractViolation, reason));
        }
    }
    match policy.evaluate_write(host, target) {
        ContractDecision::Deny { reason } => {
            record_audit(
                workspace,
                caller,
                host,
                target,
                "CONTRACT_VIOLATION",
                "",
                "",
            );
            Err(AtlasError::new(ErrorCode::ContractViolation, reason))
        }
        ContractDecision::RequireGate { approval, .. }
            if matches!(approval, ApprovalMode::Approve | ApprovalMode::LookOnly)
                && !approve_prod =>
        {
            record_audit(workspace, caller, host, target, "APPROVAL_DENIED", "", "");
            Err(AtlasError::new(
                ErrorCode::ApprovalDenied,
                format!(
                    "{caller} on '{host}:{target}' requires explicit approval ({approval:?}); pass --approve-prod"
                ),
            ))
        }
        _ => Ok(()),
    }
}

fn check_host_gate(
    workspace: &Path,
    policy_opt: Option<&ssh_atlas_contract::ContractPolicy>,
    host: &str,
    target: &str,
    approve_prod: bool,
    caller: &str,
) -> Result<(), AtlasError> {
    if let Some(policy) = policy_opt {
        let (env, _) = policy.classify_host(host);
        let approval = env.default_approval_mode();
        if matches!(approval, ApprovalMode::Approve | ApprovalMode::LookOnly) && !approve_prod {
            record_audit(workspace, caller, host, target, "APPROVAL_DENIED", "", "");
            return Err(AtlasError::new(
                ErrorCode::ApprovalDenied,
                format!(
                    "{caller} on '{host}' ({env:?}) requires explicit approval; pass --approve-prod"
                ),
            ));
        }
    }
    Ok(())
}

fn handle_git_file_op(
    workspace: &Path,
    policy_opt: Option<&ssh_atlas_contract::ContractPolicy>,
    host: &str,
    rest: &[String],
    op: &str,
) -> Result<(), AtlasError> {
    let (Some(repo), Some(rel)) = (rest.get(2), rest.get(3)) else {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("usage: ssh-atlas probe {op} <host> <repo_path> <rel_file> [--approve-prod]"),
        ));
    };
    let approve_prod = rest.iter().skip(4).any(|a| a == "--approve-prod");
    let joined = format!("{}/{}", repo.trim_end_matches('/'), rel);
    let caller = match op {
        "git-stage" => "probe_git_stage",
        "git-unstage" => "probe_git_unstage",
        _ => "probe_git_discard",
    };
    check_mutation_policy(
        workspace,
        policy_opt,
        host,
        &joined,
        approve_prod,
        caller,
        op == "git-stage",
    )?;
    let cmd = match op {
        "git-stage" => build_git_stage_argv(repo, rel)?,
        "git-unstage" => build_git_unstage_argv(repo, rel)?,
        _ => build_git_discard_argv(repo, rel)?,
    };
    let res = run_openssh_command(host, &cmd)?;
    if res.exit_code != 0 {
        return Err(format_failure(res.exit_code, &res.stderr));
    }
    record_audit(workspace, caller, host, &joined, "ok", "", "");
    let (clean, _) = redact_secrets(&res.stdout);
    if clean.trim().is_empty() {
        println!("OK {op} {rel}");
    } else {
        print!("{clean}");
    }
    Ok(())
}

fn handle_git_commit(
    workspace: &Path,
    policy_opt: Option<&ssh_atlas_contract::ContractPolicy>,
    host: &str,
    rest: &[String],
) -> Result<(), AtlasError> {
    let repo = rest.get(2).ok_or_else(|| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            "usage: ssh-atlas probe git-commit <host> <repo_path> [--approve-prod] (message on stdin)",
        )
    })?;
    let approve_prod = rest.iter().skip(3).any(|a| a == "--approve-prod");
    check_host_gate(
        workspace,
        policy_opt,
        host,
        repo,
        approve_prod,
        "probe_git_commit",
    )?;

    let mut msg_bytes = Vec::new();
    io::stdin()
        .take(65_537)
        .read_to_end(&mut msg_bytes)
        .map_err(|err| {
            AtlasError::new(
                ErrorCode::InvalidInput,
                format!("failed reading commit message from stdin: {err}"),
            )
        })?;
    if msg_bytes.len() > 65_536 {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "commit message exceeds 64 KiB limit",
        ));
    }
    let msg_text = String::from_utf8(msg_bytes).map_err(|_| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            "commit message must be valid UTF-8",
        )
    })?;
    if msg_text.trim().is_empty() {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "commit message must not be empty",
        ));
    }
    let cmd = build_git_commit_argv(repo)?;
    let res = run_openssh_command_with_stdin(host, &cmd, msg_text.as_bytes())?;
    if res.exit_code != 0 {
        return Err(format_failure(res.exit_code, &res.stderr));
    }
    record_audit(workspace, "probe_git_commit", host, repo, "ok", "", "");
    let (clean, _) = redact_secrets(&res.stdout);
    print!("{clean}");
    Ok(())
}

fn verify_devmode_backend_ready(host: &str, backend: DevModeBackend) -> Result<(), AtlasError> {
    let status_res = run_openssh_command(host, &build_devmode_status_argv())?;
    if status_res.exit_code != 0 {
        return Err(format_failure(status_res.exit_code, &status_res.stderr));
    }
    let bin_key = match backend {
        DevModeBackend::CodeServer => "code_server_bin=",
        DevModeBackend::OpenVsCodeServer => "openvscode_bin=",
    };
    let mut running_pid = String::new();
    let mut bin_missing = true;
    for raw in status_res.stdout.lines() {
        let line = raw.trim();
        if let Some(val) = line.strip_prefix("running_pid=") {
            if val != "none" && !val.is_empty() {
                running_pid = val.to_string();
            }
        } else if let Some(val) = line.strip_prefix(bin_key) {
            bin_missing = val == "missing" || val.is_empty();
        }
    }
    if !running_pid.is_empty() {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!(
                "Dev Mode is already running on '{host}' (PID {running_pid}); stop it first before restarting or rotating its token"
            ),
        ));
    }
    if bin_missing {
        return Err(AtlasError::new(
            ErrorCode::CapabilityMissing,
            format!(
                "{} is not installed on '{host}' (expected in PATH or ~/.local/share/ssh-atlas/devmode/{}); zero remote files written",
                backend.as_str(),
                backend.as_str()
            ),
        ));
    }
    Ok(())
}

fn handle_devmode_start(
    workspace: &Path,
    policy_opt: Option<&ssh_atlas_contract::ContractPolicy>,
    host: &str,
    rest: &[String],
) -> Result<(), AtlasError> {
    let (Some(backend_raw), Some(port_raw), Some(remote_ws)) =
        (rest.get(2), rest.get(3), rest.get(4))
    else {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            "usage: ssh-atlas probe devmode-start <host> <code-server|openvscode-server> <port> <workspace> [--approve-prod] [--allow-low-ram] (token on stdin)",
        ));
    };
    let backend = DevModeBackend::parse(backend_raw)?;
    let port: u16 = port_raw.parse().map_err(|_| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!("invalid devmode port '{port_raw}'"),
        )
    })?;
    validate_devmode_port(port)?;
    let approve_prod = rest.iter().skip(5).any(|a| a == "--approve-prod");
    let allow_low_ram = rest.iter().skip(5).any(|a| a == "--allow-low-ram");

    check_host_gate(
        workspace,
        policy_opt,
        host,
        remote_ws,
        approve_prod,
        "probe_devmode_start",
    )?;

    // Mandatory pre-flight RAM/disk guard (hard block on Prod/unclassified hosts).
    let vitals_res = run_openssh_command(host, &build_host_vitals_argv())?;
    if vitals_res.exit_code != 0 {
        return Err(format_failure(vitals_res.exit_code, &vitals_res.stderr));
    }
    let check = evaluate_vitals_for_devmode(&vitals_res.stdout);
    let env_tier =
        policy_opt.map_or_else(|| classify_host_fallback(host), |p| p.classify_host(host).0);
    if !check.is_safe() {
        let joined = check.warnings.join("; ");
        if env_tier == EnvTier::Prod || !allow_low_ram {
            record_audit(
                workspace,
                "probe_devmode_start",
                host,
                remote_ws,
                "PREFLIGHT_FAILED",
                "",
                "",
            );
            return Err(AtlasError::new(
                ErrorCode::PreflightFailed,
                if env_tier == EnvTier::Prod {
                    format!("Dev Mode hard-blocked on {env_tier:?} host '{host}': {joined}")
                } else {
                    format!(
                        "Dev Mode blocked on '{host}': {joined} (pass --allow-low-ram on non-Prod hosts only to override)"
                    )
                },
            ));
        }
    }

    // Verify backend exists and is not already running BEFORE creating any 0600 secret file.
    verify_devmode_backend_ready(host, backend)?;

    let mut token_raw = String::new();
    io::stdin()
        .take(512)
        .read_to_string(&mut token_raw)
        .map_err(|err| {
            AtlasError::new(
                ErrorCode::InvalidInput,
                format!("failed reading devmode token from stdin: {err}"),
            )
        })?;
    let token = token_raw.trim_end_matches(['\r', '\n']);
    let secret_payload = build_devmode_secret_payload(backend, port, token)?;

    let secret_cmd = build_devmode_write_secret_argv(backend);
    let secret_res = run_openssh_command_with_stdin(host, &secret_cmd, secret_payload.as_bytes())?;
    if secret_res.exit_code != 0 {
        return Err(format_failure(secret_res.exit_code, &secret_res.stderr));
    }

    let start_cmd = build_devmode_start_argv(backend, port, remote_ws)?;
    let start_res = run_openssh_command(host, &start_cmd)?;
    if start_res.exit_code != 0 {
        return Err(format_failure(start_res.exit_code, &start_res.stderr));
    }
    record_audit(
        workspace,
        "probe_devmode_start",
        host,
        &format!("{}:{port}", backend.as_str()),
        "ok",
        "",
        "",
    );
    let (clean, _) = redact_secrets(&start_res.stdout);
    print!("{clean}");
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
            "usage: ssh-atlas probe <detect|fs|list-detailed|read|read-raw|write|rollback|upload|download|units|timers|unit-show|snap-services|vitals|net|git-status|git-log|git-diff|git-diff-staged|git-show|git-stage|git-unstage|git-discard|git-commit|git-push|git-pull|devmode-status|devmode-start|devmode-stop|devmode-uninstall|journal|containers|ports> <host> [args]",
        )
    })?;
    validate_host_alias(host)?;

    // Fail closed if workspace has a malformed .ssh-atlas/policy.yaml.
    let policy_opt = load_policy_strict(workspace)?;

    match sub {
        "detect" => handle_detect(workspace, host),
        "write" => handle_write(host, rest, workspace),
        "rollback" => handle_rollback(host, rest, workspace),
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
        "list-detailed" => {
            let path = rest.get(2).map_or("/", String::as_str);
            let cmd = build_fs_list_detailed_argv(path);
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            print!("{}", res.stdout);
            Ok(())
        }
        "read" | "read-raw" => {
            let raw_mode = sub == "read-raw";
            let path = rest
                .get(2)
                .ok_or_else(|| AtlasError::new(ErrorCode::InvalidInput, "missing <remote_path>"))?;
            if let Some(policy) = &policy_opt {
                if let ContractDecision::Deny { reason } = policy.evaluate_read(host, path) {
                    return Err(AtlasError::new(ErrorCode::ContractViolation, reason));
                }
            }
            if raw_mode {
                let cmd = vec!["cat".to_string(), "--".to_string(), path.clone()];
                let res = run_openssh_command_raw(host, &cmd, MAX_RAW_EDIT_BYTES)?;
                if res.exit_code != 0 {
                    return Err(format_failure(res.exit_code, &res.stderr));
                }
                if res.truncated {
                    return Err(AtlasError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "file exceeds safe inline edit cap ({MAX_RAW_EDIT_BYTES} bytes); use Download instead"
                        ),
                    ));
                }
                io::stdout()
                    .write_all(&res.stdout)
                    .and_then(|()| io::stdout().flush())
                    .map_err(|err| {
                        AtlasError::new(
                            ErrorCode::TransportUnavailable,
                            format!("stdout write error: {err}"),
                        )
                    })?;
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
            let os = detect_os_cached(workspace, host);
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
                .filter(|u| !u.is_empty() && *u != "-" && !u.starts_with("--"));
            let mut lines: u32 = 100;
            let mut kernel_only = false;
            let mut boot_offset: Option<i32> = None;
            let mut i = if unit.is_some() || rest.get(2).map(String::as_str) == Some("-") {
                3usize
            } else {
                2usize
            };
            if let Some(tok) = rest.get(i) {
                if let Ok(n) = tok.parse::<u32>() {
                    lines = n;
                    i += 1;
                }
            }
            while i < rest.len() {
                match rest[i].as_str() {
                    "--kernel" | "-k" => {
                        kernel_only = true;
                        i += 1;
                    }
                    "--boot" | "-b" => {
                        let raw = rest.get(i + 1).ok_or_else(|| {
                            AtlasError::new(
                                ErrorCode::InvalidInput,
                                "missing integer boot offset after --boot",
                            )
                        })?;
                        let parsed: i32 = raw.parse().map_err(|_| {
                            AtlasError::new(
                                ErrorCode::InvalidInput,
                                format!("invalid boot offset '{raw}'"),
                            )
                        })?;
                        boot_offset = Some(parsed);
                        i += 2;
                    }
                    other => {
                        return Err(AtlasError::new(
                            ErrorCode::InvalidInput,
                            format!("unknown journal flag '{other}'"),
                        ));
                    }
                }
            }
            let cmd = build_journal_tail_filtered_argv(unit, lines, kernel_only, boot_offset)?;
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            let (redacted, _) = redact_secrets(&res.stdout);
            print!("{redacted}");
            Ok(())
        }
        "timers" => {
            let cmd = build_timers_argv();
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            print!("{}", res.stdout);
            Ok(())
        }
        "unit-show" => {
            let unit = rest.get(2).ok_or_else(|| {
                AtlasError::new(
                    ErrorCode::InvalidInput,
                    "usage: ssh-atlas probe unit-show <host> <unit>",
                )
            })?;
            let cmd = build_unit_show_argv(unit)?;
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            print!("{}", res.stdout);
            Ok(())
        }
        "snap-services" => {
            let cmd = build_snap_services_argv();
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            print!("{}", res.stdout);
            Ok(())
        }
        "vitals" => {
            let cmd = build_host_vitals_argv();
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            let (redacted, _) = redact_secrets(&res.stdout);
            print!("{redacted}");
            Ok(())
        }
        "net" => {
            let cmd = build_net_inspect_argv();
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            let (redacted, _) = redact_secrets(&res.stdout);
            print!("{redacted}");
            Ok(())
        }
        "git-status" => {
            let repo = rest.get(2).ok_or_else(|| {
                AtlasError::new(
                    ErrorCode::InvalidInput,
                    "usage: ssh-atlas probe git-status <host> <repo_path>",
                )
            })?;
            check_git_read_policy(policy_opt.as_ref(), host, repo, None)?;
            let cmd = build_git_status_argv(repo)?;
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            let (redacted, _) = redact_secrets(&res.stdout);
            print!("{redacted}");
            Ok(())
        }
        "git-log" => {
            let repo = rest.get(2).ok_or_else(|| {
                AtlasError::new(
                    ErrorCode::InvalidInput,
                    "usage: ssh-atlas probe git-log <host> <repo_path> [count]",
                )
            })?;
            check_git_read_policy(policy_opt.as_ref(), host, repo, None)?;
            let count: u32 = rest.get(3).and_then(|s| s.parse().ok()).unwrap_or(20);
            let cmd = build_git_log_argv(repo, count)?;
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            let (redacted, _) = redact_secrets(&res.stdout);
            print!("{redacted}");
            Ok(())
        }
        "git-diff" => {
            let repo = rest.get(2).ok_or_else(|| {
                AtlasError::new(
                    ErrorCode::InvalidInput,
                    "usage: ssh-atlas probe git-diff <host> <repo_path> [rel_file]",
                )
            })?;
            let rel_file = rest.get(3).map(String::as_str);
            check_git_read_policy(policy_opt.as_ref(), host, repo, rel_file)?;
            let cmd = build_git_diff_argv(repo, rel_file)?;
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            let (redacted, _) = redact_secrets(&res.stdout);
            print!("{redacted}");
            Ok(())
        }
        "git-diff-staged" => {
            let repo = rest.get(2).ok_or_else(|| {
                AtlasError::new(
                    ErrorCode::InvalidInput,
                    "usage: ssh-atlas probe git-diff-staged <host> <repo_path> [rel_file]",
                )
            })?;
            let rel_file = rest.get(3).map(String::as_str);
            check_git_read_policy(policy_opt.as_ref(), host, repo, rel_file)?;
            let cmd = build_git_diff_staged_argv(repo, rel_file)?;
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            let (redacted, _) = redact_secrets(&res.stdout);
            print!("{redacted}");
            Ok(())
        }
        "git-show" => {
            let (Some(repo), Some(rev), Some(rel)) = (rest.get(2), rest.get(3), rest.get(4)) else {
                return Err(AtlasError::new(
                    ErrorCode::InvalidInput,
                    "usage: ssh-atlas probe git-show <host> <repo_path> <head|index> <rel_file>",
                ));
            };
            check_git_read_policy(policy_opt.as_ref(), host, repo, Some(rel.as_str()))?;
            let cmd = build_git_show_argv(repo, rev, rel)?;
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            let (redacted, _) = redact_secrets(&res.stdout);
            print!("{redacted}");
            Ok(())
        }
        "git-stage" | "git-unstage" | "git-discard" => {
            handle_git_file_op(workspace, policy_opt.as_ref(), host, rest, sub)
        }
        "git-commit" => handle_git_commit(workspace, policy_opt.as_ref(), host, rest),
        "git-push" | "git-pull" => {
            let repo = rest.get(2).ok_or_else(|| {
                AtlasError::new(
                    ErrorCode::InvalidInput,
                    format!("usage: ssh-atlas probe {sub} <host> <repo_path> [--approve-prod]"),
                )
            })?;
            let approve_prod = rest.iter().skip(3).any(|a| a == "--approve-prod");
            let caller = if sub == "git-push" {
                "probe_git_push"
            } else {
                "probe_git_pull"
            };
            check_host_gate(
                workspace,
                policy_opt.as_ref(),
                host,
                repo,
                approve_prod,
                caller,
            )?;
            let cmd = if sub == "git-push" {
                build_git_push_argv(repo)?
            } else {
                build_git_pull_argv(repo)?
            };
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            record_audit(workspace, caller, host, repo, "ok", "", "");
            let (redacted, _) = redact_secrets(&res.stdout);
            if redacted.trim().is_empty() {
                println!("OK {sub} {repo}");
            } else {
                print!("{redacted}");
            }
            Ok(())
        }
        "devmode-status" => {
            let cmd = build_devmode_status_argv();
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            let (redacted, _) = redact_secrets(&res.stdout);
            print!("{redacted}");
            Ok(())
        }
        "devmode-start" => handle_devmode_start(workspace, policy_opt.as_ref(), host, rest),
        "devmode-stop" | "devmode-uninstall" => {
            let approve_prod = rest.iter().skip(2).any(|a| a == "--approve-prod");
            let caller = if sub == "devmode-stop" {
                "probe_devmode_stop"
            } else {
                "probe_devmode_uninstall"
            };
            check_host_gate(
                workspace,
                policy_opt.as_ref(),
                host,
                "devmode",
                approve_prod,
                caller,
            )?;
            let cmd = if sub == "devmode-stop" {
                build_devmode_stop_argv()
            } else {
                build_devmode_uninstall_argv()
            };
            let res = run_openssh_command(host, &cmd)?;
            if res.exit_code != 0 {
                return Err(format_failure(res.exit_code, &res.stderr));
            }
            record_audit(workspace, caller, host, "devmode", "ok", "", "");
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
            let os = detect_os_cached(workspace, host);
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
