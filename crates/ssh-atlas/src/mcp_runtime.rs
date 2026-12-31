//! Live stdio MCP JSON-RPC 2.0 server loop implementing all 20 typed tools
//! (`TASK-009`, `REQ-009`, `ADR-006`, `SEC-001`, `SEC-002`).
//!
//! Enforces fail-closed contracts on ALL tools, strict host-alias allowlisting,
//! OpenSSH `BatchMode=yes` + `StrictHostKeyChecking=yes`, secret redaction +
//! `<untrusted_remote_data>` delimiters, single-use diff-hash-bound HITL approval
//! broker, snapshot persistence, and locked hash-chained audit logging.

use crate::probe_cmd::perform_atomic_write;
use ssh_atlas_approval::{ApprovalBroker, consume_persisted_ticket, persist_approval_request};
use ssh_atlas_audit::AuditLedger;
use ssh_atlas_audit::persist::{append_entry_to_file, read_tail_entries};
use ssh_atlas_audit::sha256_hex;
use ssh_atlas_contract::{ContractDecision, ContractPolicy, load_policy_with_extends};
use ssh_atlas_core::{
    ATLAS_VERSION, AtlasError, EnvTier, ErrorCode, unix_now_secs, utc_now_iso8601,
};
use ssh_atlas_mcp::check_tool_allowed;
use ssh_atlas_mcp::protocol::{
    build_initialize_response, build_jsonrpc_error, build_tool_text_response,
    build_tools_list_response, extract_json_string, extract_tool_arguments, parse_jsonrpc_request,
};
use ssh_atlas_preflight::{detect_validator, is_lockout_sensitive_path};
use ssh_atlas_probe::{
    ContainerRuntime, build_container_list_argv, build_container_logs_argv,
    build_fs_list_detailed_argv, build_host_vitals_argv, build_journal_tail_filtered_argv,
    build_net_inspect_argv, build_service_argv, build_snap_services_argv, build_timers_argv,
    build_unit_show_argv, parse_systemd_units,
};
use ssh_atlas_redact::{redact_secrets, wrap_untrusted_remote_data};
use ssh_atlas_snapshot::{load_persisted_snapshot, unified_diff};
use ssh_atlas_sshconfig::{build_hop_graph, parse_ssh_config_file};
use ssh_atlas_transport::runner::{
    MAX_OUTPUT_BYTES, MAX_RAW_EDIT_BYTES, run_openssh_command, run_openssh_command_raw,
    validate_host_alias,
};
use ssh_atlas_transport::select_transport;
use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

fn state_dir(workspace: &Path) -> PathBuf {
    workspace.join(".ssh-atlas").join(".state")
}

fn record_audit_best_effort(workspace: &Path, tool: &str, host: &str, target: &str, outcome: &str) {
    let audit_path = state_dir(workspace).join("audit.jsonl");
    let (safe_target, _) = redact_secrets(target);
    if let Err(err) = append_entry_to_file(
        &audit_path,
        &utc_now_iso8601(),
        "mcp:stdio",
        "policy",
        tool,
        host,
        &safe_target,
        outcome,
        "",
        "",
    ) {
        eprintln!("warning: failed to persist MCP audit entry: {err}");
    }
}

/// Runs the blocking line-delimited JSON-RPC 2.0 MCP server on stdin/stdout.
///
/// # Errors
/// Returns [`AtlasError`] if stdin/stdout I/O fails.
pub fn serve_stdio(workspace: &Path) -> Result<(), AtlasError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut ledger = AuditLedger::new();
    let mut broker = ApprovalBroker::new();
    let mut call_seq = 0u64;

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|err| {
            AtlasError::new(
                ErrorCode::TransportUnavailable,
                format!("stdin read error: {err}"),
            )
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let before_len = ledger.entries().len();
        let Some(reply) =
            handle_jsonrpc_line(trimmed, workspace, &mut ledger, &mut broker, &mut call_seq)
        else {
            continue;
        };
        if let Some(entry) = ledger.entries().get(before_len) {
            record_audit_best_effort(
                workspace,
                &entry.tool,
                &entry.host,
                &entry.target,
                &entry.outcome,
            );
        }
        writeln!(out, "{reply}")
            .and_then(|()| out.flush())
            .map_err(|err| {
                AtlasError::new(
                    ErrorCode::TransportUnavailable,
                    format!("stdout write error: {err}"),
                )
            })?;
    }
    Ok(())
}

/// Processes a single MCP JSON-RPC line structurally and returns an optional response line.
pub fn handle_jsonrpc_line(
    line: &str,
    workspace: &Path,
    ledger: &mut AuditLedger,
    broker: &mut ApprovalBroker,
    call_seq: &mut u64,
) -> Option<String> {
    let req = parse_jsonrpc_request(line)?;
    // Notifications omit top-level "id" and require no response.
    let id = req.id_literal?;

    match req.method.as_str() {
        "initialize" => Some(build_initialize_response(&id, ATLAS_VERSION)),
        "ping" => Some(format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{}}}}"#)),
        "tools/list" => Some(build_tools_list_response(&id)),
        "tools/call" => {
            let tool = extract_json_string(line, "name").unwrap_or_default();
            let args = extract_tool_arguments(line);
            *call_seq += 1;
            let nonce = format!("mcp-{call_seq}");
            match dispatch_tool(&tool, &args, workspace, broker, &nonce) {
                Ok(text) => {
                    let (safe_target, _) = redact_secrets(
                        args.get("path")
                            .or_else(|| args.get("unit"))
                            .or_else(|| args.get("id"))
                            .map_or("", String::as_str),
                    );
                    ledger.append(
                        utc_now_iso8601(),
                        "mcp:stdio",
                        "policy",
                        &tool,
                        args.get("host").map_or("local", String::as_str),
                        &safe_target,
                        "ok",
                        "",
                        "",
                    );
                    Some(build_tool_text_response(&id, &text, false))
                }
                Err(err) => {
                    let (safe_target, _) = redact_secrets(
                        args.get("path")
                            .or_else(|| args.get("unit"))
                            .or_else(|| args.get("id"))
                            .map_or("", String::as_str),
                    );
                    ledger.append(
                        utc_now_iso8601(),
                        "mcp:stdio",
                        "policy",
                        &tool,
                        args.get("host").map_or("local", String::as_str),
                        &safe_target,
                        err.code.as_str(),
                        "",
                        "",
                    );
                    Some(build_tool_text_response(&id, &err.to_string(), true))
                }
            }
        }
        other => Some(build_jsonrpc_error(
            &id,
            -32601,
            &format!("method not found: {other}"),
        )),
    }
}

fn load_policy_strict(workspace: &Path) -> Result<ContractPolicy, AtlasError> {
    let path = workspace.join(".ssh-atlas").join("policy.yaml");
    if !path.exists() {
        return Err(AtlasError::new(
            ErrorCode::ContractViolation,
            format!("missing contract '{}'", path.display()),
        ));
    }
    load_policy_with_extends(&path)
}

fn default_ssh_config_path() -> Option<PathBuf> {
    env::var("USERPROFILE")
        .or_else(|_| env::var("HOME"))
        .ok()
        .map(|h| PathBuf::from(h).join(".ssh").join("config"))
}

fn require_host(args: &BTreeMap<String, String>) -> Result<&str, AtlasError> {
    let host = args
        .get("host")
        .map(String::as_str)
        .ok_or_else(|| AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'host'"))?;
    validate_host_alias(host)?;
    Ok(host)
}

fn run_remote_wrapped(
    host: &str,
    source: &str,
    nonce: &str,
    remote_argv: &[String],
) -> Result<String, AtlasError> {
    let res = run_openssh_command(host, remote_argv)?;
    let combined = if res.stderr.is_empty() {
        res.stdout
    } else {
        format!("{}\n[stderr]\n{}", res.stdout, res.stderr)
    };
    let note = if res.truncated {
        "\n[truncated at 64 KiB]"
    } else {
        ""
    };
    Ok(wrap_untrusted_remote_data(
        &format!("exit_code={}\n{combined}{note}", res.exit_code),
        host,
        source,
        nonce,
    ))
}

#[allow(clippy::too_many_lines)]
fn dispatch_tool(
    tool: &str,
    args: &BTreeMap<String, String>,
    workspace: &Path,
    broker: &mut ApprovalBroker,
    nonce: &str,
) -> Result<String, AtlasError> {
    // Fail-closed: if .ssh-atlas/policy.yaml exists and is malformed, reject ALL tools immediately.
    let policy_path = workspace.join(".ssh-atlas").join("policy.yaml");
    let policy_opt = if policy_path.exists() {
        Some(load_policy_with_extends(&policy_path)?)
    } else {
        None
    };

    let env_tier = args
        .get("host")
        .and_then(|h| policy_opt.as_ref().map(|p| p.classify_host(h).0))
        .unwrap_or(EnvTier::Prod);
    let _spec = check_tool_allowed(tool, env_tier)?;

    match tool {
        "host_list" | "host_graph" => {
            let path = default_ssh_config_path().ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "cannot resolve ~/.ssh/config")
            })?;
            let entries = parse_ssh_config_file(&path)?;
            if tool == "host_graph" {
                let edges = build_hop_graph(&entries)?;
                let mut lines = Vec::new();
                for e in edges {
                    lines.push(format!("{} -> via {}", e.target, e.via));
                }
                Ok(if lines.is_empty() {
                    "no ProxyJump edges".to_string()
                } else {
                    lines.join("\n")
                })
            } else {
                let mut lines = Vec::new();
                for e in entries {
                    if e.is_wildcard() {
                        continue;
                    }
                    let hint = select_transport(&e, false);
                    let tier = policy_opt
                        .as_ref()
                        .map_or(EnvTier::Prod, |p| p.classify_host(&e.alias).0);
                    let user_part = e
                        .user
                        .as_deref()
                        .map_or_else(String::new, |u| format!(", user={u}"));
                    let posture = if e.strict_host_key_checking {
                        "strict-hostkey"
                    } else {
                        "lax-hostkey"
                    };
                    lines.push(format!(
                        "{} (port={}, env={tier:?}, transport={hint:?}{user_part}, posture={posture})",
                        e.alias, e.port
                    ));
                }
                Ok(if lines.is_empty() {
                    "no concrete hosts configured".to_string()
                } else {
                    lines.join("\n")
                })
            }
        }
        "get_active_host_contract" => {
            let host = require_host(args)?;
            let policy = load_policy_strict(workspace)?;
            let (tier, dms) = policy.classify_host(host);
            Ok(format!(
                "policy={} schema_version={} host={} env={tier:?} approval={:?} dead_man_switch_sec={dms} read_only={} preflight={}",
                policy.name,
                policy.schema_version,
                host,
                tier.default_approval_mode(),
                policy.read_only_globs.len(),
                policy.require_sudo_preflight_globs.len()
            ))
        }
        "fs_list" => {
            let host = require_host(args)?;
            let path = args.get("path").map_or("/", String::as_str);
            let cmd = build_fs_list_detailed_argv(path);
            run_remote_wrapped(host, "fs_list", nonce, &cmd)
        }
        "fs_read_range" => {
            let host = require_host(args)?;
            let path = args.get("path").map(String::as_str).ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'path'")
            })?;
            let policy = load_policy_strict(workspace)?;
            if let ContractDecision::Deny { reason } = policy.evaluate_read(host, path) {
                return Err(AtlasError::new(ErrorCode::ContractViolation, reason));
            }
            let offset: u64 = args.get("offset").and_then(|s| s.parse().ok()).unwrap_or(0);
            let max_bytes: usize = args
                .get("max_bytes")
                .and_then(|s| s.parse().ok())
                .unwrap_or(16_384)
                .clamp(1, MAX_OUTPUT_BYTES);
            let start = offset.saturating_add(1).to_string();
            let count = max_bytes.to_string();
            // Fail cleanly if file does not exist or cannot be read (do not mask tail exit status).
            let remote_cmd = vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "if [ ! -f \"$3\" ] || [ ! -r \"$3\" ]; then echo \"unreadable or missing file\" >&2; exit 1; fi; tail -c +\"$1\" -- \"$3\" | head -c \"$2\"".to_string(),
                "_".to_string(),
                start,
                count,
                path.to_string(),
            ];
            let res = run_openssh_command_raw(host, &remote_cmd, max_bytes)?;
            if res.exit_code != 0 {
                return Err(AtlasError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "fs_read_range failed (exit {}): {}",
                        res.exit_code,
                        res.stderr.trim()
                    ),
                ));
            }
            let digest = sha256_hex(&res.stdout);
            let text = String::from_utf8_lossy(&res.stdout);
            let wrapped = wrap_untrusted_remote_data(&text, host, "fs_read_range", nonce);
            Ok(format!("sha256={digest}\n{wrapped}"))
        }
        "fs_diff" => {
            let host = require_host(args)?;
            let path = args.get("path").map(String::as_str).ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'path'")
            })?;
            let policy = load_policy_strict(workspace)?;
            if let ContractDecision::Deny { reason } = policy.evaluate_read(host, path) {
                return Err(AtlasError::new(ErrorCode::ContractViolation, reason));
            }
            let current = run_openssh_command_raw(
                host,
                &["cat".to_string(), "--".to_string(), path.to_string()],
                MAX_RAW_EDIT_BYTES,
            )?;
            if current.exit_code != 0 {
                return Err(AtlasError::new(
                    ErrorCode::TransportUnavailable,
                    format!(
                        "fs_diff remote read failed (exit {}): {}",
                        current.exit_code,
                        current.stderr.trim()
                    ),
                ));
            }
            if current.truncated {
                return Err(AtlasError::new(
                    ErrorCode::InvalidInput,
                    format!("fs_diff file exceeds safe inline cap ({MAX_RAW_EDIT_BYTES} bytes)"),
                ));
            }
            let current_txt = String::from_utf8_lossy(&current.stdout);
            let (base_label, before, after) = if let Some(snap_id) = args.get("snapshot_id") {
                let (rec, bytes) = load_persisted_snapshot(&state_dir(workspace), snap_id)?;
                if rec.host != host {
                    return Err(AtlasError::new(
                        ErrorCode::ContractViolation,
                        "snapshot host mismatch",
                    ));
                }
                (
                    format!("snapshot:{snap_id}"),
                    String::from_utf8_lossy(&bytes).into_owned(),
                    current_txt.into_owned(),
                )
            } else {
                let proposed = args
                    .get("proposed_content")
                    .map_or("", String::as_str)
                    .to_string();
                ("proposed".to_string(), current_txt.into_owned(), proposed)
            };
            let diff = unified_diff(path, &before, &after);
            let body = if diff.is_empty() {
                "(no differences)".to_string()
            } else {
                diff
            };
            Ok(format!(
                "comparison={base_label}\n{}",
                wrap_untrusted_remote_data(&body, host, "fs_diff", nonce)
            ))
        }
        "plan_remote_change" => {
            let host = require_host(args)?;
            let path = args.get("path").map(String::as_str).ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'path'")
            })?;
            let policy = load_policy_strict(workspace)?;
            let decision = policy.evaluate_write(host, path);
            let validator = detect_validator(path);
            let lockout = is_lockout_sensitive_path(path);
            let mut summary = format!(
                "host={host} path={path} decision={decision:?} validator={validator:?} lockout_sensitive={lockout}"
            );
            if let Some(content) = args.get("content") {
                let diff_sha = sha256_hex(content.as_bytes());
                let ticket = persist_approval_request(
                    &state_dir(workspace),
                    host,
                    path,
                    &diff_sha,
                    unix_now_secs(),
                    300,
                )?;
                let _ = write!(
                    summary,
                    "\ndiff_sha256={diff_sha} approval_id={}",
                    ticket.approval_id
                );
            }
            Ok(summary)
        }
        "fs_write_atomic" => {
            let host = require_host(args)?;
            let path = args.get("path").map(String::as_str).ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'path'")
            })?;
            let content = args.get("content").map(String::as_str).ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'content'")
            })?;
            let expected_sha =
                args.get("expected_sha256")
                    .map(String::as_str)
                    .ok_or_else(|| {
                        AtlasError::new(
                            ErrorCode::InvalidInput,
                            "missing required arg 'expected_sha256'",
                        )
                    })?;
            let use_sudo = args.get("use_sudo").is_some_and(|v| v == "true");
            let diff_sha = sha256_hex(content.as_bytes());
            let mut approved = env_tier == EnvTier::Dev;
            if let Some(appr_id) = args.get("approval_id") {
                consume_persisted_ticket(
                    &state_dir(workspace),
                    appr_id,
                    host,
                    path,
                    &diff_sha,
                    unix_now_secs(),
                )
                .or_else(|_| broker.consume(appr_id, host, path, &diff_sha, unix_now_secs()))?;
                approved = true;
            }
            let (pre_sha, post_sha, snap_id) = perform_atomic_write(
                workspace,
                host,
                path,
                content.as_bytes(),
                use_sudo,
                Some(expected_sha),
                approved,
                "fs_write_atomic",
            )?;
            Ok(format!(
                "SAVED host={host} path={path} pre_sha256={pre_sha} post_sha256={post_sha} snapshot_id={}",
                snap_id.unwrap_or_else(|| "none".to_string())
            ))
        }
        "verify_remote_contract" => {
            let host = require_host(args)?;
            let policy = load_policy_strict(workspace)?;
            let (tier, dms) = policy.classify_host(host);
            let mut findings = Vec::new();
            if let Some(snap_id) = args.get("snapshot_id") {
                let (rec, _) = load_persisted_snapshot(&state_dir(workspace), snap_id)?;
                if rec.host != host {
                    return Err(AtlasError::new(
                        ErrorCode::ContractViolation,
                        "snapshot host mismatch",
                    ));
                }
                let res = run_openssh_command_raw(
                    host,
                    &["cat".to_string(), "--".to_string(), rec.remote_path.clone()],
                    MAX_RAW_EDIT_BYTES,
                )?;
                if res.exit_code != 0 {
                    return Err(AtlasError::new(
                        ErrorCode::TransportUnavailable,
                        format!(
                            "verify_remote_contract failed reading '{}' (exit {}): {}",
                            rec.remote_path,
                            res.exit_code,
                            res.stderr.trim()
                        ),
                    ));
                }
                if res.truncated {
                    return Err(AtlasError::new(
                        ErrorCode::InvalidInput,
                        format!(
                            "verify_remote_contract file '{}' exceeds inline cap ({MAX_RAW_EDIT_BYTES} bytes)",
                            rec.remote_path
                        ),
                    ));
                }
                let cur_sha = sha256_hex(&res.stdout);
                if cur_sha == rec.sha256 {
                    findings.push(format!("in_sync path={} sha256={cur_sha}", rec.remote_path));
                } else {
                    findings.push(format!(
                        "DRIFTED path={} baseline={} current={cur_sha}",
                        rec.remote_path, rec.sha256
                    ));
                }
            } else {
                findings.push("no snapshot_id supplied; host contract active".to_string());
            }
            Ok(format!(
                "host={host} env={tier:?} dead_man_switch_sec={dms} findings={}",
                findings.join("; ")
            ))
        }
        "rollback_remote_snapshot" => {
            let host = require_host(args)?;
            let snap_id = args.get("snapshot_id").map(String::as_str).ok_or_else(|| {
                AtlasError::new(
                    ErrorCode::InvalidInput,
                    "missing required arg 'snapshot_id'",
                )
            })?;
            let (rec, bytes) = load_persisted_snapshot(&state_dir(workspace), snap_id)?;
            if rec.host != host {
                return Err(AtlasError::new(
                    ErrorCode::ContractViolation,
                    "snapshot host mismatch",
                ));
            }
            let diff_sha = sha256_hex(&bytes);
            let mut approved = env_tier == EnvTier::Dev;
            if let Some(appr_id) = args.get("approval_id") {
                consume_persisted_ticket(
                    &state_dir(workspace),
                    appr_id,
                    host,
                    &rec.remote_path,
                    &diff_sha,
                    unix_now_secs(),
                )
                .or_else(|_| {
                    broker.consume(appr_id, host, &rec.remote_path, &diff_sha, unix_now_secs())
                })?;
                approved = true;
            } else if !approved {
                let ticket = persist_approval_request(
                    &state_dir(workspace),
                    host,
                    &rec.remote_path,
                    &diff_sha,
                    unix_now_secs(),
                    300,
                )?;
                return Err(AtlasError::new(
                    ErrorCode::ApprovalDenied,
                    format!(
                        "rollback_remote_snapshot '{snap_id}' on {env_tier:?} host '{host}' requires approval_id={} (run: ssh-atlas approval approve {})",
                        ticket.approval_id, ticket.approval_id
                    ),
                ));
            }
            let (_pre, post_sha, _) = perform_atomic_write(
                workspace,
                host,
                &rec.remote_path,
                &bytes,
                false,
                None,
                approved,
                "rollback_remote_snapshot",
            )?;
            Ok(format!(
                "ROLLED_BACK host={host} path={} snapshot_id={snap_id} post_sha256={post_sha}",
                rec.remote_path
            ))
        }
        "service_status" => {
            let host = require_host(args)?;
            let mode = args.get("mode").map_or("units", String::as_str);
            let remote_cmd = match mode {
                "timers" => build_timers_argv(),
                "snap" => build_snap_services_argv(),
                "show" => {
                    let unit = args.get("unit").map(String::as_str).ok_or_else(|| {
                        AtlasError::new(
                            ErrorCode::InvalidInput,
                            "service_status mode='show' requires arg 'unit'",
                        )
                    })?;
                    build_unit_show_argv(unit)?
                }
                "units" => {
                    if let Some(unit) = args.get("unit").map(String::as_str) {
                        build_service_argv("status", unit)?
                    } else {
                        vec![
                            "systemctl".to_string(),
                            "list-units".to_string(),
                            "--type=service".to_string(),
                            "--all".to_string(),
                            "--no-legend".to_string(),
                            "--plain".to_string(),
                        ]
                    }
                }
                other => {
                    return Err(AtlasError::new(
                        ErrorCode::InvalidInput,
                        format!("unknown service_status mode '{other}'"),
                    ));
                }
            };
            run_remote_wrapped(host, "service_status", nonce, &remote_cmd)
        }
        "service_action" => {
            let host = require_host(args)?;
            let unit = args.get("unit").map(String::as_str).ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'unit'")
            })?;
            let action = args.get("action").map(String::as_str).ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'action'")
            })?;
            let remote_cmd = build_service_argv(action, unit)?;
            if env_tier != EnvTier::Dev {
                let action_hash = sha256_hex(format!("{action}:{unit}").as_bytes());
                let Some(appr_id) = args.get("approval_id") else {
                    let ticket = persist_approval_request(
                        &state_dir(workspace),
                        host,
                        unit,
                        &action_hash,
                        unix_now_secs(),
                        300,
                    )?;
                    return Err(AtlasError::new(
                        ErrorCode::ApprovalDenied,
                        format!(
                            "service_action '{action} {unit}' on {env_tier:?} host '{host}' requires approval_id={} (run: ssh-atlas approval approve {})",
                            ticket.approval_id, ticket.approval_id
                        ),
                    ));
                };
                consume_persisted_ticket(
                    &state_dir(workspace),
                    appr_id,
                    host,
                    unit,
                    &action_hash,
                    unix_now_secs(),
                )
                .or_else(|_| broker.consume(appr_id, host, unit, &action_hash, unix_now_secs()))?;
            }
            run_remote_wrapped(host, "service_action", nonce, &remote_cmd)
        }
        "journal_tail" => {
            let host = require_host(args)?;
            let unit = args.get("unit").map(String::as_str);
            let lines: u32 = args.get("lines").and_then(|s| s.parse().ok()).unwrap_or(50);
            let kernel_only = args.get("kernel_only").is_some_and(|v| v == "true");
            let boot_offset: Option<i32> = args.get("boot_offset").and_then(|s| s.parse().ok());
            let remote_cmd =
                build_journal_tail_filtered_argv(unit, lines, kernel_only, boot_offset)?;
            run_remote_wrapped(host, "journal_tail", nonce, &remote_cmd)
        }
        "container_list" => {
            let host = require_host(args)?;
            let runtime = match args.get("runtime").map(String::as_str) {
                Some("podman") => ContainerRuntime::Podman,
                _ => ContainerRuntime::Docker,
            };
            let remote_cmd = build_container_list_argv(runtime);
            run_remote_wrapped(host, "container_list", nonce, &remote_cmd)
        }
        "container_logs" => {
            let host = require_host(args)?;
            let id = args.get("id").map(String::as_str).ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'id'")
            })?;
            let runtime = match args.get("runtime").map(String::as_str) {
                Some("podman") => ContainerRuntime::Podman,
                _ => ContainerRuntime::Docker,
            };
            let tail: u32 = args.get("tail").and_then(|s| s.parse().ok()).unwrap_or(100);
            let remote_cmd = build_container_logs_argv(runtime, id, tail)?;
            run_remote_wrapped(host, "container_logs", nonce, &remote_cmd)
        }
        "ports_inspect" => {
            let host = require_host(args)?;
            let remote_cmd = vec!["ss".to_string(), "-tulpnH".to_string()];
            run_remote_wrapped(host, "ports_inspect", nonce, &remote_cmd)
        }
        "get_host_health_impact" => {
            let host = require_host(args)?;
            let cmd = vec![
                "systemctl".to_string(),
                "list-units".to_string(),
                "--type=service".to_string(),
                "--state=failed".to_string(),
                "--no-legend".to_string(),
                "--plain".to_string(),
            ];
            let failed_out = run_openssh_command(host, &cmd)
                .map(|r| parse_systemd_units(&r.stdout))
                .unwrap_or_default();
            let vitals_out = run_openssh_command(host, &build_host_vitals_argv())
                .map(|r| r.stdout)
                .unwrap_or_default();
            let recent_audit =
                read_tail_entries(&state_dir(workspace).join("audit.jsonl"), Some(host), 5)
                    .unwrap_or_default();
            let failed_names: Vec<String> = failed_out.into_iter().map(|u| u.name).collect();
            let report = format!(
                "host={host}\nfailed_units={}\nrecent_audit_entries={}\n---vitals---\n{}",
                if failed_names.is_empty() {
                    "none".to_string()
                } else {
                    failed_names.join(",")
                },
                recent_audit.len(),
                vitals_out.trim()
            );
            Ok(wrap_untrusted_remote_data(
                &report,
                host,
                "get_host_health_impact",
                nonce,
            ))
        }
        "host_vitals" => {
            let host = require_host(args)?;
            run_remote_wrapped(host, "host_vitals", nonce, &build_host_vitals_argv())
        }
        "net_inspect" => {
            let host = require_host(args)?;
            run_remote_wrapped(host, "net_inspect", nonce, &build_net_inspect_argv())
        }
        "shell_exec_safe" => {
            let host = require_host(args)?;
            let command = args.get("command").map(String::as_str).ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'command'")
            })?;
            // Already blocked for Prod/Staging by check_tool_allowed above; Dev requires policy.
            let _ = load_policy_strict(workspace)?;
            let remote_cmd = vec!["/bin/sh".to_string(), "-c".to_string(), command.to_string()];
            run_remote_wrapped(host, "shell_exec_safe", nonce, &remote_cmd)
        }
        other => Err(AtlasError::new(
            ErrorCode::ContractViolation,
            format!("unhandled MCP tool '{other}'"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn mcp_initialize_notification_and_tools_list_respond_cleanly() {
        let mut ledger = AuditLedger::new();
        let mut broker = ApprovalBroker::new();
        let mut seq = 0;
        let ws = Path::new(".");

        let init = handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            ws,
            &mut ledger,
            &mut broker,
            &mut seq,
        )
        .expect("reply");
        assert!(init.contains("\"name\":\"ssh-atlas\""));

        // Notification with nested id inside params must yield None.
        let notif = handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{"arguments":{"id":42}}}"#,
            ws,
            &mut ledger,
            &mut broker,
            &mut seq,
        );
        assert!(notif.is_none());

        let list = handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            ws,
            &mut ledger,
            &mut broker,
            &mut seq,
        )
        .expect("reply");
        assert!(list.contains("plan_remote_change"));
        assert!(list.contains("fs_write_atomic"));
    }

    #[test]
    fn mcp_blocks_shell_exec_safe_and_logs_audit() {
        let mut ledger = AuditLedger::new();
        let mut broker = ApprovalBroker::new();
        let mut seq = 0;
        let ws = Path::new(".");
        let reply = handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell_exec_safe","arguments":{"host":"prod-web-01","command":"id"}}}"#,
            ws,
            &mut ledger,
            &mut broker,
            &mut seq,
        )
        .expect("reply");
        assert!(reply.contains("CONTRACT_VIOLATION"));
        assert!(reply.contains("host_vitals"));
        assert!(ledger.verify_chain().is_ok());
        assert_eq!(ledger.entries().len(), 1);
    }

    #[test]
    fn mcp_fails_closed_on_malformed_policy_for_all_tools() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let ws = std::env::temp_dir().join(format!("ssh_atlas_mcp_bad_{unique}"));
        let cfg_dir = ws.join(".ssh-atlas");
        fs::create_dir_all(&cfg_dir).expect("mkdir");
        fs::write(cfg_dir.join("policy.yaml"), "schema_version: 99\n").expect("write");

        let mut ledger = AuditLedger::new();
        let mut broker = ApprovalBroker::new();
        let mut seq = 0;
        let reply = handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"host_list","arguments":{}}}"#,
            &ws,
            &mut ledger,
            &mut broker,
            &mut seq,
        )
        .expect("reply");
        assert!(reply.contains("CONTRACT_VIOLATION"));
        let _ = fs::remove_dir_all(&ws);
    }
}
