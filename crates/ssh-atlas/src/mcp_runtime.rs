//! Live stdio MCP JSON-RPC 2.0 server loop (`TASK-009`, `REQ-009`, `ADR-006`).
//!
//! Enforces fail-closed contracts, strict host-alias allowlisting, OpenSSH
//! `BatchMode=yes` + `StrictHostKeyChecking=yes`, secret redaction +
//! `<untrusted_remote_data>` delimiters, and in-session hash-chained audit logging.

use ssh_atlas_audit::AuditLedger;
use ssh_atlas_audit::persist::append_entry_to_file;
use ssh_atlas_contract::{ContractDecision, ContractPolicy, parse_policy_yaml};
use ssh_atlas_core::{ATLAS_VERSION, AtlasError, EnvTier, ErrorCode, utc_now_iso8601};
use ssh_atlas_mcp::check_tool_allowed;
use ssh_atlas_mcp::protocol::{
    build_initialize_response, build_jsonrpc_error, build_tool_text_response,
    build_tools_list_response, extract_json_id, extract_json_string, extract_tool_arguments,
};
use ssh_atlas_preflight::{detect_validator, is_lockout_sensitive_path};
use ssh_atlas_probe::{
    ContainerRuntime, build_container_list_argv, build_journal_tail_argv, build_service_argv,
};
use ssh_atlas_redact::wrap_untrusted_remote_data;
use ssh_atlas_sshconfig::{build_hop_graph, parse_ssh_config};
use ssh_atlas_transport::runner::{run_openssh_command, validate_host_alias};
use ssh_atlas_transport::select_transport;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

fn record_audit_best_effort(workspace: &Path, tool: &str, host: &str, target: &str, outcome: &str) {
    let audit_path = workspace
        .join(".ssh-atlas")
        .join(".state")
        .join("audit.jsonl");
    let _ = append_entry_to_file(
        &audit_path,
        &utc_now_iso8601(),
        "mcp:stdio",
        "policy",
        tool,
        host,
        target,
        outcome,
        "",
        "",
    );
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
        let Some(reply) = handle_jsonrpc_line(trimmed, workspace, &mut ledger, &mut call_seq)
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

/// Processes a single MCP JSON-RPC line and returns an optional response line.
pub fn handle_jsonrpc_line(
    line: &str,
    workspace: &Path,
    ledger: &mut AuditLedger,
    call_seq: &mut u64,
) -> Option<String> {
    let method = extract_json_string(line, "method")?;
    // Notifications omit "id" and require no response.
    let id = extract_json_id(line)?;

    match method.as_str() {
        "initialize" => Some(build_initialize_response(&id, ATLAS_VERSION)),
        "ping" => Some(format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{}}}}"#)),
        "tools/list" => Some(build_tools_list_response(&id)),
        "tools/call" => {
            let tool = extract_json_string(line, "name").unwrap_or_default();
            let args = extract_tool_arguments(line);
            *call_seq += 1;
            let nonce = format!("mcp-{call_seq}");
            match dispatch_tool(&tool, &args, workspace, &nonce) {
                Ok(text) => {
                    ledger.append(
                        utc_now_iso8601(),
                        "mcp:stdio",
                        "policy",
                        &tool,
                        args.get("host").map_or("local", String::as_str),
                        args.get("path")
                            .or_else(|| args.get("unit"))
                            .map_or("", String::as_str),
                        "ok",
                        "",
                        "",
                    );
                    Some(build_tool_text_response(&id, &text, false))
                }
                Err(err) => {
                    ledger.append(
                        utc_now_iso8601(),
                        "mcp:stdio",
                        "policy",
                        &tool,
                        args.get("host").map_or("local", String::as_str),
                        args.get("path")
                            .or_else(|| args.get("unit"))
                            .map_or("", String::as_str),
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

fn load_policy(workspace: &Path) -> Result<ContractPolicy, AtlasError> {
    let path = workspace.join(".ssh-atlas").join("policy.yaml");
    let raw = fs::read_to_string(&path).map_err(|err| {
        AtlasError::new(
            ErrorCode::ContractViolation,
            format!("cannot read contract '{}': {err}", path.display()),
        )
    })?;
    parse_policy_yaml(&raw)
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
    nonce: &str,
) -> Result<String, AtlasError> {
    // Unknown tools fail closed immediately; GatedShell fails closed in prod/staging.
    let policy_opt = load_policy(workspace).ok();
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
            let raw = fs::read_to_string(&path).map_err(|err| {
                AtlasError::new(
                    ErrorCode::InvalidInput,
                    format!("cannot read '{}': {err}", path.display()),
                )
            })?;
            let entries = parse_ssh_config(&raw)?;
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
                    lines.push(format!("{} (port={}, transport={hint:?})", e.alias, e.port));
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
            let policy = load_policy(workspace)?;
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
        "plan_remote_change" => {
            let host = require_host(args)?;
            let path = args.get("path").map(String::as_str).ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'path'")
            })?;
            let policy = load_policy(workspace)?;
            let decision = policy.evaluate_write(host, path);
            let validator = detect_validator(path);
            let lockout = is_lockout_sensitive_path(path);
            Ok(format!(
                "host={host} path={path} decision={decision:?} validator={validator:?} lockout_sensitive={lockout}"
            ))
        }
        "fs_read_range" => {
            let host = require_host(args)?;
            let path = args.get("path").map(String::as_str).ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'path'")
            })?;
            let policy = load_policy(workspace)?;
            if let ContractDecision::Deny { reason } = policy.evaluate_read(host, path) {
                return Err(AtlasError::new(ErrorCode::ContractViolation, reason));
            }
            let offset: u64 = args.get("offset").and_then(|s| s.parse().ok()).unwrap_or(0);
            let max_bytes: u64 = args
                .get("max_bytes")
                .and_then(|s| s.parse().ok())
                .unwrap_or(16_384)
                .clamp(1, 65_536);
            let start = offset.saturating_add(1).to_string();
            let count = max_bytes.to_string();
            let remote_cmd = vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "tail -c +\"$1\" -- \"$3\" | head -c \"$2\"".to_string(),
                "_".to_string(),
                start,
                count,
                path.to_string(),
            ];
            run_remote_wrapped(host, "fs_read_range", nonce, &remote_cmd)
        }
        "service_status" => {
            let host = require_host(args)?;
            let unit = args.get("unit").map(String::as_str).ok_or_else(|| {
                AtlasError::new(ErrorCode::InvalidInput, "missing required arg 'unit'")
            })?;
            let remote_cmd = build_service_argv("status", unit)?;
            run_remote_wrapped(host, "service_status", nonce, &remote_cmd)
        }
        "journal_tail" => {
            let host = require_host(args)?;
            let unit = args.get("unit").map(String::as_str);
            let lines: u32 = args.get("lines").and_then(|s| s.parse().ok()).unwrap_or(50);
            let remote_cmd = build_journal_tail_argv(unit, lines)?;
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
        "ports_inspect" => {
            let host = require_host(args)?;
            let remote_cmd = vec!["ss".to_string(), "-tulpnH".to_string()];
            run_remote_wrapped(host, "ports_inspect", nonce, &remote_cmd)
        }
        "fs_write_atomic" | "rollback_remote_snapshot" | "service_action" => Err(AtlasError::new(
            ErrorCode::ApprovalDenied,
            format!(
                "mutation tool '{tool}' requires interactive HITL approval broker (Gate B runtime)"
            ),
        )),
        _ => Err(AtlasError::new(
            ErrorCode::CapabilityMissing,
            format!("tool '{tool}' queued for live russh/sftp daemon mode"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_initialize_and_tools_list_respond_cleanly() {
        let mut ledger = AuditLedger::new();
        let mut seq = 0;
        let ws = Path::new(".");

        let init = handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            ws,
            &mut ledger,
            &mut seq,
        )
        .expect("reply");
        assert!(init.contains("\"name\":\"ssh-atlas\""));

        let list = handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            ws,
            &mut ledger,
            &mut seq,
        )
        .expect("reply");
        assert!(list.contains("plan_remote_change"));
    }

    #[test]
    fn mcp_blocks_shell_exec_safe_and_logs_audit() {
        let mut ledger = AuditLedger::new();
        let mut seq = 0;
        let ws = Path::new(".");
        let reply = handle_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell_exec_safe","arguments":{"host":"prod-web-01","command":"id"}}}"#,
            ws,
            &mut ledger,
            &mut seq,
        )
        .expect("reply");
        assert!(reply.contains("CONTRACT_VIOLATION"));
        assert!(ledger.verify_chain().is_ok());
        assert_eq!(ledger.entries().len(), 1);
    }
}
