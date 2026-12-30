//! Minimal zero-dependency MCP JSON-RPC 2.0 stdio protocol helpers
//! (`TASK-009`, `REQ-009`, `ADR-006`, `SEC-001`, `SEC-002`).

use crate::TOOL_CATALOG;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Supported MCP protocol revision.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Escapes a Rust string safely for inclusion inside a JSON string literal.
#[must_use]
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Extracts a raw JSON field value for simple flat/nested MCP request objects.
///
/// Supports string values (unescaped) and bare scalar tokens (numbers/booleans).
#[must_use]
pub fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let key_pos = json.find(&needle)?;
    let after_key = json[key_pos + needle.len()..].trim_start();
    let after_colon = after_key.strip_prefix(':')?.trim_start();
    if let Some(rest) = after_colon.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    if let Some(esc) = chars.next() {
                        match esc {
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            '"' => out.push('"'),
                            '\\' => out.push('\\'),
                            other => out.push(other),
                        }
                    }
                }
                '"' => return Some(out),
                other => out.push(other),
            }
        }
        None
    } else {
        None
    }
}

/// Extracts the JSON-RPC `id` literal (`1`, `"abc"`, or `null`).
#[must_use]
pub fn extract_json_id(json: &str) -> Option<String> {
    let needle = "\"id\"";
    let key_pos = json.find(needle)?;
    let after_colon = json[key_pos + needle.len()..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    if let Some(rest) = after_colon.strip_prefix('"') {
        let end = rest.find('"')?;
        Some(format!("\"{}\"", &rest[..end]))
    } else {
        let end = after_colon
            .find([',', '}', ' ', '\n', '\r', '\t'])
            .unwrap_or(after_colon.len());
        let token = &after_colon[..end];
        if token.is_empty() {
            None
        } else {
            Some(token.to_string())
        }
    }
}

/// Extracts flat string arguments from `"arguments":{...}` inside a `tools/call` payload.
#[must_use]
pub fn extract_tool_arguments(json: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(pos) = json.find("\"arguments\"") else {
        return map;
    };
    let Some(brace_start) = json[pos..].find('{') else {
        return map;
    };
    let body = &json[pos + brace_start + 1..];
    let Some(brace_end) = find_matching_brace(body) else {
        return map;
    };
    let slice = &body[..brace_end];
    let mut rest = slice;
    while let Some(q1) = rest.find('"') {
        let after_q1 = &rest[q1 + 1..];
        let Some(q2) = after_q1.find('"') else {
            break;
        };
        let key = &after_q1[..q2];
        let after_key = after_q1[q2 + 1..].trim_start();
        let Some(after_colon) = after_key.strip_prefix(':').map(str::trim_start) else {
            break;
        };
        if let Some(val_start) = after_colon.strip_prefix('"') {
            let mut val = String::new();
            let mut consumed = 0usize;
            let mut escaped = false;
            for (idx, ch) in val_start.char_indices() {
                if escaped {
                    val.push(match ch {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        other => other,
                    });
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    consumed = idx + 1;
                    break;
                } else {
                    val.push(ch);
                }
            }
            map.insert(key.to_string(), val);
            rest = &val_start[consumed..];
        } else {
            let end = after_colon
                .find([',', ' ', '\n', '\r', '\t'])
                .unwrap_or(after_colon.len());
            map.insert(key.to_string(), after_colon[..end].to_string());
            rest = &after_colon[end..];
        }
    }
    map
}

fn find_matching_brace(body: &str) -> Option<usize> {
    let mut depth = 1usize;
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in body.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

/// Builds the MCP `initialize` response payload advertising tool capability.
#[must_use]
pub fn build_initialize_response(id_literal: &str, version: &str) -> String {
    let safe_ver = json_escape(version);
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_literal},"result":{{"protocolVersion":"{MCP_PROTOCOL_VERSION}","capabilities":{{"tools":{{"listChanged":false}}}},"serverInfo":{{"name":"ssh-atlas","version":"{safe_ver}"}}}}}}"#
    )
}

/// Builds the MCP `tools/list` response from [`TOOL_CATALOG`].
#[must_use]
pub fn build_tools_list_response(id_literal: &str) -> String {
    let mut items = Vec::with_capacity(TOOL_CATALOG.len());
    for tool in TOOL_CATALOG {
        let name = json_escape(tool.name);
        let desc = json_escape(tool.summary);
        let schema = match tool.name {
            "host_list" | "host_graph" => r#"{"type":"object","properties":{}}"#,
            "get_active_host_contract" | "ports_inspect" | "get_host_health_impact" => {
                r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#
            }
            "service_status" | "service_action" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"unit":{"type":"string"},"action":{"type":"string"}},"required":["host","unit"]}"#
            }
            "journal_tail" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"unit":{"type":"string"},"lines":{"type":"integer"}},"required":["host"]}"#
            }
            "fs_read_range" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"path":{"type":"string"},"offset":{"type":"integer"},"max_bytes":{"type":"integer"}},"required":["host","path"]}"#
            }
            "plan_remote_change" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"path":{"type":"string"}},"required":["host","path"]}"#
            }
            "shell_exec_safe" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"command":{"type":"string"}},"required":["host","command"]}"#
            }
            _ => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"path":{"type":"string"}},"required":["host"]}"#
            }
        };
        items.push(format!(
            r#"{{"name":"{name}","description":"{desc}","inputSchema":{schema}}}"#
        ));
    }
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_literal},"result":{{"tools":[{}]}}}}"#,
        items.join(",")
    )
}

/// Builds a successful or error MCP `tools/call` text response.
#[must_use]
pub fn build_tool_text_response(id_literal: &str, text: &str, is_error: bool) -> String {
    let escaped = json_escape(text);
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_literal},"result":{{"content":[{{"type":"text","text":"{escaped}"}}],"isError":{is_error}}}}}"#
    )
}

/// Builds a JSON-RPC 2.0 protocol error response.
#[must_use]
pub fn build_jsonrpc_error(id_literal: &str, code: i32, message: &str) -> String {
    let escaped = json_escape(message);
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_literal},"error":{{"code":{code},"message":"{escaped}"}}}}"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mcp_tools_call_request_fields() {
        let req = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"plan_remote_change","arguments":{"host":"prod-web-01","path":"/etc/nginx/nginx.conf"}}}"#;
        assert_eq!(extract_json_id(req).as_deref(), Some("7"));
        assert_eq!(
            extract_json_string(req, "method").as_deref(),
            Some("tools/call")
        );
        assert_eq!(
            extract_json_string(req, "name").as_deref(),
            Some("plan_remote_change")
        );
        let args = extract_tool_arguments(req);
        assert_eq!(args.get("host").map(String::as_str), Some("prod-web-01"));
        assert_eq!(
            args.get("path").map(String::as_str),
            Some("/etc/nginx/nginx.conf")
        );

        let braced = r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"shell_exec_safe","arguments":{"host":"dev-01","command":"echo {ok}"}}}"#;
        let bargs = extract_tool_arguments(braced);
        assert_eq!(bargs.get("command").map(String::as_str), Some("echo {ok}"));
    }

    #[test]
    fn builds_valid_initialize_and_tools_list_frames() {
        let init = build_initialize_response("1", "0.1.0");
        assert!(init.contains("\"protocolVersion\":\"2024-11-05\""));
        let list = build_tools_list_response("2");
        assert!(list.contains("\"name\":\"host_list\""));
        assert!(list.contains("\"name\":\"shell_exec_safe\""));
    }
}
