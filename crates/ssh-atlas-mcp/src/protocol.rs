//! Zero-dependency RFC 8259 JSON parser and MCP JSON-RPC 2.0 stdio protocol helpers
//! (`TASK-009`, `REQ-009`, `ADR-006`, `SEC-001`, `SEC-002`).

use crate::TOOL_CATALOG;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Supported MCP protocol revision.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Minimal typed JSON value produced by the structural parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// JSON number preserved as raw literal text.
    Number(String),
    /// Decoded JSON string.
    String(String),
    /// JSON array.
    Array(Vec<Self>),
    /// JSON object preserving key order deterministically.
    Object(BTreeMap<String, Self>),
}

impl JsonValue {
    /// Returns the inner string if this value is [`JsonValue::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Looks up an object field by exact key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }

    /// Renders a scalar JSON value as plain string text (`Number`/`Bool` unquoted).
    #[must_use]
    pub fn to_arg_string(&self) -> Option<String> {
        match self {
            Self::String(s) => Some(s.clone()),
            Self::Number(n) => Some(n.clone()),
            Self::Bool(b) => Some(b.to_string()),
            Self::Null | Self::Array(_) | Self::Object(_) => None,
        }
    }
}

/// Parsed JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonRpcRequest {
    /// Raw JSON `id` literal (`1`, `"abc"`, or `null`); `None` for notifications.
    pub id_literal: Option<String>,
    /// Top-level JSON-RPC `method`.
    pub method: String,
    /// Optional top-level `params` object.
    pub params: Option<BTreeMap<String, JsonValue>>,
}

/// Parses a single JSON text into a [`JsonValue`].
#[must_use]
pub fn parse_json(input: &str) -> Option<JsonValue> {
    let mut parser = JsonParser {
        input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos == parser.bytes.len() {
        Some(val)
    } else {
        None
    }
}

/// Parses a JSON-RPC 2.0 request line structurally (prevents key-shadowing inside `arguments`).
#[must_use]
pub fn parse_jsonrpc_request(line: &str) -> Option<JsonRpcRequest> {
    let JsonValue::Object(root) = parse_json(line)? else {
        return None;
    };
    let method = root.get("method")?.as_str()?.to_string();
    let id_literal = match root.get("id") {
        Some(JsonValue::Number(n)) => Some(n.clone()),
        Some(JsonValue::String(s)) => Some(format!("\"{}\"", json_escape(s))),
        Some(JsonValue::Null) => Some("null".to_string()),
        _ => None,
    };
    let params = match root.get("params") {
        Some(JsonValue::Object(map)) => Some(map.clone()),
        _ => None,
    };
    Some(JsonRpcRequest {
        id_literal,
        method,
        params,
    })
}

struct JsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Option<JsonValue> {
        self.skip_ws();
        let &b = self.bytes.get(self.pos)?;
        match b {
            b'"' => self.parse_string().map(JsonValue::String),
            b'{' => self.parse_object().map(JsonValue::Object),
            b'[' => self.parse_array().map(JsonValue::Array),
            b't' => self
                .consume_literal(b"true")
                .then_some(JsonValue::Bool(true)),
            b'f' => self
                .consume_literal(b"false")
                .then_some(JsonValue::Bool(false)),
            b'n' => self.consume_literal(b"null").then_some(JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            _ => None,
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> bool {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let slice = &self.input[self.pos..];
            let ch = slice.chars().next()?;
            self.pos += ch.len_utf8();
            match ch {
                '"' => return Some(out),
                '\\' => {
                    let esc_slice = &self.input[self.pos..];
                    let esc = esc_slice.chars().next()?;
                    self.pos += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hex = self.input.get(self.pos..self.pos + 4)?;
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16).ok()?;
                            out.push(char::from_u32(code)?);
                        }
                        _ => return None,
                    }
                }
                c if c.is_control() => return None,
                c => out.push(c),
            }
        }
        None
    }

    fn parse_number(&mut self) -> Option<String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let mut saw_digit = false;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                saw_digit = true;
                self.pos += 1;
            } else {
                break;
            }
        }
        if !saw_digit {
            return None;
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            let mut frac_digits = false;
            while let Some(&b) = self.bytes.get(self.pos) {
                if b.is_ascii_digit() {
                    frac_digits = true;
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if !frac_digits {
                return None;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let mut exp_digits = false;
            while let Some(&b) = self.bytes.get(self.pos) {
                if b.is_ascii_digit() {
                    exp_digits = true;
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if !exp_digits {
                return None;
            }
        }
        Some(self.input[start..self.pos].to_string())
    }

    fn parse_array(&mut self) -> Option<Vec<JsonValue>> {
        self.pos += 1; // skip '['
        let mut arr = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Some(arr);
        }
        loop {
            arr.push(self.parse_value()?);
            self.skip_ws();
            match self.bytes.get(self.pos)? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(arr);
                }
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self) -> Option<BTreeMap<String, JsonValue>> {
        self.pos += 1; // skip '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Some(map);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return None;
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.bytes.get(self.pos)? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(map);
                }
                _ => return None,
            }
        }
    }
}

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

/// Extracts a top-level string field (or `params.name`) using structural JSON parsing.
#[must_use]
pub fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let req = parse_jsonrpc_request(json)?;
    if key == "method" {
        return Some(req.method);
    }
    req.params?.get(key)?.as_str().map(ToString::to_string)
}

/// Extracts the top-level JSON-RPC `id` literal (`1`, `"abc"`, or `null`).
#[must_use]
pub fn extract_json_id(json: &str) -> Option<String> {
    parse_jsonrpc_request(json)?.id_literal
}

/// Extracts scalar arguments from `params.arguments` inside a `tools/call` payload.
#[must_use]
pub fn extract_tool_arguments(json: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(req) = parse_jsonrpc_request(json) else {
        return map;
    };
    let Some(JsonValue::Object(args)) = req.params.and_then(|mut p| p.remove("arguments")) else {
        return map;
    };
    for (k, v) in args {
        if let Some(s) = v.to_arg_string() {
            map.insert(k, s);
        }
    }
    map
}

/// Builds the MCP `initialize` response payload advertising tool capability.
#[must_use]
pub fn build_initialize_response(id_literal: &str, version: &str) -> String {
    let safe_ver = json_escape(version);
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_literal},"result":{{"protocolVersion":"{MCP_PROTOCOL_VERSION}","capabilities":{{"tools":{{"listChanged":false}}}},"serverInfo":{{"name":"ssh-atlas","version":"{safe_ver}"}}}}}}"#
    )
}

/// Builds the MCP `tools/list` response with exact JSON Schemas for all 20 tools.
#[must_use]
pub fn build_tools_list_response(id_literal: &str) -> String {
    let mut items = Vec::with_capacity(TOOL_CATALOG.len());
    for tool in TOOL_CATALOG {
        let name = json_escape(tool.name);
        let desc = json_escape(tool.summary);
        let schema = match tool.name {
            "host_list" | "host_graph" => r#"{"type":"object","properties":{}}"#,
            "fs_list" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"path":{"type":"string"}},"required":["host","path"]}"#
            }
            "fs_read_range" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"path":{"type":"string"},"offset":{"type":"integer"},"max_bytes":{"type":"integer"}},"required":["host","path"]}"#
            }
            "fs_diff" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"path":{"type":"string"},"proposed_content":{"type":"string"},"snapshot_id":{"type":"string"}},"required":["host","path"]}"#
            }
            "plan_remote_change" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"path":{"type":"string"},"content":{"type":"string"},"use_sudo":{"type":"boolean"}},"required":["host","path"]}"#
            }
            "fs_write_atomic" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"path":{"type":"string"},"content":{"type":"string"},"expected_sha256":{"type":"string"},"use_sudo":{"type":"boolean"},"approval_id":{"type":"string"}},"required":["host","path","content","expected_sha256"]}"#
            }
            "verify_remote_contract" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"snapshot_id":{"type":"string"}},"required":["host"]}"#
            }
            "rollback_remote_snapshot" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"snapshot_id":{"type":"string"},"approval_id":{"type":"string"}},"required":["host","snapshot_id"]}"#
            }
            "service_status" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"unit":{"type":"string"},"mode":{"type":"string","enum":["units","timers","show","snap"]}},"required":["host"]}"#
            }
            "service_action" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"unit":{"type":"string"},"action":{"type":"string","enum":["status","start","stop","restart","reload"]},"approval_id":{"type":"string"}},"required":["host","unit","action"]}"#
            }
            "journal_tail" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"unit":{"type":"string"},"lines":{"type":"integer"},"kernel_only":{"type":"boolean"},"boot_offset":{"type":"integer"}},"required":["host"]}"#
            }
            "container_list" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"runtime":{"type":"string","enum":["docker","podman"]}},"required":["host"]}"#
            }
            "container_logs" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"runtime":{"type":"string","enum":["docker","podman"]},"id":{"type":"string"},"tail":{"type":"integer"}},"required":["host","id"]}"#
            }
            "shell_exec_safe" => {
                r#"{"type":"object","properties":{"host":{"type":"string"},"command":{"type":"string"}},"required":["host","command"]}"#
            }
            _ => r#"{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}"#,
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
    fn parses_mcp_tools_call_request_fields_and_prevents_shadowing() {
        let req = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"plan_remote_change","arguments":{"host":"prod-web-01","path":"/etc/nginx/nginx.conf","name":"shadowed"}}}"#;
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

        // Notification with nested "id" inside arguments must NOT be misclassified as a request.
        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{"arguments":{"id":999}}}"#;
        assert_eq!(extract_json_id(notif), None);

        // Unicode escape decoding & braces inside string.
        let braced = r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"shell_exec_safe","arguments":{"host":"dev-01","command":"echo {ok} \u0041"}}}"#;
        let bargs = extract_tool_arguments(braced);
        assert_eq!(
            bargs.get("command").map(String::as_str),
            Some("echo {ok} A")
        );
    }

    #[test]
    fn builds_valid_initialize_and_exact_tools_list_schemas() {
        let init = build_initialize_response("1", "0.7.0");
        assert!(init.contains("\"protocolVersion\":\"2024-11-05\""));
        let list = build_tools_list_response("2");
        assert!(parse_json(&list).is_some(), "tools/list must be valid JSON");
        assert!(list.contains("\"expected_sha256\""));
        assert!(list.contains("\"snapshot_id\""));
        assert!(list.contains("\"approval_id\""));
        assert!(list.contains("\"runtime\""));
        assert!(list.contains("\"host_vitals\""));
        assert!(list.contains("\"net_inspect\""));
        assert!(list.contains("\"kernel_only\""));
        assert!(list.contains("\"boot_offset\""));
        assert!(parse_json("1.").is_none(), "trailing decimal rejected");
        assert!(parse_json("1e").is_none(), "empty exponent rejected");
    }
}
