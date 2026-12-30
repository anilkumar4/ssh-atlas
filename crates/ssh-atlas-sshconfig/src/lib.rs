//! OpenSSH configuration parser and bastion hop graph builder (`TASK-002`, `REQ-003`, `REQ-008`).
//!
//! Supports `Host`, `HostName`, `User`, `Port`, `ProxyJump`, `ProxyCommand`,
//! `IdentityFile`, `IdentitiesOnly`, `StrictHostKeyChecking`, `Match`, and
//! recursive `Include` expansion (with cycle guard) plus `Host *` default inheritance.

use ssh_atlas_core::{AtlasError, ErrorCode};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Resolved transport hint inferred from an OpenSSH host block (`ADR-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportHint {
    /// Use pooled native `russh` multiplexing (`ADR-003`).
    NativeMux,
    /// Delegate to system OpenSSH stdio bridge (`ProxyCommand`, `Match exec`, zero-trust CLI).
    OpenSshStdio,
}

/// Parsed OpenSSH `Host` stanza (zero private key contents ever stored — `SEC-001`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntry {
    /// Host alias pattern from `Host <alias>`.
    pub alias: String,
    /// Concrete `HostName` override (falls back to `alias` when omitted).
    pub hostname: Option<String>,
    /// Remote login user.
    pub user: Option<String>,
    /// TCP port (default `22`).
    pub port: u16,
    /// Ordered `ProxyJump` hops (direct upstream first).
    pub proxy_jump: Vec<String>,
    /// Raw `ProxyCommand` string (if present, triggers [`TransportHint::OpenSshStdio`]).
    pub proxy_command: Option<String>,
    /// Declared `IdentityFile` paths (paths only, never read by parser).
    pub identity_files: Vec<String>,
    /// `StrictHostKeyChecking` posture (default `true` — `SEC-006`).
    pub strict_host_key_checking: bool,
    /// Whether this entry used a `Match` directive requiring OpenSSH evaluation.
    pub has_match_exec: bool,
    /// `Include` patterns encountered before/within config.
    pub include_refs: Vec<String>,
}

impl HostEntry {
    /// Creates a default [`HostEntry`] with fail-closed `strict_host_key_checking = true`.
    #[must_use]
    pub fn new(alias: impl Into<String>) -> Self {
        Self {
            alias: alias.into(),
            hostname: None,
            user: None,
            port: 22,
            proxy_jump: Vec::new(),
            proxy_command: None,
            identity_files: Vec::new(),
            strict_host_key_checking: true,
            has_match_exec: false,
            include_refs: Vec::new(),
        }
    }

    /// Infers whether this host should use native `russh` multiplexing or OpenSSH stdio bridge.
    #[must_use]
    pub fn recommended_transport(&self) -> TransportHint {
        if self.proxy_command.is_some() || self.has_match_exec {
            TransportHint::OpenSshStdio
        } else {
            TransportHint::NativeMux
        }
    }

    /// Returns `true` if the alias contains wildcard characters (`*` or `?`).
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        self.alias.contains('*') || self.alias.contains('?')
    }
}

/// Directed edge in the interactive bastion hop topology graph (`REQ-008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopEdge {
    /// Destination alias being reached.
    pub target: String,
    /// Bastion / jump host alias used to reach `target`.
    pub via: String,
}

/// Parses an OpenSSH config file from disk, expanding `Include` globs safely.
///
/// # Errors
/// Returns [`AtlasError`] if `path` cannot be read or any included file has invalid syntax.
pub fn parse_ssh_config_file(path: &Path) -> Result<Vec<HostEntry>, AtlasError> {
    let mut visited = BTreeSet::new();
    let mut entries = Vec::new();
    parse_file_recursive(path, &mut visited, &mut entries)?;
    apply_wildcard_defaults(&mut entries);
    Ok(entries)
}

fn parse_file_recursive(
    path: &Path,
    visited: &mut BTreeSet<String>,
    out: &mut Vec<HostEntry>,
) -> Result<(), AtlasError> {
    let canon = path.canonicalize().map_or_else(
        |_| path.to_string_lossy().into_owned(),
        |p| p.to_string_lossy().into_owned(),
    );
    if !visited.insert(canon) {
        return Ok(());
    }
    let raw = fs::read_to_string(path).map_err(|err| {
        AtlasError::new(
            ErrorCode::InvalidInput,
            format!("unable to read ssh config '{}': {err}", path.display()),
        )
    })?;
    let parsed = parse_ssh_config_raw(&raw)?;
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut seen_includes = BTreeSet::new();
    for entry in &parsed {
        for inc in &entry.include_refs {
            if seen_includes.insert(inc.clone()) {
                for inc_path in expand_include_pattern(inc, base_dir) {
                    if inc_path.is_file() {
                        parse_file_recursive(&inc_path, visited, out)?;
                    }
                }
            }
        }
    }
    // Also handle top-level Include lines when no Host stanzas follow in this file.
    for line in raw.lines() {
        let trimmed = strip_inline_comment(line).trim();
        if let Some((k, v)) = split_directive(trimmed) {
            if k.eq_ignore_ascii_case("include") && seen_includes.insert(v.trim().to_string()) {
                for inc_path in expand_include_pattern(v.trim(), base_dir) {
                    if inc_path.is_file() {
                        parse_file_recursive(&inc_path, visited, out)?;
                    }
                }
            }
        }
    }
    out.extend(parsed);
    Ok(())
}

fn expand_include_pattern(pattern: &str, base_dir: &Path) -> Vec<PathBuf> {
    let expanded = if let Some(rest) = pattern.strip_prefix("~/") {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_default();
        PathBuf::from(home).join(rest)
    } else if Path::new(pattern).is_absolute() {
        PathBuf::from(pattern)
    } else {
        base_dir.join(pattern)
    };
    let s = expanded.to_string_lossy();
    if !s.contains('*') {
        return vec![expanded];
    }
    let Some(parent) = expanded.parent() else {
        return Vec::new();
    };
    let Some(file_pat) = expanded.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut matches: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| simple_wildcard_match(file_pat, n))
        })
        .collect();
    matches.sort();
    matches
}

fn simple_wildcard_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut rest = text;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(after) = rest.strip_prefix(part) else {
                return false;
            };
            rest = after;
        } else if idx == parts.len() - 1 {
            return rest.ends_with(part);
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

/// Parses OpenSSH config text into ordered [`HostEntry`] definitions, inheriting `Host *` defaults.
///
/// # Errors
/// Returns [`AtlasError`] with [`ErrorCode::InvalidInput`] if a `Port` directive
/// is non-numeric or zero.
pub fn parse_ssh_config(input: &str) -> Result<Vec<HostEntry>, AtlasError> {
    let mut entries = parse_ssh_config_raw(input)?;
    apply_wildcard_defaults(&mut entries);
    Ok(entries)
}

fn parse_ssh_config_raw(input: &str) -> Result<Vec<HostEntry>, AtlasError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut entries: Vec<HostEntry> = Vec::new();
    let mut current_indices: Vec<usize> = Vec::new();
    let mut includes: Vec<String> = Vec::new();
    let mut in_match_block = false;
    let mut match_exec_hosts: Vec<String> = Vec::new();

    for (line_no, raw_line) in input.lines().enumerate() {
        let line = strip_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let Some((key_raw, val_raw)) = split_directive(line) else {
            continue;
        };
        let key = key_raw.to_ascii_lowercase();
        let val = val_raw.trim();

        match key.as_str() {
            "include" => {
                includes.push(val.to_string());
            }
            "host" => {
                in_match_block = false;
                current_indices.clear();
                for alias in val.split_whitespace() {
                    if alias.starts_with('!') {
                        continue;
                    }
                    let mut entry = HostEntry::new(alias);
                    entry.include_refs.clone_from(&includes);
                    if match_exec_hosts
                        .iter()
                        .any(|p| simple_wildcard_match(p, alias))
                    {
                        entry.has_match_exec = true;
                    }
                    let idx = entries.len();
                    entries.push(entry);
                    current_indices.push(idx);
                }
            }
            "match" => {
                // Directives inside `Match ...` apply to the Match block, not the previous Host.
                in_match_block = true;
                current_indices.clear();
                let lower = val.to_ascii_lowercase();
                if lower.contains("exec") {
                    if let Some(host_val) = extract_match_host_pattern(val) {
                        match_exec_hosts.push(host_val.to_string());
                        for e in &mut entries {
                            if simple_wildcard_match(host_val, &e.alias) {
                                e.has_match_exec = true;
                            }
                        }
                    }
                }
            }
            _ => {
                if in_match_block || current_indices.is_empty() {
                    continue;
                }
                apply_directive(&mut entries, &current_indices, &key, val, line_no + 1)?;
            }
        }
    }

    Ok(entries)
}

fn extract_match_host_pattern(val: &str) -> Option<&str> {
    let mut tokens = val.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok.eq_ignore_ascii_case("host") {
            return tokens.next();
        }
    }
    None
}

fn apply_wildcard_defaults(entries: &mut [HostEntry]) {
    let mut default_user: Option<String> = None;
    let mut default_port: Option<u16> = None;
    let mut default_jump: Vec<String> = Vec::new();
    let mut default_proxy_cmd: Option<String> = None;
    let mut default_identities: Vec<String> = Vec::new();
    let mut default_strict: Option<bool> = None;

    for e in entries.iter() {
        if e.alias == "*" {
            if default_user.is_none() {
                default_user.clone_from(&e.user);
            }
            if default_port.is_none() && e.port != 22 {
                default_port = Some(e.port);
            }
            if default_jump.is_empty() && !e.proxy_jump.is_empty() {
                default_jump.clone_from(&e.proxy_jump);
            }
            if default_proxy_cmd.is_none() {
                default_proxy_cmd.clone_from(&e.proxy_command);
            }
            for id in &e.identity_files {
                if !default_identities.contains(id) {
                    default_identities.push(id.clone());
                }
            }
            if default_strict.is_none() && !e.strict_host_key_checking {
                default_strict = Some(false);
            }
        }
    }

    for e in entries.iter_mut() {
        if e.alias == "*" {
            continue;
        }
        if e.user.is_none() {
            e.user.clone_from(&default_user);
        }
        if e.port == 22 {
            if let Some(p) = default_port {
                e.port = p;
            }
        }
        if e.proxy_jump.is_empty() && !default_jump.is_empty() {
            e.proxy_jump.clone_from(&default_jump);
        }
        if e.proxy_command.is_none() {
            e.proxy_command.clone_from(&default_proxy_cmd);
        }
        if e.identity_files.is_empty() && !default_identities.is_empty() {
            e.identity_files.clone_from(&default_identities);
        }
        if e.strict_host_key_checking && default_strict == Some(false) {
            e.strict_host_key_checking = false;
        }
    }
}

fn apply_directive(
    entries: &mut [HostEntry],
    indices: &[usize],
    key: &str,
    val: &str,
    line_num: usize,
) -> Result<(), AtlasError> {
    for &idx in indices {
        let entry = &mut entries[idx];
        match key {
            "hostname" => entry.hostname = Some(val.to_string()),
            "user" => entry.user = Some(val.to_string()),
            "port" => {
                let port: u16 = val.parse().map_err(|_| {
                    AtlasError::new(
                        ErrorCode::InvalidInput,
                        format!("invalid SSH Port '{val}' on line {line_num}"),
                    )
                })?;
                if port == 0 {
                    return Err(AtlasError::new(
                        ErrorCode::InvalidInput,
                        format!("SSH Port cannot be 0 on line {line_num}"),
                    ));
                }
                entry.port = port;
            }
            "proxyjump" => {
                if !val.eq_ignore_ascii_case("none") {
                    entry.proxy_jump = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect();
                }
            }
            "proxycommand" => {
                if val.eq_ignore_ascii_case("none") {
                    entry.proxy_command = None;
                } else {
                    entry.proxy_command = Some(val.to_string());
                }
            }
            "identityfile" => entry.identity_files.push(val.to_string()),
            "stricthostkeychecking" => {
                let lower = val.to_ascii_lowercase();
                // Fail-closed: only explicit "no" disables strict checking.
                entry.strict_host_key_checking = lower != "no";
            }
            _ => {}
        }
    }
    Ok(())
}

/// Builds directed bastion hop edges for visualization and detects `ProxyJump` cycles.
///
/// # Errors
/// Returns [`AtlasError`] with [`ErrorCode::InvalidInput`] if a `ProxyJump` cycle is detected.
pub fn build_hop_graph(entries: &[HostEntry]) -> Result<Vec<HopEdge>, AtlasError> {
    let mut edges = Vec::new();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for entry in entries {
        if entry.is_wildcard() {
            continue;
        }
        let mut prev: Option<String> = None;
        for hop in &entry.proxy_jump {
            let hop_alias = strip_user_prefix(hop).to_string();
            let edge_target = prev.clone().unwrap_or_else(|| entry.alias.clone());
            edges.push(HopEdge {
                target: edge_target.clone(),
                via: hop_alias.clone(),
            });
            adj.entry(edge_target).or_default().push(hop_alias.clone());
            prev = Some(hop_alias);
        }
    }

    for node in adj.keys() {
        let mut visiting = BTreeSet::new();
        let mut visited = BTreeSet::new();
        detect_cycle(node, &adj, &mut visiting, &mut visited)?;
    }

    Ok(edges)
}

fn detect_cycle(
    node: &str,
    adj: &BTreeMap<String, Vec<String>>,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
) -> Result<(), AtlasError> {
    if visited.contains(node) {
        return Ok(());
    }
    if !visiting.insert(node.to_string()) {
        return Err(AtlasError::new(
            ErrorCode::InvalidInput,
            format!("cyclic ProxyJump detected involving host '{node}'"),
        ));
    }
    if let Some(neighbors) = adj.get(node) {
        for next in neighbors {
            detect_cycle(next, adj, visiting, visited)?;
        }
    }
    visiting.remove(node);
    visited.insert(node.to_string());
    Ok(())
}

fn strip_user_prefix(hop: &str) -> &str {
    hop.rsplit_once('@').map_or(hop, |(_, host)| host)
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let split_idx = line.find(|c: char| c.is_ascii_whitespace() || c == '=')?;
    let key = &line[..split_idx];
    let rest = line[split_idx..].trim_start();
    let val = rest.strip_prefix('=').map_or(rest, str::trim_start);
    Some((key, val))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn parses_hosts_proxyjump_and_transport_hints() {
        let cfg = r"
            Include ~/.ssh/config.d/*.conf
            Host bastion
                HostName 203.0.113.10
                User ops
                Port 2222
                IdentityFile ~/.ssh/id_ed25519_sk

            Host prod-web-01
                HostName 10.0.1.25
                User deploy
                ProxyJump ops@bastion

            Host ssm-db
                HostName i-0123456789abcdef0
                ProxyCommand aws ssm start-session --target %h
        ";
        let entries = parse_ssh_config(cfg).expect("valid config");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].port, 2222);
        assert_eq!(entries[0].recommended_transport(), TransportHint::NativeMux);
        assert_eq!(entries[1].proxy_jump, vec!["ops@bastion"]);
        assert!(entries[1].strict_host_key_checking);
        assert_eq!(
            entries[2].recommended_transport(),
            TransportHint::OpenSshStdio
        );
        assert_eq!(entries[0].include_refs, vec!["~/.ssh/config.d/*.conf"]);

        let edges = build_hop_graph(&entries).expect("acyclic graph");
        assert_eq!(
            edges,
            vec![HopEdge {
                target: "prod-web-01".to_string(),
                via: "bastion".to_string(),
            }]
        );
    }

    #[test]
    fn inherits_wildcard_defaults_and_scopes_match_exec() {
        let cfg = r"
            Host *
                User defaultops
                IdentityFile ~/.ssh/id_ed25519

            Host normal-box
                HostName 10.0.0.5

            Match host zt-* exec 'test -f /tmp/x'
                ProxyCommand cloudflared access ssh --hostname %h

            Host zt-api
                HostName api.internal
        ";
        let entries = parse_ssh_config(cfg).expect("valid");
        let normal = entries
            .iter()
            .find(|e| e.alias == "normal-box")
            .expect("normal");
        assert_eq!(normal.user.as_deref(), Some("defaultops"));
        assert!(
            !normal.has_match_exec,
            "Match exec must not leak to preceding Host"
        );
        assert_eq!(normal.recommended_transport(), TransportHint::NativeMux);

        let zt = entries.iter().find(|e| e.alias == "zt-api").expect("zt");
        assert!(zt.has_match_exec);
        assert_eq!(zt.recommended_transport(), TransportHint::OpenSshStdio);
    }

    #[test]
    fn expands_include_files_recursively() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ssh_atlas_sshcfg_{unique}"));
        let inc_dir = dir.join("conf.d");
        fs::create_dir_all(&inc_dir).expect("mkdir");
        fs::write(
            inc_dir.join("prod.conf"),
            "Host prod-inc\n  HostName 10.0.1.9\n",
        )
        .expect("write");
        let main_cfg = dir.join("config");
        fs::write(
            &main_cfg,
            "Include conf.d/*.conf\nHost local-a\n  HostName 127.0.0.1\n",
        )
        .expect("write");

        let entries = parse_ssh_config_file(&main_cfg).expect("parse");
        assert!(entries.iter().any(|e| e.alias == "prod-inc"));
        assert!(entries.iter().any(|e| e.alias == "local-a"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_invalid_or_zero_port() {
        let err = parse_ssh_config("Host bad\n  Port 0\n").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        let err2 = parse_ssh_config("Host bad\n  Port abc\n").unwrap_err();
        assert_eq!(err2.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn detects_proxyjump_cycles() {
        let cfg = r"
            Host a
                ProxyJump b
            Host b
                ProxyJump a
        ";
        let entries = parse_ssh_config(cfg).expect("syntax valid");
        let err = build_hop_graph(&entries).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.message.contains("cyclic ProxyJump"));
    }

    #[test]
    fn defaults_strict_host_key_checking_to_true() {
        let cfg = "Host dev-box\n  StrictHostKeyChecking accept-new\n";
        let entries = parse_ssh_config(cfg).expect("valid");
        assert!(entries[0].strict_host_key_checking);
    }
}
