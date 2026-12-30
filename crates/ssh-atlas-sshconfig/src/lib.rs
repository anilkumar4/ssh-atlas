//! OpenSSH configuration parser and bastion hop graph builder (`TASK-002`, `REQ-003`, `REQ-008`).
//!
//! Supports `Host`, `HostName`, `User`, `Port`, `ProxyJump`, `ProxyCommand`,
//! `IdentityFile`, `IdentitiesOnly`, `StrictHostKeyChecking`, and `Include` metadata,
//! while explicitly detecting wildcard patterns and cyclic `ProxyJump` chains.

use ssh_atlas_core::{AtlasError, ErrorCode};
use std::collections::{BTreeMap, BTreeSet};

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

/// Parses OpenSSH config text into ordered [`HostEntry`] definitions.
///
/// # Errors
/// Returns [`AtlasError`] with [`ErrorCode::InvalidInput`] if a `Port` directive
/// is non-numeric or zero.
pub fn parse_ssh_config(input: &str) -> Result<Vec<HostEntry>, AtlasError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut entries: Vec<HostEntry> = Vec::new();
    let mut current_indices: Vec<usize> = Vec::new();
    let mut includes: Vec<String> = Vec::new();
    let mut pending_match_exec = false;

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
                pending_match_exec = false;
                current_indices.clear();
                for alias in val.split_whitespace() {
                    if alias.starts_with('!') {
                        continue;
                    }
                    let mut entry = HostEntry::new(alias);
                    entry.include_refs.clone_from(&includes);
                    let idx = entries.len();
                    entries.push(entry);
                    current_indices.push(idx);
                }
            }
            "match" => {
                if val.to_ascii_lowercase().contains("exec") {
                    pending_match_exec = true;
                    for &idx in &current_indices {
                        entries[idx].has_match_exec = true;
                    }
                }
            }
            _ => {
                if current_indices.is_empty() {
                    continue;
                }
                apply_directive(
                    &mut entries,
                    &current_indices,
                    &key,
                    val,
                    line_no + 1,
                    pending_match_exec,
                )?;
            }
        }
    }

    Ok(entries)
}

fn apply_directive(
    entries: &mut [HostEntry],
    indices: &[usize],
    key: &str,
    val: &str,
    line_num: usize,
    in_match_exec: bool,
) -> Result<(), AtlasError> {
    for &idx in indices {
        let entry = &mut entries[idx];
        if in_match_exec {
            entry.has_match_exec = true;
        }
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
            // Keep target -> via direction for display.
            edges.push(HopEdge {
                target: edge_target.clone(),
                via: hop_alias.clone(),
            });
            adj.entry(edge_target).or_default().push(hop_alias.clone());
            prev = Some(hop_alias);
        }
    }

    // Cycle check across concrete aliases.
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
