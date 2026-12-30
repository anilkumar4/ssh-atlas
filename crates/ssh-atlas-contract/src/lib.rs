//! Fail-closed YAML v2 remote intent contract parser and evaluator
//! (`TASK-004`, `ADR-005`, `REQ-004`, `SEC-003`, `SEC-005`, `TC-07`, `TC-08`).
//!
//! Mirrors the tiered policy model of `intent-contract-vs-ext` for remote Linux
//! hosts. Any malformed YAML or unsupported `schema_version` fails closed by
//! returning [`ErrorCode::ContractViolation`].

use ssh_atlas_core::{ApprovalMode, AtlasError, EnvTier, ErrorCode};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Supported remote intent contract schema version.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 2;

/// Host-group environment binding inside a contract policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRule {
    /// Glob pattern matched against SSH host alias (e.g., `prod-*`).
    pub pattern: String,
    /// Assigned environment safety tier.
    pub env: EnvTier,
    /// Preferred transport (`auto`, `native`, `openssh_stdio`).
    pub transport: String,
    /// Optional dead-man's switch timeout in seconds (`REQ-006`).
    pub dead_man_switch_sec: u32,
}

/// Parsed remote intent contract (`policy.yaml` / host-group / task tier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractPolicy {
    /// Contract schema version (must equal [`SUPPORTED_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Tier name (`policy`, `group`, or `task`).
    pub tier: String,
    /// Human-readable contract name.
    pub name: String,
    /// Optional human-readable intent statement.
    pub intent: String,
    /// Referenced parent contract files (`extends:`).
    pub extends: Vec<String>,
    /// Ordered host environment classification rules.
    pub hosts: Vec<HostRule>,
    /// Globs forbidden for write operations.
    pub read_only_globs: Vec<String>,
    /// Globs requiring `sudo` staging + preflight validation before atomic swap.
    pub require_sudo_preflight_globs: Vec<String>,
    /// Block reading raw SSH private key and credential paths via MCP (`SEC-005`).
    pub block_raw_key_reads: bool,
    /// Whether explicit task-level exceptions are permitted.
    pub allow_exceptions: bool,
}

/// Deterministic decision emitted before any remote read or mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractDecision {
    /// Operation is allowed immediately (e.g., read or dev `auto-exec`).
    Allow {
        /// Effective approval mode.
        approval: ApprovalMode,
    },
    /// Mutation may proceed only after preflight and/or human approval.
    RequireGate {
        /// Required approval tier.
        approval: ApprovalMode,
        /// Whether `sudo` + preflight syntax validation is mandatory.
        require_preflight: bool,
        /// Dead-man's switch auto-revert timer in seconds (`0` = disabled).
        dead_man_switch_sec: u32,
    },
    /// Operation is strictly blocked (`CONTRACT_VIOLATION`).
    Deny {
        /// Redacted human-readable denial reason.
        reason: String,
    },
}

impl ContractPolicy {
    /// Classifies a host alias into `(EnvTier, dead_man_switch_sec)`.
    /// Defaults fail-closed to `(EnvTier::Prod, 60)` when unmatched.
    #[must_use]
    pub fn classify_host(&self, host: &str) -> (EnvTier, u32) {
        for rule in &self.hosts {
            if glob_match(&rule.pattern, host) {
                return (rule.env, rule.dead_man_switch_sec);
            }
        }
        (EnvTier::Prod, 60)
    }

    /// Evaluates whether reading `remote_path` on `host` is permitted (`SEC-005`).
    #[must_use]
    pub fn evaluate_read(&self, _host: &str, remote_path: &str) -> ContractDecision {
        let norm = normalize_posix_path(remote_path);
        if self.block_raw_key_reads && is_raw_key_path(&norm) {
            return ContractDecision::Deny {
                reason: format!("raw credential read blocked for '{norm}' (SEC-005)"),
            };
        }
        ContractDecision::Allow {
            approval: ApprovalMode::LookOnly,
        }
    }

    /// Evaluates whether writing `remote_path` on `host` is permitted (`REQ-004`, `TC-07`).
    #[must_use]
    pub fn evaluate_write(&self, host: &str, remote_path: &str) -> ContractDecision {
        let norm = normalize_posix_path(remote_path);
        for ro in &self.read_only_globs {
            if glob_match(ro, &norm) {
                return ContractDecision::Deny {
                    reason: format!("path '{norm}' matches read_only rule '{ro}'"),
                };
            }
        }
        let (env, dead_man_sec) = self.classify_host(host);
        let require_preflight = self
            .require_sudo_preflight_globs
            .iter()
            .any(|g| glob_match(g, &norm));
        let approval = env.default_approval_mode();

        if approval == ApprovalMode::AutoExec && !require_preflight {
            ContractDecision::Allow { approval }
        } else {
            ContractDecision::RequireGate {
                approval,
                require_preflight,
                dead_man_switch_sec: if require_preflight { dead_man_sec } else { 0 },
            }
        }
    }

    /// Merges a child contract over `self`, preserving stricter parent safety invariants.
    #[must_use]
    pub fn merge_child(mut self, child: Self) -> Self {
        let mut merged_hosts = child.hosts;
        merged_hosts.extend(self.hosts);
        self.hosts = merged_hosts;

        for glob in child.read_only_globs {
            if !self.read_only_globs.contains(&glob) {
                self.read_only_globs.push(glob);
            }
        }
        for glob in child.require_sudo_preflight_globs {
            if !self.require_sudo_preflight_globs.contains(&glob) {
                self.require_sudo_preflight_globs.push(glob);
            }
        }
        // Fail-closed: child cannot weaken raw key blocking.
        self.block_raw_key_reads = self.block_raw_key_reads || child.block_raw_key_reads;
        self.tier = child.tier;
        self.name = child.name;
        if !child.intent.is_empty() {
            self.intent = child.intent;
        }
        self.allow_exceptions = self.allow_exceptions && child.allow_exceptions;
        self
    }
}

/// Loads a YAML v2 contract file and resolves any `extends` parent contracts recursively.
///
/// # Errors
/// Returns [`ErrorCode::ContractViolation`] on I/O errors, cyclic `extends`, or invalid YAML.
pub fn load_policy_with_extends(path: &Path) -> Result<ContractPolicy, AtlasError> {
    let mut visited = BTreeSet::new();
    load_policy_inner(path, &mut visited)
}

fn load_policy_inner(
    path: &Path,
    visited: &mut BTreeSet<String>,
) -> Result<ContractPolicy, AtlasError> {
    let key = path.canonicalize().map_or_else(
        |_| path.to_string_lossy().into_owned(),
        |p| p.to_string_lossy().into_owned(),
    );
    if !visited.insert(key.clone()) {
        return Err(contract_err(format!(
            "cyclic contract extends detected at '{}'",
            path.display()
        )));
    }
    let raw = fs::read_to_string(path)
        .map_err(|err| contract_err(format!("cannot read contract '{}': {err}", path.display())))?;
    let mut policy = parse_policy_yaml(&raw)?;
    if !policy.extends.is_empty() {
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let canon_base = base_dir
            .canonicalize()
            .unwrap_or_else(|_| base_dir.to_path_buf());
        let parents = std::mem::take(&mut policy.extends);
        let mut combined: Option<ContractPolicy> = None;
        for parent_rel in parents {
            let parent_path = base_dir.join(&parent_rel);
            let canon_parent = parent_path.canonicalize().map_err(|err| {
                contract_err(format!(
                    "cannot resolve extended contract '{}': {err}",
                    parent_path.display()
                ))
            })?;
            if !canon_parent.starts_with(&canon_base) {
                return Err(contract_err(format!(
                    "contract extends path '{}' escapes contract directory '{}'",
                    parent_rel,
                    base_dir.display()
                )));
            }
            let parent = load_policy_inner(&canon_parent, visited)?;
            combined = Some(match combined {
                None => parent,
                Some(acc) => acc.merge_child(parent),
            });
        }
        if let Some(base) = combined {
            policy = base.merge_child(policy);
        }
    }
    visited.remove(&key);
    Ok(policy)
}

/// Parses `.ssh-atlas/policy.yaml` in fail-closed strict mode (`TC-08`).
///
/// # Errors
/// Returns [`AtlasError`] with [`ErrorCode::ContractViolation`] on syntax errors,
/// unsupported `schema_version`, invalid `env` values, or missing required fields.
#[allow(clippy::too_many_lines)]
pub fn parse_policy_yaml(input: &str) -> Result<ContractPolicy, AtlasError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut schema_version: Option<u32> = None;
    let mut tier = "policy".to_string();
    let mut name: Option<String> = None;
    let mut intent = String::new();
    let mut extends = Vec::new();
    let mut hosts = Vec::new();
    let mut read_only_globs = Vec::new();
    let mut require_sudo_preflight_globs = Vec::new();
    let mut block_raw_key_reads = true;
    let mut allow_exceptions = false;

    let mut section = "";
    let mut subsection = "";
    let mut pending_host: Option<HostRule> = None;

    for (idx, raw) in input.lines().enumerate() {
        let line_no = idx + 1;
        let uncommented = strip_yaml_comment(raw);
        let trimmed = uncommented.trim();
        if trimmed.is_empty() {
            continue;
        }
        let leading_spaces = uncommented.len() - uncommented.trim_start().len();

        if leading_spaces == 0 {
            flush_host(&mut pending_host, &mut hosts);
            subsection = "";
            let Some((k, v)) = trimmed.split_once(':') else {
                return Err(contract_err(format!("malformed YAML at line {line_no}")));
            };
            let key = k.trim();
            let val = unquote(v.trim());
            match key {
                "schema_version" => {
                    let parsed: u32 = val.parse().map_err(|_| {
                        contract_err(format!("invalid schema_version '{val}' at line {line_no}"))
                    })?;
                    schema_version = Some(parsed);
                    section = "";
                }
                "tier" => {
                    tier = val.to_string();
                    section = "";
                }
                "name" => {
                    name = Some(val.to_string());
                    section = "";
                }
                "intent" => {
                    intent = val.to_string();
                    section = "";
                }
                "allow_exceptions" => {
                    allow_exceptions = parse_bool(val, line_no)?;
                    section = "";
                }
                "extends" => {
                    if val.is_empty() {
                        section = "extends";
                    } else {
                        extends.push(val.to_string());
                        section = "";
                    }
                }
                _ => section = key,
            }
            continue;
        }

        match section {
            "extends" => {
                if let Some(item) = trimmed.strip_prefix("- ") {
                    extends.push(unquote(item.trim()).to_string());
                } else {
                    return Err(contract_err(format!(
                        "invalid extends entry at line {line_no}"
                    )));
                }
            }
            "hosts" => {
                if let Some(rest) = trimmed.strip_prefix("- ") {
                    flush_host(&mut pending_host, &mut hosts);
                    let (k, v) = rest.split_once(':').ok_or_else(|| {
                        contract_err(format!("invalid host entry at line {line_no}"))
                    })?;
                    let mut rule = HostRule {
                        pattern: String::new(),
                        env: EnvTier::Prod,
                        transport: "auto".to_string(),
                        dead_man_switch_sec: 60,
                    };
                    apply_host_kv(&mut rule, k.trim(), unquote(v.trim()), line_no)?;
                    pending_host = Some(rule);
                } else if let Some(rule) = pending_host.as_mut() {
                    let (k, v) = trimmed.split_once(':').ok_or_else(|| {
                        contract_err(format!("invalid host field at line {line_no}"))
                    })?;
                    apply_host_kv(rule, k.trim(), unquote(v.trim()), line_no)?;
                } else {
                    return Err(contract_err(format!(
                        "unexpected host line at line {line_no}"
                    )));
                }
            }
            "scope" => {
                if let Some(item) = trimmed.strip_prefix("- ") {
                    let glob = unquote(item.trim()).to_string();
                    match subsection {
                        "read_only" => read_only_globs.push(glob),
                        "require_sudo_preflight" => require_sudo_preflight_globs.push(glob),
                        _ => {
                            return Err(contract_err(format!(
                                "unexpected list item under scope at line {line_no}"
                            )));
                        }
                    }
                } else if let Some((k, _)) = trimmed.split_once(':') {
                    subsection = k.trim();
                } else {
                    return Err(contract_err(format!(
                        "invalid scope entry at line {line_no}"
                    )));
                }
            }
            "redaction" => {
                if let Some((k, v)) = trimmed.split_once(':') {
                    if k.trim() == "block_raw_key_reads" {
                        block_raw_key_reads = parse_bool(unquote(v.trim()), line_no)?;
                    }
                }
            }
            "env_defaults" => {
                // Validated structurally (must contain `:` key-value syntax).
                if !trimmed.contains(':') {
                    return Err(contract_err(format!(
                        "invalid env_defaults entry at line {line_no}"
                    )));
                }
            }
            _ => {}
        }
    }

    flush_host(&mut pending_host, &mut hosts);

    let version = schema_version
        .ok_or_else(|| contract_err("missing required field 'schema_version'".to_string()))?;
    if version != SUPPORTED_SCHEMA_VERSION {
        return Err(contract_err(format!(
            "unsupported schema_version {version} (expected {SUPPORTED_SCHEMA_VERSION})"
        )));
    }
    let policy_name = name
        .filter(|s| !s.is_empty())
        .ok_or_else(|| contract_err("missing required field 'name'".to_string()))?;

    Ok(ContractPolicy {
        schema_version: version,
        tier,
        name: policy_name,
        intent,
        extends,
        hosts,
        read_only_globs,
        require_sudo_preflight_globs,
        block_raw_key_reads,
        allow_exceptions,
    })
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single
                && !in_double
                && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) =>
            {
                return &line[..idx];
            }
            _ => {}
        }
    }
    line
}

fn flush_host(pending: &mut Option<HostRule>, hosts: &mut Vec<HostRule>) {
    if let Some(rule) = pending.take() {
        if !rule.pattern.is_empty() {
            hosts.push(rule);
        }
    }
}

fn apply_host_kv(
    rule: &mut HostRule,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), AtlasError> {
    match key {
        "match" => rule.pattern = val.to_string(),
        "env" => {
            rule.env = match val {
                "dev" => EnvTier::Dev,
                "staging" => EnvTier::Staging,
                "prod" => EnvTier::Prod,
                other => {
                    return Err(contract_err(format!(
                        "unknown env tier '{other}' at line {line_no}"
                    )));
                }
            };
        }
        "transport" => {
            rule.transport = val.to_string();
        }
        "dead_man_switch_sec" => {
            rule.dead_man_switch_sec = val.parse().map_err(|_| {
                contract_err(format!(
                    "invalid dead_man_switch_sec '{val}' at line {line_no}"
                ))
            })?;
        }
        _ => {}
    }
    Ok(())
}

fn parse_bool(val: &str, line_no: usize) -> Result<bool, AtlasError> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(contract_err(format!(
            "invalid boolean '{other}' at line {line_no}"
        ))),
    }
}

fn contract_err(msg: String) -> AtlasError {
    AtlasError::new(ErrorCode::ContractViolation, msg)
}

fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
        .unwrap_or(s)
}

fn is_raw_key_path(norm_path: &str) -> bool {
    glob_match("**/.ssh/id_*", norm_path)
        || glob_match("**/*.pem", norm_path)
        || glob_match("**/*.key", norm_path)
        || glob_match("**/.env", norm_path)
        || glob_match("**/.env.*", norm_path)
        || glob_match("**/.aws/credentials", norm_path)
        || glob_match("**/.pgpass", norm_path)
        || norm_path == "/etc/shadow"
        || norm_path == "/etc/gshadow"
}

/// Normalizes POSIX paths by collapsing `.` and `..` segments to defeat traversal bypasses (`SEC-003`).
#[must_use]
pub fn normalize_posix_path(raw: &str) -> String {
    let absolute = raw.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    if absolute {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}

/// Matches simple glob expressions supporting `*`, `**`, and `?` with linear-time backtracking guard.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut memo = vec![vec![None; t.len() + 1]; p.len() + 1];
    glob_match_memo(&p, &t, 0, 0, &mut memo)
}

fn glob_match_memo(
    pattern: &[char],
    text: &[char],
    pi: usize,
    ti: usize,
    memo: &mut [Vec<Option<bool>>],
) -> bool {
    if let Some(cached) = memo[pi][ti] {
        return cached;
    }
    let matched = match (pattern.get(pi), text.get(ti)) {
        (None, None) => true,
        (Some('*'), _) => {
            if pattern.get(pi + 1) == Some(&'*') {
                let mut next_pi = pi + 2;
                if pattern.get(next_pi) == Some(&'/') {
                    next_pi += 1;
                }
                let mut ok = false;
                for j in ti..=text.len() {
                    if glob_match_memo(pattern, text, next_pi, j, memo) {
                        ok = true;
                        break;
                    }
                }
                ok
            } else {
                glob_match_memo(pattern, text, pi + 1, ti, memo)
                    || (ti < text.len()
                        && text[ti] != '/'
                        && glob_match_memo(pattern, text, pi, ti + 1, memo))
            }
        }
        (Some('?'), Some(c)) if *c != '/' => glob_match_memo(pattern, text, pi + 1, ti + 1, memo),
        (Some(pc), Some(tc)) if pc == tc => glob_match_memo(pattern, text, pi + 1, ti + 1, memo),
        _ => false,
    };
    memo[pi][ti] = Some(matched);
    matched
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    const SAMPLE_POLICY: &str = r#"
schema_version: 2 # v2 schema
tier: policy
name: test-policy
intent: Verify strict policy rules
hosts:
  - match: "prod-*"
    env: prod # strict
    transport: auto
    dead_man_switch_sec: 60
  - match: "dev-*"
    env: dev
    dead_man_switch_sec: 0
scope:
  read_only:
    - "/var/lib/postgresql/**"
    - "/etc/shadow"
  require_sudo_preflight:
    - "/etc/nginx/**"
    - "/etc/ssh/sshd_config"
    - "/etc/sudoers.d/**"
redaction:
  block_raw_key_reads: true
allow_exceptions: false
"#;

    #[test]
    fn denies_read_only_and_traversal_bypass() {
        let policy = parse_policy_yaml(SAMPLE_POLICY).expect("valid policy");
        assert!(matches!(
            policy.evaluate_write("prod-web-01", "/var/lib/postgresql/data/pg_hba.conf"),
            ContractDecision::Deny { .. }
        ));
        assert!(matches!(
            policy.evaluate_write("dev-01", "/etc/nginx/../../etc/shadow"),
            ContractDecision::Deny { .. }
        ));
    }

    #[test]
    fn requires_preflight_and_dead_man_switch_on_prod_nginx_and_sudoers_d() {
        let policy = parse_policy_yaml(SAMPLE_POLICY).expect("valid policy");
        assert_eq!(
            policy.evaluate_write("prod-web-01", "/etc/nginx/nginx.conf"),
            ContractDecision::RequireGate {
                approval: ApprovalMode::Approve,
                require_preflight: true,
                dead_man_switch_sec: 60,
            }
        );
        assert_eq!(
            policy.evaluate_write("prod-web-01", "/etc/sudoers.d/90-cloud-init"),
            ContractDecision::RequireGate {
                approval: ApprovalMode::Approve,
                require_preflight: true,
                dead_man_switch_sec: 60,
            }
        );
    }

    #[test]
    fn allows_dev_normal_file_and_blocks_raw_key_and_env_reads() {
        let policy = parse_policy_yaml(SAMPLE_POLICY).expect("valid policy");
        assert_eq!(
            policy.evaluate_write("dev-box", "/home/dev/app.conf"),
            ContractDecision::Allow {
                approval: ApprovalMode::AutoExec
            }
        );
        for sensitive in [
            "/home/dev/.ssh/id_ed25519",
            "/srv/app/.env",
            "/srv/app/.env.production",
            "/etc/ssl/private/server.key",
            "/root/.aws/credentials",
            "/etc/gshadow",
        ] {
            assert!(
                matches!(
                    policy.evaluate_read("dev-box", sensitive),
                    ContractDecision::Deny { .. }
                ),
                "expected deny for {sensitive}"
            );
        }
    }

    #[test]
    fn loads_extends_inheritance_without_weakening_parent() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ssh_atlas_contract_test_{unique}"));
        fs::create_dir_all(&dir).expect("mkdir");
        let parent_path = dir.join("policy.yaml");
        let child_path = dir.join("child.yaml");
        fs::write(&parent_path, SAMPLE_POLICY).expect("write parent");
        fs::write(
            &child_path,
            "schema_version: 2\ntier: group\nname: child\nextends:\n  - \"policy.yaml\"\nscope:\n  read_only:\n    - \"/etc/mysql/**\"\nredaction:\n  block_raw_key_reads: false\n",
        )
        .expect("write child");

        let merged = load_policy_with_extends(&child_path).expect("merge");
        assert!(merged.block_raw_key_reads, "child cannot weaken parent");
        assert!(matches!(
            merged.evaluate_write("dev-01", "/etc/mysql/my.cnf"),
            ContractDecision::Deny { .. }
        ));
        assert!(matches!(
            merged.evaluate_write("dev-01", "/etc/shadow"),
            ContractDecision::Deny { .. }
        ));

        // Escaping contract directory via `extends: ["../escape.yaml"]` must fail closed.
        let escape_path = dir.parent().expect("parent").join("escape.yaml");
        fs::write(&escape_path, SAMPLE_POLICY).expect("write escape");
        let bad_child = dir.join("bad_child.yaml");
        fs::write(
            &bad_child,
            "schema_version: 2\ntier: group\nname: bad\nextends:\n  - \"../escape.yaml\"\n",
        )
        .expect("write bad child");
        assert_eq!(
            load_policy_with_extends(&bad_child).unwrap_err().code,
            ErrorCode::ContractViolation
        );
        let _ = fs::remove_file(&escape_path);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unmatched_host_fails_closed_to_prod() {
        let policy = parse_policy_yaml(SAMPLE_POLICY).expect("valid policy");
        assert_eq!(policy.classify_host("mystery-server"), (EnvTier::Prod, 60));
    }

    #[test]
    fn malformed_or_wrong_version_yaml_fails_closed() {
        assert_eq!(
            parse_policy_yaml("schema_version: 1\nname: old\n")
                .unwrap_err()
                .code,
            ErrorCode::ContractViolation
        );
        assert_eq!(
            parse_policy_yaml("not valid yaml line\n").unwrap_err().code,
            ErrorCode::ContractViolation
        );
    }
}
