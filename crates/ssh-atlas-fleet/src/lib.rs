//! Multi-host configuration drift diffing and canary rollout planner
//! (`TASK-011`, `REQ-012`, `TC-18`).

use std::collections::BTreeMap;

/// Drift summary comparing a single remote file across a host group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetDriftReport {
    /// Reference baseline SHA-256 (majority hash or first host hash).
    pub baseline_sha256: String,
    /// Hosts matching the baseline digest.
    pub in_sync: Vec<String>,
    /// Hosts whose SHA-256 diverges from the baseline digest.
    pub drifted: Vec<(String, String)>,
}

/// Computes drift across `(host_alias -> sha256)` pairs using majority-vote baseline.
#[must_use]
pub fn compute_fleet_drift(host_hashes: &BTreeMap<String, String>) -> FleetDriftReport {
    let mut freq: BTreeMap<&str, usize> = BTreeMap::new();
    for hash in host_hashes.values() {
        *freq.entry(hash.as_str()).or_insert(0) += 1;
    }
    let baseline = freq
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0)))
        .map_or_else(String::new, |(h, _)| h.to_string());

    let mut in_sync = Vec::new();
    let mut drifted = Vec::new();
    for (host, hash) in host_hashes {
        if hash == &baseline {
            in_sync.push(host.clone());
        } else {
            drifted.push((host.clone(), hash.clone()));
        }
    }
    FleetDriftReport {
        baseline_sha256: baseline,
        in_sync,
        drifted,
    }
}

/// Outcome of a canary-first rolling execution (`1 -> N`, stop on first error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryPlan {
    /// Hosts that completed and passed post-apply health probes.
    pub succeeded: Vec<String>,
    /// First host that failed (halting rollout).
    pub failed_host: Option<String>,
    /// Remaining hosts untouched because rollout halted.
    pub skipped: Vec<String>,
}

/// Simulates/executes a canary-ordered rollout halting immediately on first failure (`TC-18`).
pub fn run_canary_rollout<F>(hosts: &[String], mut apply_and_probe: F) -> CanaryPlan
where
    F: FnMut(&str) -> bool,
{
    let mut succeeded = Vec::new();
    let mut failed_host = None;
    let mut skipped = Vec::new();

    for (idx, host) in hosts.iter().enumerate() {
        if apply_and_probe(host) {
            succeeded.push(host.clone());
        } else {
            failed_host = Some(host.clone());
            skipped.extend(hosts[idx + 1..].iter().cloned());
            break;
        }
    }
    CanaryPlan {
        succeeded,
        failed_host,
        skipped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_single_drifted_node_in_three_node_fleet() {
        let mut hashes = BTreeMap::new();
        hashes.insert("web-01".to_string(), "sha_ok".to_string());
        hashes.insert("web-02".to_string(), "sha_ok".to_string());
        hashes.insert("web-03".to_string(), "sha_drifted".to_string());

        let report = compute_fleet_drift(&hashes);
        assert_eq!(report.baseline_sha256, "sha_ok");
        assert_eq!(report.in_sync, vec!["web-01", "web-02"]);
        assert_eq!(
            report.drifted,
            vec![("web-03".to_string(), "sha_drifted".to_string())]
        );
    }

    #[test]
    fn canary_halts_immediately_on_first_failure() {
        let hosts = vec![
            "web-01".to_string(),
            "web-02".to_string(),
            "web-03".to_string(),
        ];
        let plan = run_canary_rollout(&hosts, |h| h != "web-01");
        assert_eq!(plan.succeeded, Vec::<String>::new());
        assert_eq!(plan.failed_host.as_deref(), Some("web-01"));
        assert_eq!(plan.skipped, vec!["web-02", "web-03"]);
    }
}
