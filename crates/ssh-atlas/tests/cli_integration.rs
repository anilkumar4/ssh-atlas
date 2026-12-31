//! End-to-end CLI & stdio MCP integration tests for `ssh-atlas`.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn atlas_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ssh-atlas")
}

fn temp_ws(label: &str) -> std::path::PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ssh_atlas_it_{label}_{unique}"));
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[test]
fn cli_version_doctor_catalog_and_contract_work() {
    let ws = temp_ws("basics");
    let cfg_dir = ws.join(".ssh-atlas");
    fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
    let policy_path = cfg_dir.join("policy.yaml");
    fs::write(
        &policy_path,
        "schema_version: 2\ntier: policy\nname: it-policy\nhosts:\n  - match: \"prod-*\"\n    env: prod\n    dead_man_switch_sec: 60\n  - match: \"dev-*\"\n    env: dev\n    dead_man_switch_sec: 0\nscope:\n  read_only:\n    - \"/etc/shadow\"\n  require_sudo_preflight:\n    - \"/etc/nginx/**\"\n    - \"/etc/sudoers.d/**\"\nredaction:\n  block_raw_key_reads: true\nallow_exceptions: false\n",
    )
    .expect("write policy");

    let ver = Command::new(atlas_bin())
        .arg("--version")
        .output()
        .expect("version");
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("0.9.1"));

    let cat = Command::new(atlas_bin())
        .args(["mcp", "catalog"])
        .output()
        .expect("catalog");
    assert!(cat.status.success());
    let cat_out = String::from_utf8_lossy(&cat.stdout);
    assert!(cat_out.contains("Typed MCP tools (20)"));
    assert!(cat_out.contains("host_vitals"));
    assert!(cat_out.contains("net_inspect"));

    let pf = Command::new(atlas_bin())
        .args(["preflight", "detect", "/etc/iptables/rules.v4"])
        .output()
        .expect("preflight iptables");
    assert!(pf.status.success());
    let pf_out = String::from_utf8_lossy(&pf.stdout);
    assert!(pf_out.contains("Iptables"));
    assert!(pf_out.contains("lockout_sensitive=true"));

    let chk = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["contract", "check", policy_path.to_str().expect("utf8")])
        .output()
        .expect("contract check");
    assert!(chk.status.success());
    assert!(String::from_utf8_lossy(&chk.stdout).contains("PASS contract 'it-policy'"));

    let doc = Command::new(atlas_bin())
        .current_dir(&ws)
        .arg("doctor")
        .output()
        .expect("doctor");
    assert!(doc.status.success());
    let doc_out = String::from_utf8_lossy(&doc.stdout);
    assert!(doc_out.contains("ssh-atlas doctor"));
    assert!(doc_out.contains("openssh:"));

    // Missing/invalid audit flags must fail closed with INVALID_INPUT.
    let bad_export = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["audit", "export", "--since"])
        .output()
        .expect("bad export");
    assert!(!bad_export.status.success());
    assert!(String::from_utf8_lossy(&bad_export.stderr).contains("INVALID_INPUT"));

    let bad_tail = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["audit", "tail", "--last", "abc"])
        .output()
        .expect("bad tail");
    assert!(!bad_tail.status.success());
    assert!(String::from_utf8_lossy(&bad_tail.stderr).contains("INVALID_INPUT"));

    // CLI approval request -> approve flow works cleanly.
    let req = Command::new(atlas_bin())
        .current_dir(&ws)
        .args([
            "approval",
            "request",
            "--host",
            "prod-web-01",
            "--target",
            "nginx.service",
            "--sha256",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ])
        .output()
        .expect("approval request");
    assert!(req.status.success());
    assert!(String::from_utf8_lossy(&req.stdout).contains("PENDING appr_"));

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn cli_mcp_stdio_roundtrip_and_audit_commands_work() {
    let ws = temp_ws("mcp");
    let cfg_dir = ws.join(".ssh-atlas");
    fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
    fs::write(
        cfg_dir.join("policy.yaml"),
        "schema_version: 2\ntier: policy\nname: it-mcp\nhosts:\n  - match: \"prod-*\"\n    env: prod\n    dead_man_switch_sec: 60\nscope:\n  read_only:\n    - \"/etc/shadow\"\n  require_sudo_preflight:\n    - \"/etc/nginx/**\"\nredaction:\n  block_raw_key_reads: true\nallow_exceptions: false\n",
    )
    .expect("write policy");

    let mut child = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["mcp", "serve", "--workspace", "."])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{"arguments":{"id":99}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell_exec_safe","arguments":{"host":"prod-web-01","command":"id"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"plan_remote_change","arguments":{"host":"prod-web-01","path":"/etc/nginx/nginx.conf","content":"events {}"}}}"#,
        ]
        .join("\n");
        writeln!(stdin, "{input}").expect("write stdin");
    }

    let out = child.wait_with_output().expect("wait mcp");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        4,
        "notification must not emit a response: {stdout}"
    );
    assert!(lines[0].contains("2024-11-05"));
    assert!(lines[1].contains("fs_write_atomic"));
    assert!(lines[1].contains("host_vitals"));
    assert!(lines[1].contains("net_inspect"));
    assert!(lines[2].contains("CONTRACT_VIOLATION"));
    assert!(lines[2].contains("host_vitals"));
    assert!(lines[3].contains("approval_id="));

    let verify = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["audit", "verify"])
        .output()
        .expect("audit verify");
    assert!(verify.status.success());
    assert!(String::from_utf8_lossy(&verify.stdout).contains("verified (2 entries)"));

    let tail = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["audit", "tail", "--host", "prod-web-01", "--last", "1"])
        .output()
        .expect("audit tail");
    assert!(tail.status.success());
    assert!(String::from_utf8_lossy(&tail.stdout).contains("plan_remote_change"));

    let export = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["audit", "export", "--since", "24h"])
        .output()
        .expect("audit export");
    assert!(export.status.success());
    assert!(String::from_utf8_lossy(&export.stdout).contains("plan_remote_change"));

    let appr_line = lines[3];
    let appr_id = appr_line
        .split("approval_id=")
        .nth(1)
        .and_then(|s| s.split(['"', '\\', ' ']).next())
        .expect("approval_id");
    let listed = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["approval", "list"])
        .output()
        .expect("approval list");
    assert!(listed.status.success());
    assert!(String::from_utf8_lossy(&listed.stdout).contains(appr_id));

    let approved = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["approval", "approve", appr_id])
        .output()
        .expect("approval approve");
    assert!(approved.status.success());
    assert!(String::from_utf8_lossy(&approved.stdout).contains("APPROVED"));

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn cli_daemon_lifecycle_and_snapshot_list_work() {
    let ws = temp_ws("daemon");
    let start = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["daemon", "start", "--oneshot"])
        .output()
        .expect("daemon start");
    assert!(start.status.success());
    assert!(String::from_utf8_lossy(&start.stdout).contains("ssh-atlasd ready"));

    let status = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["daemon", "status"])
        .output()
        .expect("daemon status");
    assert!(status.status.success());
    let status_out = String::from_utf8_lossy(&status.stdout);
    assert!(
        status_out.contains("stale_pid") || status_out.contains("running"),
        "unexpected daemon status: {status_out}"
    );

    let stop = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["daemon", "stop"])
        .output()
        .expect("daemon stop");
    assert!(stop.status.success());

    let snaps = Command::new(atlas_bin())
        .current_dir(&ws)
        .args(["snapshot", "list"])
        .output()
        .expect("snapshot list");
    assert!(snaps.status.success());

    let _ = fs::remove_dir_all(&ws);
}
