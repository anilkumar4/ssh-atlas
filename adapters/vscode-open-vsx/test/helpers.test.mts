import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  checkDevModeResources,
  classifyGroup,
  escapeHtml,
  isSafeHostTarget,
  joinPosix,
  parseApprovalTickets,
  parseDevModeStatus,
  parseVitalsReport,
  requiresProdConfirmation,
  resolveBinaryPath,
  sha256Hex,
  validateAddHostPayload,
  validateDevModePayload,
} from "../src/helpers.ts";
import {
  buildDebugLaunchConfig,
  buildRemoteTaskCommand,
  parseGitStatusPorcelain,
  parseGitStatusSplit,
  posixQuote,
} from "../src/workspace_bridge.ts";

describe("ssh-atlas VS Code adapter helpers", () => {
  it("blocks option injection and shell metacharacters in host targets", () => {
    assert.equal(isSafeHostTarget("-oProxyCommand=evil"), false);
    assert.equal(isSafeHostTarget("web-01;rm -rf /"), false);
    assert.equal(isSafeHostTarget("web 01"), false);
    assert.equal(isSafeHostTarget(""), false);
    assert.equal(isSafeHostTarget("deploy@prod-web-01.internal:2222"), true);
  });

  it("joins POSIX paths cleanly without double slashes", () => {
    assert.equal(joinPosix("/", "etc"), "/etc");
    assert.equal(joinPosix("/etc/", "nginx/"), "/etc/nginx/");
    assert.equal(joinPosix("/var/log", "/syslog"), "/var/log/syslog");
  });

  it("classifies groups and fails closed on unknown hosts", () => {
    assert.equal(classifyGroup("prod-web-01"), "Prod");
    assert.equal(classifyGroup("api-staging"), "Staging");
    assert.equal(classifyGroup("dev-local"), "Dev");
    assert.equal(classifyGroup("mystery-box"), "Other");
    assert.equal(requiresProdConfirmation("prod-web-01"), true);
    assert.equal(requiresProdConfirmation("mystery-box"), true);
    assert.equal(requiresProdConfirmation("dev-box"), false);
  });

  it("computes FIPS 180-4 SHA-256 digest matching Rust core", () => {
    assert.equal(
      sha256Hex(Buffer.from("abc", "utf8")),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });

  it("resolves bundled platform binary before PATH and respects explicit override", () => {
    assert.equal(
      resolveBinaryPath("/custom/ssh-atlas", "/ext", "linux", () => true),
      "/custom/ssh-atlas",
    );
    assert.equal(
      resolveBinaryPath("ssh-atlas", "C:\\ext\\", "win32", (p) => p === "C:\\ext\\bin\\ssh-atlas.exe"),
      "C:\\ext\\bin\\ssh-atlas.exe",
    );
    assert.equal(
      resolveBinaryPath("ssh-atlas", "/ext", "linux", (p) => p === "/ext/bin/ssh-atlas"),
      "/ext/bin/ssh-atlas",
    );
    assert.equal(
      resolveBinaryPath("ssh-atlas", "/ext", "linux", () => false),
      "ssh-atlas",
    );
  });

  it("parses persisted approval tickets cleanly", () => {
    assert.deepEqual(parseApprovalTickets("no approval tickets recorded yet\n"), []);
    const parsed = parseApprovalTickets(
      "appr_123 state=Pending host=prod-web-01 target=/etc/nginx/nginx.conf diff_sha256=abcdef01 expires_at_sec=1799000000\n",
    );
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].id, "appr_123");
    assert.equal(parsed[0].state, "Pending");
    assert.equal(parsed[0].host, "prod-web-01");
    assert.equal(parsed[0].target, "/etc/nginx/nginx.conf");
    assert.equal(parsed[0].expiresAtSec, 1799000000);
  });

  it("parses host vitals and escapes HTML safely", () => {
    const sample = [
      "MemTotal: 975092 kB",
      "MemAvailable: 780000 kB",
      "SwapTotal: 1048572 kB",
      "SwapFree: 1048572 kB",
      "---disk---",
      "root_used_pct=8% avail=42647612K",
      "---sysctl---",
      "kernel.panic = 10",
      "---ssh_oom---",
      "ssh_unit_oom=-1000",
      "ssh_main_pid=976",
      "ssh_live_oom=-1000",
      "---services---",
      "earlyoom=active",
      "systemd-oomd=inactive",
      "---btmp---",
      "btmp_bytes=264960",
      "---oom_recent---",
      "kernel_oom_hits=0",
    ].join("\n");
    const v = parseVitalsReport(sample);
    assert.equal(v.ramUsedPct, 20);
    assert.equal(v.swapUsedPct, 0);
    assert.equal(v.diskUsedPct, 8);
    assert.equal(v.diskDetail, "8% used (41648 MiB free)");
    assert.equal(v.sshLiveOom, "-1000");
    assert.equal(v.services.length, 2);
    assert.equal(v.services[0].state, "active");
    assert.equal(escapeHtml("<script>'x'&\"y\"</script>"), "&lt;script&gt;&#39;x&#39;&amp;&quot;y&quot;&lt;/script&gt;");
  });

  it("builds remote debug launch configs, git porcelain parser, and safe task command", () => {
    const py = buildDebugLaunchConfig("debugpy", "dev-01", 5678, "/srv/app");
    assert.equal(py.type, "debugpy");
    assert.deepEqual(py.connect, { host: "127.0.0.1", port: 5678 });

    const go = buildDebugLaunchConfig("dlv", "dev-01", 2345, "/srv/go");
    assert.equal(go.mode, "remote");
    assert.equal(go.remotePath, "/srv/go");

    const status = parseGitStatusPorcelain("## main...origin/main\n M src/app.py\nR  old.txt -> new.txt\n?? notes.md\n");
    assert.equal(status.branch, "main...origin/main");
    assert.equal(status.changes.length, 3);
    assert.equal(status.changes[0].file, "src/app.py");
    assert.equal(status.changes[1].file, "new.txt");

    assert.equal(posixQuote("/srv/my'app"), "'/srv/my'\\''app'");
    assert.equal(buildRemoteTaskCommand("/srv/app", "cargo test"), "cd -- '/srv/app' && cargo test");
  });

  it("validates Add New SSH Host form payload and escapes webview options", () => {
    const ok = validateAddHostPayload({
      alias: "n8n-host",
      hostname: "203.0.113.10",
      user: "ubuntu",
      port: "22",
      jump: "bastion-01",
      identity: "C:\\Users\\test\\key",
      inspectAfter: true,
      installKeyAfter: false,
    });
    assert.equal(ok.ok, true);
    if (ok.ok) {
      assert.deepEqual(ok.value.args, [
        "host",
        "add",
        "--alias",
        "n8n-host",
        "--hostname",
        "203.0.113.10",
        "--user",
        "ubuntu",
        "--port",
        "22",
        "--jump",
        "bastion-01",
        "--identity",
        "C:\\Users\\test\\key",
      ]);
    }
    assert.equal(
      validateAddHostPayload({
        alias: "-oProxyCommand=evil",
        hostname: "1.2.3.4",
        user: "ubuntu",
        port: "22",
        jump: "",
        identity: "",
        inspectAfter: false,
        installKeyAfter: false,
      }).ok,
      false,
    );
    assert.equal(
      validateAddHostPayload({
        alias: "dev-01",
        hostname: "1.2.3.4",
        user: "ubuntu",
        port: "99999",
        jump: "",
        identity: "",
        inspectAfter: false,
        installKeyAfter: false,
      }).ok,
      false,
    );
  });

  it("splits porcelain v1 git status into staged and unstaged SCM groups", () => {
    const split = parseGitStatusSplit(
      "## main...origin/main\nMM both.rs\nM  staged.rs\n M work.rs\nA  added.rs\nR  old.txt -> new.txt\n?? untracked.md\n",
    );
    assert.equal(split.branch, "main...origin/main");
    assert.deepEqual(
      split.staged.map((e) => `${e.indexCode}:${e.file}`),
      ["M:both.rs", "M:staged.rs", "A:added.rs", "R:new.txt"],
    );
    assert.deepEqual(
      split.unstaged.map((e) => `${e.untracked ? "??" : e.workCode}:${e.file}`),
      ["M:both.rs", "M:work.rs", "??:untracked.md"],
    );
  });

  it("enforces Dev Mode RAM/disk guard and validates Dev Mode payload", () => {
    const micro = parseVitalsReport(
      "MemTotal: 975092 kB\nMemAvailable: 788480 kB\n---disk---\nroot_used_pct=8% avail=42647612K\n",
    );
    const guardLow = checkDevModeResources(micro);
    assert.equal(guardLow.ok, false);
    assert.equal(guardLow.memAvailMiB, 770);
    assert.equal(guardLow.diskAvailMiB, 41648);

    const beefy = parseVitalsReport(
      "MemTotal: 8192000 kB\nMemAvailable: 6144000 kB\n---disk---\nroot_used_pct=20% avail=10485760K\n",
    );
    assert.equal(checkDevModeResources(beefy).ok, true);

    const status = parseDevModeStatus(
      "dir_exists=yes\ncode_server_bin=/usr/bin/code-server\nopenvscode_bin=missing\nrunning_pid=1234\nbackend=code-server\nport=8080\nworkspace=/srv/app\n",
    );
    assert.equal(status.dirExists, true);
    assert.equal(status.runningPid, "1234");
    assert.equal(status.port, "8080");

    assert.equal(
      validateDevModePayload({
        backend: "code-server",
        port: "8080",
        workspace: "/srv/app",
        allowLowRam: false,
        openTarget: "external",
      }).ok,
      true,
    );
    assert.equal(
      validateDevModePayload({
        backend: "code-server",
        port: "80",
        workspace: "/srv/app",
        allowLowRam: false,
        openTarget: "external",
      }).ok,
      false,
    );
    assert.equal(
      validateDevModePayload({
        backend: "unknown",
        port: "3000",
        workspace: "/srv/app",
        allowLowRam: false,
        openTarget: "external",
      }).ok,
      false,
    );
  });
});
