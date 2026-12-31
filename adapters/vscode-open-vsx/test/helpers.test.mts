import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  classifyGroup,
  escapeHtml,
  isSafeHostTarget,
  joinPosix,
  parseApprovalTickets,
  parseVitalsReport,
  requiresProdConfirmation,
  resolveBinaryPath,
  sha256Hex,
} from "../src/helpers.ts";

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
});
