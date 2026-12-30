import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  classifyGroup,
  isSafeHostTarget,
  joinPosix,
  requiresProdConfirmation,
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
});
