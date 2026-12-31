import { createHash } from "node:crypto";

export function isSafeHostTarget(host: string): boolean {
  return host.length > 0 && host.length <= 253 && !host.startsWith("-") && /^[a-zA-Z0-9._@:-]+$/.test(host);
}

export function sha256Hex(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function joinPosix(base: string, name: string): string {
  const cleanBase = base === "/" ? "" : base.replace(/\/+$/, "");
  const cleanName = name.replace(/^\/+/, "");
  return `${cleanBase}/${cleanName}` || "/";
}

export function classifyGroup(alias: string): "Prod" | "Staging" | "Dev" | "Other" {
  const low = alias.toLowerCase();
  if (low.startsWith("prod") || low.includes("-prod")) return "Prod";
  if (low.startsWith("stag") || low.includes("-stag")) return "Staging";
  if (low.startsWith("dev") || low.includes("-dev") || low.includes("local")) return "Dev";
  return "Other";
}

export function requiresProdConfirmation(alias: string): boolean {
  const grp = classifyGroup(alias);
  // Fail-closed: mirror Rust contract default where unmatched hosts are treated as Prod.
  return grp === "Prod" || grp === "Other";
}

export function resolveBinaryPath(
  configured: string,
  extensionPath: string,
  platform: string,
  existsFn: (p: string) => boolean,
): string {
  const trimmed = configured.trim();
  if (trimmed && trimmed !== "ssh-atlas") {
    return trimmed;
  }
  if (extensionPath) {
    const exeName = platform === "win32" ? "ssh-atlas.exe" : "ssh-atlas";
    const sep = platform === "win32" ? "\\" : "/";
    const bundled = `${extensionPath.replace(/[\\/]+$/, "")}${sep}bin${sep}${exeName}`;
    if (existsFn(bundled)) {
      return bundled;
    }
  }
  return trimmed || "ssh-atlas";
}

export interface ApprovalTicket {
  id: string;
  state: string;
  host: string;
  target: string;
  diffSha256: string;
  expiresAtSec: number;
}

export function parseApprovalTickets(output: string): ApprovalTicket[] {
  const tickets: ApprovalTicket[] = [];
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("no approval tickets")) continue;
    const match =
      /^(\S+)\s+state=(\S+)\s+host=(\S+)\s+target=(.+?)\s+diff_sha256=(\S+)\s+expires_at_sec=(\d+)$/.exec(line);
    if (!match) continue;
    tickets.push({
      id: match[1],
      state: match[2],
      host: match[3],
      target: match[4],
      diffSha256: match[5],
      expiresAtSec: Number.parseInt(match[6], 10),
    });
  }
  return tickets;
}

export interface HostVitalsSummary {
  ramUsedPct: number | null;
  ramDetail: string;
  swapUsedPct: number | null;
  swapDetail: string;
  diskUsedPct: number | null;
  diskDetail: string;
  kernelPanic: string;
  panicOnOom: string;
  swappiness: string;
  ipForward: string;
  sshUnitOom: string;
  sshLiveOom: string;
  sshMainPid: string;
  btmpBytes: string;
  kernelOomHits: string;
  services: Array<{ name: string; state: string }>;
}

export function parseVitalsReport(output: string): HostVitalsSummary {
  const kv = new Map<string, string>();
  const services: Array<{ name: string; state: string }> = [];
  let section = "mem";
  const mem = new Map<string, number>();

  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const sec = /^---([a-z_]+)---$/.exec(line);
    if (sec) {
      section = sec[1];
      continue;
    }
    if (section === "mem") {
      const m = /^([A-Za-z]+):\s+(\d+)\s*kB$/i.exec(line);
      if (m) mem.set(m[1], Number.parseInt(m[2], 10));
      continue;
    }
    if (section === "services") {
      const eq = line.indexOf("=");
      if (eq > 0) {
        services.push({ name: line.slice(0, eq).trim(), state: line.slice(eq + 1).trim() });
      }
      continue;
    }
    if (section === "disk") {
      for (const tok of line.split(/\s+/)) {
        const eq = tok.indexOf("=");
        if (eq > 0) {
          kv.set(tok.slice(0, eq).trim(), tok.slice(eq + 1).trim());
        }
      }
      continue;
    }
    const eq = line.indexOf("=");
    if (eq > 0) {
      kv.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
    }
  }

  const mt = mem.get("MemTotal") ?? 0;
  const ma = mem.get("MemAvailable") ?? 0;
  const st = mem.get("SwapTotal") ?? 0;
  const sf = mem.get("SwapFree") ?? 0;

  const ramUsedPct = mt > 0 ? Math.round(((mt - ma) * 100) / mt) : null;
  const swapUsedPct = st > 0 ? Math.round(((st - sf) * 100) / st) : null;
  const diskRaw = kv.get("root_used_pct") ?? "";
  const diskNum = Number.parseInt(diskRaw.replace("%", ""), 10);
  const diskUsedPct = Number.isFinite(diskNum) ? diskNum : null;

  const fmtMi = (kb: number): string => `${Math.round(kb / 1024)} MiB`;

  return {
    ramUsedPct,
    ramDetail: mt > 0 ? `${fmtMi(mt - ma)} / ${fmtMi(mt)} (${fmtMi(ma)} avail)` : "n/a",
    swapUsedPct,
    swapDetail: st > 0 ? `${fmtMi(st - sf)} / ${fmtMi(st)}` : "none",
    diskUsedPct,
    diskDetail: kv.get("avail") ? `${diskRaw} used (${Math.round(Number.parseInt(kv.get("avail")!, 10) / 1024)} MiB free)` : "n/a",
    kernelPanic: kv.get("kernel.panic") ?? "n/a",
    panicOnOom: kv.get("vm.panic_on_oom") ?? "n/a",
    swappiness: kv.get("vm.swappiness") ?? "n/a",
    ipForward: kv.get("net.ipv4.ip_forward") ?? "n/a",
    sshUnitOom: kv.get("ssh_unit_oom") ?? "n/a",
    sshLiveOom: kv.get("ssh_live_oom") ?? "n/a",
    sshMainPid: kv.get("ssh_main_pid") ?? "n/a",
    btmpBytes: kv.get("btmp_bytes") ?? "n/a",
    kernelOomHits: kv.get("kernel_oom_hits") ?? "n/a",
    services,
  };
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export interface AddHostPayload {
  alias: string;
  hostname: string;
  user: string;
  port: string;
  jump: string;
  identity: string;
  inspectAfter: boolean;
  installKeyAfter: boolean;
}

export interface ValidatedHostArgs {
  args: string[];
  alias: string;
  inspectAfter: boolean;
  installKeyAfter: boolean;
}

export function validateAddHostPayload(
  payload: AddHostPayload,
): { ok: true; value: ValidatedHostArgs } | { ok: false; error: string } {
  const alias = payload.alias.trim();
  const hostname = payload.hostname.trim();
  const user = payload.user.trim();
  const portRaw = payload.port.trim() || "22";
  const jump = payload.jump.trim();
  const identity = payload.identity.trim();

  if (!isSafeHostTarget(alias)) {
    return { ok: false, error: "Alias is required (letters, digits, '.', '_', '-', '@', ':'; must not start with '-')." };
  }
  if (!isSafeHostTarget(hostname)) {
    return { ok: false, error: "HostName or IP is required and must be a valid host token." };
  }
  if (!user || /[\r\n\0]/.test(user)) {
    return { ok: false, error: "SSH User is required (no newlines or control characters)." };
  }
  if (!/^\d+$/.test(portRaw)) {
    return { ok: false, error: "Port must be an integer between 1 and 65535." };
  }
  const port = Number.parseInt(portRaw, 10);
  if (port < 1 || port > 65535) {
    return { ok: false, error: "Port must be between 1 and 65535." };
  }
  if (jump && !jump.split(",").every((h) => isSafeHostTarget(h.trim()))) {
    return { ok: false, error: "ProxyJump contains an invalid host alias." };
  }
  if (identity && /[\r\n\0]/.test(identity)) {
    return { ok: false, error: "IdentityFile path contains invalid characters." };
  }

  const args = ["host", "add", "--alias", alias, "--hostname", hostname, "--user", user, "--port", String(port)];
  if (jump) args.push("--jump", jump);
  if (identity) args.push("--identity", identity);

  return {
    ok: true,
    value: {
      args,
      alias,
      inspectAfter: Boolean(payload.inspectAfter),
      installKeyAfter: Boolean(payload.installKeyAfter),
    },
  };
}
