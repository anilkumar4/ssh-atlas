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
