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
