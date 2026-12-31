import { escapeHtml, type HostVitalsSummary } from "./helpers";

function meterColor(pct: number | null, warn: number, crit: number): string {
  if (pct === null) return "var(--vscode-descriptionForeground)";
  if (pct >= crit) return "var(--vscode-testing-iconFailed, #f14c4c)";
  if (pct >= warn) return "var(--vscode-editorWarning-foreground, #cca700)";
  return "var(--vscode-testing-iconPassed, #388a34)";
}

function renderMeter(label: string, pct: number | null, detail: string, warn: number, crit: number): string {
  const width = pct === null ? 0 : Math.max(0, Math.min(100, pct));
  const color = meterColor(pct, warn, crit);
  const valueText = pct === null ? "n/a" : `${pct}%`;
  return `
    <div class="card">
      <div class="row">
        <span class="label">${escapeHtml(label)}</span>
        <span class="value" style="color:${color}">${escapeHtml(valueText)}</span>
      </div>
      <div class="track"><div class="fill" style="width:${width}%;background:${color}"></div></div>
      <div class="sub">${escapeHtml(detail)}</div>
    </div>`;
}

function formatBytes(raw: string): string {
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n)) return raw;
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${n} B`;
}

/**
 * Renders a CSP-locked, zero-script HTML dashboard (`default-src 'none'`).
 * Every remote value is HTML-escaped to prevent injection from untrusted remote data (`SEC-004`).
 */
export function renderVitalsHtml(host: string, vitals: HostVitalsSummary, netRaw: string): string {
  const serviceRows = vitals.services.length > 0
    ? vitals.services
        .map((s) => {
          const ok = s.state === "active";
          const cls = ok ? "ok" : "muted";
          return `<div class="kv"><span>${escapeHtml(s.name)}</span><span class="pill ${cls}">${escapeHtml(s.state)}</span></div>`;
        })
        .join("\n")
    : `<div class="sub">No systemd service states reported.</div>`;

  const oomLiveOk = vitals.sshLiveOom === "-1000";
  const oomHitsNum = Number.parseInt(vitals.kernelOomHits, 10);
  const oomHitsCls = Number.isFinite(oomHitsNum) && oomHitsNum > 0 ? "bad" : "ok";

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>SSH Atlas Vitals — ${escapeHtml(host)}</title>
<style>
  body {
    font-family: var(--vscode-font-family);
    color: var(--vscode-foreground);
    background: var(--vscode-editor-background);
    padding: 18px 22px;
    line-height: 1.45;
  }
  h1 { font-size: 18px; margin: 0 0 4px; }
  h2 { font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; opacity: 0.8; margin: 18px 0 8px; }
  .meta { color: var(--vscode-descriptionForeground); font-size: 12px; margin-bottom: 14px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
  .card {
    border: 1px solid var(--vscode-widget-border, rgba(128,128,128,0.28));
    border-radius: 6px;
    padding: 12px 14px;
    background: var(--vscode-editorWidget-background, rgba(128,128,128,0.06));
  }
  .row { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 6px; }
  .label { font-weight: 600; font-size: 13px; }
  .value { font-weight: 700; font-size: 18px; }
  .track { height: 7px; border-radius: 4px; background: rgba(128,128,128,0.25); overflow: hidden; margin-bottom: 6px; }
  .fill { height: 100%; border-radius: 4px; }
  .sub { font-size: 11px; color: var(--vscode-descriptionForeground); }
  .kv { display: flex; justify-content: space-between; align-items: center; padding: 4px 0; border-bottom: 1px solid rgba(128,128,128,0.14); font-size: 12px; }
  .kv:last-child { border-bottom: none; }
  .pill { padding: 1px 7px; border-radius: 10px; font-size: 11px; font-weight: 600; }
  .pill.ok { background: rgba(56,138,52,0.22); color: var(--vscode-testing-iconPassed, #59c359); }
  .pill.bad { background: rgba(241,76,76,0.22); color: var(--vscode-testing-iconFailed, #f47067); }
  .pill.muted { background: rgba(128,128,128,0.2); color: var(--vscode-descriptionForeground); }
  pre {
    margin: 0;
    white-space: pre-wrap;
    word-break: break-word;
    font-family: var(--vscode-editor-font-family);
    font-size: 11.5px;
    color: var(--vscode-foreground);
  }
</style>
</head>
<body>
  <h1>Server Vitals — ${escapeHtml(host)}</h1>
  <div class="meta">Read-only agentless snapshot via SSH Atlas · CSP zero-script view · private keys never queried</div>

  <div class="grid">
    ${renderMeter("Memory (RAM)", vitals.ramUsedPct, vitals.ramDetail, 70, 80)}
    ${renderMeter("Swap", vitals.swapUsedPct, vitals.swapDetail, 40, 50)}
    ${renderMeter("Root Disk (/)", vitals.diskUsedPct, vitals.diskDetail, 70, 80)}
  </div>

  <div class="grid" style="margin-top:12px;">
    <div class="card">
      <h2>OOM &amp; Kernel Hardening</h2>
      <div class="kv"><span>ssh.service OOMScoreAdjust</span><span class="pill ${vitals.sshUnitOom === "-1000" ? "ok" : "muted"}">${escapeHtml(vitals.sshUnitOom)}</span></div>
      <div class="kv"><span>sshd live oom_score_adj (PID ${escapeHtml(vitals.sshMainPid)})</span><span class="pill ${oomLiveOk ? "ok" : "muted"}">${escapeHtml(vitals.sshLiveOom)}</span></div>
      <div class="kv"><span>kernel.panic</span><span>${escapeHtml(vitals.kernelPanic)}</span></div>
      <div class="kv"><span>vm.panic_on_oom</span><span>${escapeHtml(vitals.panicOnOom)}</span></div>
      <div class="kv"><span>vm.swappiness</span><span>${escapeHtml(vitals.swappiness)}</span></div>
      <div class="kv"><span>net.ipv4.ip_forward</span><span>${escapeHtml(vitals.ipForward)}</span></div>
      <div class="kv"><span>/var/log/btmp</span><span>${escapeHtml(formatBytes(vitals.btmpBytes))}</span></div>
      <div class="kv"><span>Recent kernel OOM hits</span><span class="pill ${oomHitsCls}">${escapeHtml(vitals.kernelOomHits)}</span></div>
    </div>

    <div class="card">
      <h2>Core &amp; Hardening Services</h2>
      ${serviceRows}
    </div>
  </div>

  <h2>Firewall &amp; WireGuard (Public Metadata Only)</h2>
  <div class="card">
    <pre>${escapeHtml(netRaw.trim() || "(no output)")}</pre>
  </div>
</body>
</html>`;
}
