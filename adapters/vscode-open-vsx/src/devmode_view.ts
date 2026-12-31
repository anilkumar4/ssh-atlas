import {
  type DevModeResourceCheck,
  type DevModeStatus,
  type HostVitalsSummary,
  escapeHtml,
} from "./helpers";

export function renderDevModeHtml(
  host: string,
  isProdLike: boolean,
  vitals: HostVitalsSummary,
  check: DevModeResourceCheck,
  status: DevModeStatus,
  defaultWorkspace: string,
  nonce: string,
): string {
  const safeNonce = escapeHtml(nonce);
  const safeHost = escapeHtml(host);
  const safeWs = escapeHtml(defaultWorkspace || "/srv/app");
  const ramBadge = check.memAvailMiB !== null ? `${check.memAvailMiB} MiB avail` : "unknown";
  const diskBadge = check.diskAvailMiB !== null ? `${check.diskAvailMiB} MiB free` : "unknown";
  const statusBadge =
    status.runningPid !== "none"
      ? `Running (PID ${escapeHtml(status.runningPid)}, ${escapeHtml(status.backend || "unknown")}:${escapeHtml(status.port || "?")})`
      : "Stopped (0 remote daemons active)";
  const blocked = !check.ok && isProdLike;

  const warningHtml = check.ok
    ? `<div class="ok-box">Pre-flight passed: <strong>${escapeHtml(ramBadge)}</strong> RAM, <strong>${escapeHtml(diskBadge)}</strong> disk (&ge; 2048 MiB required).</div>`
    : `<div class="warn-box">
        <strong>${isProdLike ? "HARD BLOCKED on Prod/unclassified host" : "Low-Resource Warning"}</strong>
        <ul>${check.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>
        ${
          isProdLike
            ? "<div>Dev Mode refuses to start on Prod/unclassified hosts below 2048 MiB RAM / disk to prevent OOM freezes.</div>"
            : `<label class="check"><input id="allowLowRam" type="checkbox" /> I accept OOM risk on this non-Prod host (override guard)</label>`
        }
      </div>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${safeNonce}';" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Dev Mode: ${safeHost}</title>
<style>
  body {
    font-family: var(--vscode-font-family);
    color: var(--vscode-foreground);
    background: var(--vscode-editor-background);
    padding: 20px 24px;
    max-width: 720px;
    margin: 0 auto;
    line-height: 1.45;
  }
  h1 { font-size: 18px; margin: 0 0 4px; }
  .hint { color: var(--vscode-descriptionForeground); font-size: 12px; margin-bottom: 14px; }
  .card {
    border: 1px solid var(--vscode-widget-border, rgba(128,128,128,0.28));
    border-radius: 8px;
    padding: 16px 18px;
    background: var(--vscode-editorWidget-background, rgba(128,128,128,0.06));
    margin-bottom: 14px;
  }
  .meta-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; font-size: 12px; }
  .pill { padding: 8px 10px; border-radius: 6px; background: rgba(128,128,128,0.12); }
  .pill b { display: block; font-size: 11px; color: var(--vscode-descriptionForeground); }
  .ok-box {
    border: 1px solid #3fb950;
    background: rgba(63,185,80,0.12);
    border-radius: 6px;
    padding: 10px 12px;
    font-size: 12.5px;
    margin-bottom: 12px;
  }
  .warn-box {
    border: 1px solid #f85149;
    background: rgba(248,81,73,0.14);
    border-radius: 6px;
    padding: 10px 12px;
    font-size: 12.5px;
    margin-bottom: 12px;
  }
  .warn-box ul { margin: 6px 0 6px 18px; padding: 0; }
  .row-2 { display: grid; grid-template-columns: 2fr 1fr; gap: 12px; }
  .field { margin-bottom: 12px; }
  label { display: block; font-size: 12px; font-weight: 600; margin-bottom: 4px; }
  input[type="text"], input[type="number"], select {
    width: 100%;
    box-sizing: border-box;
    padding: 6px 8px;
    border-radius: 4px;
    border: 1px solid var(--vscode-input-border, rgba(128,128,128,0.45));
    background: var(--vscode-input-background);
    color: var(--vscode-input-foreground);
    font-family: inherit;
    font-size: 13px;
  }
  .check { display: flex; align-items: center; gap: 8px; font-size: 12px; margin-top: 8px; }
  .actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 14px; }
  button {
    padding: 6px 14px;
    border-radius: 4px;
    border: 1px solid transparent;
    cursor: pointer;
    font-family: inherit;
    font-size: 12.5px;
    font-weight: 600;
  }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  button.primary { background: var(--vscode-button-background); color: var(--vscode-button-foreground); }
  button.secondary { background: var(--vscode-button-secondaryBackground); color: var(--vscode-button-secondaryForeground); }
  button.danger { background: #b91c1c; color: #fff; }
  .err {
    display: none;
    margin-bottom: 10px;
    padding: 8px 10px;
    border-radius: 4px;
    border: 1px solid #f14c4c;
    background: rgba(241,76,76,0.16);
    font-size: 12px;
  }
  code { font-family: var(--vscode-editor-font-family); }
</style>
</head>
<body>
  <h1>Opt-In Dev Mode: ${safeHost}</h1>
  <div class="hint">Binds strictly to <code>127.0.0.1</code> over an SSH tunnel with a <code>0600</code> ephemeral token file. Zero root, zero public ports, zero CLI secrets.</div>

  <div class="card">
    <div class="meta-grid">
      <div class="pill"><b>RAM Available</b>${escapeHtml(ramBadge)} (${escapeHtml(vitals.ramDetail)})</div>
      <div class="pill"><b>Root Disk Free</b>${escapeHtml(diskBadge)}</div>
      <div class="pill"><b>Status</b>${statusBadge}</div>
    </div>
    <div style="font-size:11.5px; color:var(--vscode-descriptionForeground); margin-top:8px;">
      Detected: <code>code-server</code>=${escapeHtml(status.codeServerBin)} &middot; <code>openvscode-server</code>=${escapeHtml(status.openvscodeBin)}
    </div>
  </div>

  ${warningHtml}

  <div class="card">
    <div id="errBox" class="err"></div>
    <div class="row-2">
      <div class="field">
        <label for="backend">Backend</label>
        <select id="backend">
          <option value="code-server">code-server (Coder — Open VSX extensions)</option>
          <option value="openvscode-server">openvscode-server (Gitpod — upstream VS Code web)</option>
        </select>
      </div>
      <div class="field">
        <label for="port">Local &amp; Remote Port (127.0.0.1)</label>
        <input id="port" type="number" min="1024" max="65535" value="8080" />
      </div>
    </div>

    <div class="field">
      <label for="workspace">Remote Workspace Path</label>
      <input id="workspace" type="text" value="${safeWs}" />
    </div>

    <div class="field">
      <label for="openTarget">Open Tunneled IDE In</label>
      <select id="openTarget">
        <option value="external">Default Browser (recommended)</option>
        <option value="simple">VS Code Simple Browser</option>
      </select>
    </div>

    <div class="actions">
      <button id="startBtn" class="primary" ${blocked ? "disabled" : ""}>Start Dev Mode + SSH Tunnel</button>
      <button id="stopBtn" class="secondary">Stop Remote Server</button>
      <button id="uninstallBtn" class="danger">Uninstall &amp; Return to 0 Bytes</button>
      <button id="refreshBtn" class="secondary">Refresh Status</button>
    </div>
  </div>

<script nonce="${safeNonce}">
  const vscode = acquireVsCodeApi();
  const el = (id) => document.getElementById(id);

  el("backend").addEventListener("change", () => {
    el("port").value = el("backend").value === "openvscode-server" ? "3000" : "8080";
  });

  el("startBtn").addEventListener("click", () => {
    el("errBox").style.display = "none";
    const allowBox = el("allowLowRam");
    vscode.postMessage({
      type: "start",
      payload: {
        backend: el("backend").value,
        port: el("port").value,
        workspace: el("workspace").value,
        allowLowRam: allowBox ? allowBox.checked : false,
        openTarget: el("openTarget").value,
      },
    });
  });

  el("stopBtn").addEventListener("click", () => vscode.postMessage({ type: "stop" }));
  el("uninstallBtn").addEventListener("click", () => vscode.postMessage({ type: "uninstall" }));
  el("refreshBtn").addEventListener("click", () => vscode.postMessage({ type: "refresh" }));

  window.addEventListener("message", (event) => {
    const msg = event.data;
    if (msg.type === "error") {
      el("errBox").textContent = msg.message;
      el("errBox").style.display = "block";
    }
  });
</script>
</body>
</html>`;
}
