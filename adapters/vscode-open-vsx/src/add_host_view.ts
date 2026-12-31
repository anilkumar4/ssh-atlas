import { escapeHtml } from "./helpers";

export function renderAddHostHtml(existingAliases: string[], nonce: string): string {
  const safeNonce = escapeHtml(nonce);
  const jumpOptions = [
    `<option value="">None (direct connection)</option>`,
    ...existingAliases.map((a) => `<option value="${escapeHtml(a)}">${escapeHtml(a)}</option>`),
  ].join("\n        ");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${safeNonce}';" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Add New SSH Host</title>
<style>
  body {
    font-family: var(--vscode-font-family);
    color: var(--vscode-foreground);
    background: var(--vscode-editor-background);
    padding: 20px 24px;
    max-width: 680px;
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
  }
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
  .inline { display: flex; gap: 8px; }
  .inline input { flex: 1; }
  .check { display: flex; align-items: center; gap: 8px; font-size: 12.5px; margin: 6px 0; }
  .check input { margin: 0; }
  .actions { display: flex; gap: 10px; margin-top: 14px; }
  button {
    padding: 6px 14px;
    border-radius: 4px;
    border: 1px solid transparent;
    cursor: pointer;
    font-family: inherit;
    font-size: 12.5px;
    font-weight: 600;
  }
  button.primary {
    background: var(--vscode-button-background);
    color: var(--vscode-button-foreground);
  }
  button.primary:hover { background: var(--vscode-button-hoverBackground); }
  button.secondary {
    background: var(--vscode-button-secondaryBackground);
    color: var(--vscode-button-secondaryForeground);
  }
  .error {
    display: none;
    margin-bottom: 12px;
    padding: 8px 10px;
    border-radius: 4px;
    border: 1px solid var(--vscode-inputValidation-errorBorder, #f14c4c);
    background: var(--vscode-inputValidation-errorBackground, rgba(241,76,76,0.16));
    color: var(--vscode-foreground);
    font-size: 12px;
  }
  pre {
    margin: 6px 0 0;
    padding: 10px 12px;
    border-radius: 4px;
    background: rgba(128,128,128,0.12);
    font-family: var(--vscode-editor-font-family);
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-word;
  }
</style>
</head>
<body>
  <h1>Add New SSH Host</h1>
  <div class="hint">Appends cleanly to <code>~/.ssh/config</code> (mode <code>0600</code> on Unix). Zero passwords stored — use SSH key, <code>ssh-agent</code>, or FIDO2.</div>

  <div class="card">
    <div id="errBox" class="error"></div>

    <form id="hostForm">
      <div class="field">
        <label for="alias">Alias *</label>
        <input id="alias" type="text" placeholder="e.g. prod-web-01 or n8n-host" required />
      </div>

      <div class="row-2">
        <div class="field">
          <label for="hostname">HostName or IP *</label>
          <input id="hostname" type="text" placeholder="e.g. 203.0.113.10 or server.example.com" required />
        </div>
        <div class="field">
          <label for="port">Port *</label>
          <input id="port" type="number" min="1" max="65535" value="22" required />
        </div>
      </div>

      <div class="field">
        <label for="user">SSH User *</label>
        <input id="user" type="text" placeholder="e.g. ubuntu, root, deploy" required />
      </div>

      <div class="field">
        <label for="jump">ProxyJump / Bastion (optional)</label>
        <select id="jump">
        ${jumpOptions}
        </select>
      </div>

      <div class="field">
        <label for="identity">IdentityFile / Key Path (optional — path only, key is never copied)</label>
        <div class="inline">
          <input id="identity" type="text" placeholder="e.g. ~/.ssh/id_ed25519" />
          <button type="button" id="browseBtn" class="secondary">Browse...</button>
        </div>
      </div>

      <label class="check"><input id="inspectAfter" type="checkbox" checked /> Inspect host in Server X-Ray after saving</label>
      <label class="check"><input id="installKeyAfter" type="checkbox" /> Launch Install SSH Key helper after saving</label>

      <div class="field" style="margin-top:12px;">
        <label>~/.ssh/config Preview</label>
        <pre id="preview"></pre>
      </div>

      <div class="actions">
        <button type="submit" class="primary">Save Host</button>
        <button type="button" id="cancelBtn" class="secondary">Cancel</button>
      </div>
    </form>
  </div>

<script nonce="${safeNonce}">
  const vscode = acquireVsCodeApi();
  const ids = ["alias", "hostname", "user", "port", "jump", "identity"];
  const el = (id) => document.getElementById(id);

  function updatePreview() {
    const alias = el("alias").value.trim() || "<alias>";
    const hostname = el("hostname").value.trim() || "<hostname>";
    const user = el("user").value.trim() || "<user>";
    const port = el("port").value.trim() || "22";
    const jump = el("jump").value.trim();
    const identity = el("identity").value.trim();
    const lines = [
      "Host " + alias,
      "  HostName " + hostname,
      "  User " + user,
      "  Port " + port,
    ];
    if (jump) lines.push("  ProxyJump " + jump);
    if (identity) lines.push("  IdentityFile " + identity);
    el("preview").textContent = lines.join("\\n");
  }

  for (const id of ids) {
    el(id).addEventListener("input", updatePreview);
    el(id).addEventListener("change", updatePreview);
  }
  updatePreview();

  el("browseBtn").addEventListener("click", () => {
    vscode.postMessage({ type: "browseKey" });
  });

  el("cancelBtn").addEventListener("click", () => {
    vscode.postMessage({ type: "cancel" });
  });

  el("hostForm").addEventListener("submit", (e) => {
    e.preventDefault();
    el("errBox").style.display = "none";
    vscode.postMessage({
      type: "save",
      payload: {
        alias: el("alias").value,
        hostname: el("hostname").value,
        user: el("user").value,
        port: el("port").value,
        jump: el("jump").value,
        identity: el("identity").value,
        inspectAfter: el("inspectAfter").checked,
        installKeyAfter: el("installKeyAfter").checked,
      },
    });
  });

  window.addEventListener("message", (event) => {
    const msg = event.data;
    if (msg.type === "identitySelected") {
      el("identity").value = msg.path;
      updatePreview();
    } else if (msg.type === "error") {
      el("errBox").textContent = msg.message;
      el("errBox").style.display = "block";
    }
  });
</script>
</body>
</html>`;
}
