/**
 * ssh-atlas v0.9.0 — PuTTY/MobaXterm simplicity + safe Ctrl+S remote editing
 * + OS-adaptive Server X-Ray + visual Vitals Dashboard + Remote Git SCM Panel
 * + Opt-In Dev Mode (code-server / openvscode-server) + GUI Approval Inbox + MCP companion.
 *
 * Works identically in Antigravity, VS Code, Cursor, Windsurf, VSCodium, Kiro, and Trae.
 */
import * as vscode from "vscode";
import { execFile } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  type AddHostPayload,
  type ApprovalTicket,
  type DevModeStartPayload,
  checkDevModeResources,
  classifyGroup,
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
} from "./helpers";
import { renderVitalsHtml } from "./vitals_view";
import { renderAddHostHtml } from "./add_host_view";
import { renderDevModeHtml } from "./devmode_view";
import { RemoteScmManager } from "./remote_scm";
import {
  DEBUG_PRESETS,
  buildDebugLaunchConfig,
  buildRemoteTaskCommand,
} from "./workspace_bridge";

let extensionRoot = "";
let ensuredExecBit = false;

function getBinary(): string {
  const configured = vscode.workspace.getConfiguration("sshAtlas").get<string>("binaryPath", "ssh-atlas");
  const resolved = resolveBinaryPath(configured, extensionRoot, process.platform, (p) => fs.existsSync(p));
  if (!ensuredExecBit && process.platform !== "win32" && extensionRoot && resolved.startsWith(extensionRoot)) {
    try {
      fs.chmodSync(resolved, 0o755);
      ensuredExecBit = true;
    } catch {
      // Best-effort only; surface actual spawn error if non-executable.
    }
  }
  return resolved;
}

function wsPath(): string | undefined {
  return vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
}

function runAtlasBuffer(args: string[], cwd?: string, stdin?: Uint8Array): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      getBinary(),
      args,
      { cwd, timeout: 20_000, maxBuffer: 4 * 1024 * 1024, encoding: "buffer" },
      (err, stdout, stderr) => {
        if (err) {
          const code = (err as NodeJS.ErrnoException).code;
          if (code === "ENOENT") {
            reject(new Error("ssh-atlas binary not found — install a platform VSIX or set sshAtlas.binaryPath in Settings"));
            return;
          }
          const msg = Buffer.isBuffer(stderr) ? stderr.toString("utf8") : String(stderr || err.message);
          reject(new Error(msg.trim()));
          return;
        }
        resolve(Buffer.isBuffer(stdout) ? stdout : Buffer.from(stdout));
      },
    );
    if (stdin && child.stdin) {
      child.stdin.write(Buffer.from(stdin));
      child.stdin.end();
    }
  });
}

function runAtlas(args: string[], cwd?: string, stdin?: Uint8Array): Promise<string> {
  return runAtlasBuffer(args, cwd, stdin).then((buf) => buf.toString("utf8").replace(/\r\n/g, "\n"));
}

/**
 * In-memory read-only provider for `vscode.diff` on `DRIFT_CONFLICT` (never writes secrets to temp disk).
 */
class AtlasDiffProvider implements vscode.TextDocumentContentProvider {
  private readonly store = new Map<string, string>();
  private readonly emitter = new vscode.EventEmitter<vscode.Uri>();
  readonly onDidChange = this.emitter.event;

  setContent(uri: vscode.Uri, text: string): void {
    this.store.set(uri.toString(), text);
    this.emitter.fire(uri);
  }

  provideTextDocumentContent(uri: vscode.Uri): string {
    return this.store.get(uri.toString()) ?? "";
  }
}

/**
 * Virtual FileSystemProvider (`sshatlas://<host>/<remote_path>`) enabling real
 * Ctrl+S editing backed by `ssh-atlas probe write` (preflight + atomic swap + audit).
 */
class AtlasRemoteFs implements vscode.FileSystemProvider {
  private readonly emitter = new vscode.EventEmitter<vscode.FileChangeEvent[]>();
  readonly onDidChangeFile = this.emitter.event;
  private readonly baselineHashes = new Map<string, string>();
  private readonly fileStats = new Map<string, { size: number; mtime: number }>();

  constructor(private readonly diffProvider: AtlasDiffProvider) {}

  watch(): vscode.Disposable {
    return new vscode.Disposable(() => {});
  }

  stat(uri: vscode.Uri): vscode.FileStat {
    const cached = this.fileStats.get(uri.toString());
    return {
      type: vscode.FileType.File,
      ctime: 0,
      mtime: cached?.mtime ?? 0,
      size: cached?.size ?? 0,
    };
  }

  readDirectory(): [string, vscode.FileType][] {
    return [];
  }

  createDirectory(): void {
    throw vscode.FileSystemError.NoPermissions("Create directory from Server X-Ray");
  }

  async readFile(uri: vscode.Uri): Promise<Uint8Array> {
    const host = uri.authority;
    const remotePath = uri.path || "/";
    // Raw buffer read prevents UTF-8 lossy corruption on non-UTF8 files during Ctrl+S edits.
    const buf = await runAtlasBuffer(["probe", "read-raw", host, remotePath], wsPath());
    this.baselineHashes.set(uri.toString(), sha256Hex(buf));
    this.fileStats.set(uri.toString(), { size: buf.byteLength, mtime: Date.now() });
    return buf;
  }

  async writeFile(uri: vscode.Uri, content: Uint8Array): Promise<void> {
    const host = uri.authority;
    const remotePath = uri.path || "/";
    const args = ["probe", "write", host, remotePath];
    if (uri.query.includes("sudo=1")) args.push("--sudo");
    if (requiresProdConfirmation(host)) {
      const confirm = await vscode.window.showWarningMessage(
        `Save remote change to '${host}:${remotePath}'? (Preflight + snapshot enabled)`,
        { modal: true },
        "Save",
      );
      if (confirm !== "Save") {
        throw vscode.FileSystemError.NoPermissions("Remote save cancelled");
      }
      args.push("--approve-prod");
    }
    const expected = this.baselineHashes.get(uri.toString());
    if (expected) args.push("--expected-sha256", expected);
    try {
      const res = await runAtlas(args, wsPath(), content);
      this.baselineHashes.set(uri.toString(), sha256Hex(content));
      this.fileStats.set(uri.toString(), { size: content.byteLength, mtime: Date.now() });
      this.emitter.fire([{ type: vscode.FileChangeType.Changed, uri }]);
      void vscode.window.showInformationMessage(res.trim());
    } catch (err) {
      const msg = (err as Error).message;
      if (msg.includes("DRIFT_CONFLICT")) {
        const pick = await vscode.window.showErrorMessage(
          `Remote file '${host}:${remotePath}' changed out-of-band (DRIFT_CONFLICT). Your local edits were NOT overwritten.`,
          "Open Diff",
          "Cancel",
        );
        if (pick === "Open Diff") {
          try {
            const latestBuf = await runAtlasBuffer(["probe", "read-raw", host, remotePath], wsPath());
            const stamp = Date.now();
            const remoteUri = vscode.Uri.from({ scheme: "sshatlas-diff", authority: "remote", path: remotePath, query: `t=${stamp}` });
            const localUri = vscode.Uri.from({ scheme: "sshatlas-diff", authority: "local", path: remotePath, query: `t=${stamp}` });
            this.diffProvider.setContent(remoteUri, latestBuf.toString("utf8"));
            this.diffProvider.setContent(localUri, Buffer.from(content).toString("utf8"));
            await vscode.commands.executeCommand(
              "vscode.diff",
              remoteUri,
              localUri,
              `DRIFT: ${host}:${remotePath} (Remote Latest ↔ Your Edits)`,
            );
          } catch (diffErr) {
            void vscode.window.showErrorMessage(`Unable to load diff: ${(diffErr as Error).message}`);
          }
        }
      }
      throw err;
    }
  }

  delete(): void {
    throw vscode.FileSystemError.NoPermissions("Use SSH terminal for destructive deletes");
  }

  rename(): void {
    throw vscode.FileSystemError.NoPermissions("Use SSH terminal to rename remote files");
  }
}

class HostNode extends vscode.TreeItem {
  constructor(
    public readonly alias: string,
    detail: string,
    group: string,
  ) {
    super(alias, vscode.TreeItemCollapsibleState.None);
    this.description = detail;
    this.contextValue = "host";
    this.iconPath = new vscode.ThemeIcon(
      group === "Prod" ? "shield" : group === "Staging" ? "beaker" : "vm",
    );
    this.command = {
      command: "sshAtlas.openTerminal",
      title: "Open SSH Terminal",
      arguments: [this],
    };
  }
}

class GroupNode extends vscode.TreeItem {
  constructor(
    label: string,
    public readonly nodes: vscode.TreeItem[],
  ) {
    super(`${label} (${nodes.length})`, vscode.TreeItemCollapsibleState.Expanded);
    this.iconPath = new vscode.ThemeIcon(
      label === "Prod" ? "lock" : label === "Staging" ? "layers" : "folder",
    );
  }
}

class HostsProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private readonly emitter = new vscode.EventEmitter<vscode.TreeItem | undefined>();
  readonly onDidChangeTreeData = this.emitter.event;
  private cachedAliases: string[] = [];

  refresh(): void {
    this.emitter.fire(undefined);
  }

  getAliases(): string[] {
    return this.cachedAliases;
  }

  getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  async getChildren(element?: vscode.TreeItem): Promise<vscode.TreeItem[]> {
    if (element instanceof GroupNode) return element.nodes;

    const items: vscode.TreeItem[] = [];
    const actions: [string, string, string][] = [
      ["Connect to Host...", "plug", "sshAtlas.connectHost"],
      ["Add New SSH Host...", "add", "sshAtlas.addHost"],
      ["Install SSH Key (Password Login Setup)", "key", "sshAtlas.installKey"],
    ];
    for (const [label, icon, command] of actions) {
      const btn = new vscode.TreeItem(label, vscode.TreeItemCollapsibleState.None);
      btn.iconPath = new vscode.ThemeIcon(icon);
      btn.command = { command, title: label };
      items.push(btn);
    }

    try {
      const out = await runAtlas(["host", "list"], wsPath());
      const groups: Record<string, HostNode[]> = { Prod: [], Staging: [], Dev: [], Other: [] };
      const edges: vscode.TreeItem[] = [];
      const aliases: string[] = [];

      for (const line of out.split("\n")) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("Hosts (") || trimmed.startsWith("Bastion edges")) continue;
        if (trimmed.includes(" -> via ")) {
          const edge = new vscode.TreeItem(trimmed, vscode.TreeItemCollapsibleState.None);
          edge.iconPath = new vscode.ThemeIcon("git-merge");
          edges.push(edge);
          continue;
        }
        const match = /^(\S+)\s+\((.+)\)$/.exec(trimmed);
        if (match) {
          aliases.push(match[1]);
          const grp = classifyGroup(match[1]);
          groups[grp].push(new HostNode(match[1], match[2], grp));
        }
      }
      this.cachedAliases = aliases;
      for (const key of ["Prod", "Staging", "Dev", "Other"]) {
        if (groups[key].length > 0) items.push(new GroupNode(key, groups[key]));
      }
      items.push(...edges);
      if (aliases.length === 0) {
        items.push(new vscode.TreeItem("No saved hosts yet — click 'Add New SSH Host...'"));
      }
    } catch (err) {
      const note = new vscode.TreeItem(`Check sshAtlas.binaryPath: ${(err as Error).message}`);
      note.iconPath = new vscode.ThemeIcon("warning");
      note.command = { command: "sshAtlas.doctor", title: "Run SSH Atlas Doctor" };
      items.push(note);
    }
    return items;
  }
}

type XRayKind =
  | "section-files"
  | "section-units"
  | "section-timers"
  | "section-vitals"
  | "section-net"
  | "section-containers"
  | "section-ports"
  | "dir"
  | "file"
  | "unit"
  | "info";

class XRayNode extends vscode.TreeItem {
  constructor(
    label: string,
    public readonly kind: XRayKind,
    collapsible: vscode.TreeItemCollapsibleState,
    public readonly remotePath?: string,
    public readonly unitName?: string,
    description?: string,
  ) {
    super(label, collapsible);
    this.description = description;
    if (kind === "section-files") this.iconPath = new vscode.ThemeIcon("folder-library");
    else if (kind === "section-units") this.iconPath = new vscode.ThemeIcon("settings-gear");
    else if (kind === "section-timers") this.iconPath = new vscode.ThemeIcon("clock");
    else if (kind === "section-vitals") this.iconPath = new vscode.ThemeIcon("pulse");
    else if (kind === "section-net") this.iconPath = new vscode.ThemeIcon("shield");
    else if (kind === "section-containers") this.iconPath = new vscode.ThemeIcon("package");
    else if (kind === "section-ports") this.iconPath = new vscode.ThemeIcon("radio-tower");
    else if (kind === "dir") this.iconPath = new vscode.ThemeIcon("folder");
    else if (kind === "file") {
      this.iconPath = new vscode.ThemeIcon("file");
      this.contextValue = "remoteFile";
      this.command = { command: "sshAtlas.editRemoteFile", title: "Open & Edit Remote File", arguments: [this] };
    } else if (kind === "unit") {
      this.contextValue = "unit";
      this.iconPath = description?.includes("failed")
        ? new vscode.ThemeIcon("error")
        : new vscode.ThemeIcon("pass");
      this.command = { command: "sshAtlas.viewJournal", title: "View Journald Logs", arguments: [this] };
    }
  }
}

class XRayProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private readonly emitter = new vscode.EventEmitter<vscode.TreeItem | undefined>();
  readonly onDidChangeTreeData = this.emitter.event;
  activeHost: string | undefined;
  rootPath = "/";
  detectedOs = "detecting...";

  setHost(host: string, dir = "/"): void {
    this.activeHost = host;
    this.rootPath = dir;
    this.detectedOs = "detecting...";
    this.refresh();
    void runAtlas(["probe", "detect", host], wsPath())
      .then((res) => {
        this.detectedOs = res.trim();
        this.refresh();
      })
      .catch(() => {
        this.detectedOs = "key/agent auth needed — try Install SSH Key";
        this.refresh();
      });
  }

  refresh(): void {
    this.emitter.fire(undefined);
  }

  getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  async getChildren(element?: vscode.TreeItem): Promise<vscode.TreeItem[]> {
    if (!this.activeHost) {
      const prompt = new vscode.TreeItem("Click 'Connect to Host...' to inspect a server");
      prompt.iconPath = new vscode.ThemeIcon("plug");
      prompt.command = { command: "sshAtlas.connectHost", title: "Connect to Host..." };
      return [prompt];
    }
    const host = this.activeHost;
    if (!element) {
      const header = new vscode.TreeItem(`${host}`, vscode.TreeItemCollapsibleState.None);
      header.description = this.detectedOs;
      header.iconPath = new vscode.ThemeIcon("vm-active");
      const dashboardBtn = new vscode.TreeItem("Open Vitals Dashboard (Visual Card)", vscode.TreeItemCollapsibleState.None);
      dashboardBtn.iconPath = new vscode.ThemeIcon("dashboard");
      dashboardBtn.command = { command: "sshAtlas.openVitalsDashboard", title: "Open Vitals Dashboard", arguments: [host] };
      const gitBtn = new vscode.TreeItem("Remote Git SCM (Stage / Commit / Push)...", vscode.TreeItemCollapsibleState.None);
      gitBtn.iconPath = new vscode.ThemeIcon("git-branch");
      gitBtn.command = { command: "sshAtlas.remoteGit", title: "Remote Git SCM", arguments: [host] };
      const taskBtn = new vscode.TreeItem("Run Remote Build / Test Task...", vscode.TreeItemCollapsibleState.None);
      taskBtn.iconPath = new vscode.ThemeIcon("play");
      taskBtn.command = { command: "sshAtlas.runRemoteTask", title: "Run Remote Task", arguments: [host] };
      const devModeBtn = new vscode.TreeItem("Opt-In Dev Mode (code-server / openvscode)...", vscode.TreeItemCollapsibleState.None);
      devModeBtn.iconPath = new vscode.ThemeIcon("remote");
      devModeBtn.command = { command: "sshAtlas.devMode", title: "Opt-In Dev Mode", arguments: [host] };
      return [
        header,
        dashboardBtn,
        gitBtn,
        taskBtn,
        devModeBtn,
        new XRayNode(`Files (${this.rootPath})`, "section-files", vscode.TreeItemCollapsibleState.Expanded, this.rootPath),
        new XRayNode("Host Vitals (RAM / OOM / Sysctl)", "section-vitals", vscode.TreeItemCollapsibleState.Collapsed),
        new XRayNode("Services / Units", "section-units", vscode.TreeItemCollapsibleState.Collapsed),
        new XRayNode("Systemd Timers", "section-timers", vscode.TreeItemCollapsibleState.Collapsed),
        new XRayNode("Docker / Podman", "section-containers", vscode.TreeItemCollapsibleState.Collapsed),
        new XRayNode("Listening Sockets", "section-ports", vscode.TreeItemCollapsibleState.Collapsed),
        new XRayNode("Firewall & WireGuard", "section-net", vscode.TreeItemCollapsibleState.Collapsed),
      ];
    }
    if (!(element instanceof XRayNode)) return [];

    try {
      if (element.kind === "section-files" || element.kind === "dir") {
        const dirPath = element.remotePath ?? "/";
        const out = (await runAtlas(["probe", "fs", host, dirPath], wsPath())).trimEnd();
        if (!out) return [new XRayNode("(empty)", "info", vscode.TreeItemCollapsibleState.None)];
        return out.split("\n").map((entry) => {
          const isDir = entry.endsWith("/");
          return new XRayNode(
            entry,
            isDir ? "dir" : "file",
            isDir ? vscode.TreeItemCollapsibleState.Collapsed : vscode.TreeItemCollapsibleState.None,
            joinPosix(dirPath, entry),
          );
        });
      }
      if (element.kind === "section-units") {
        const out = (await runAtlas(["probe", "units", host], wsPath())).trimEnd();
        if (!out) return [new XRayNode("(no systemd units)", "info", vscode.TreeItemCollapsibleState.None)];
        return out.split("\n").slice(0, 100).map((line) => {
          const [name, active, sub, desc] = line.split("\t");
          return new XRayNode(
            name || line,
            "unit",
            vscode.TreeItemCollapsibleState.None,
            undefined,
            name,
            `${active ?? ""}/${sub ?? ""} ${desc ?? ""}`.trim(),
          );
        });
      }
      if (element.kind === "section-containers") {
        const out = (await runAtlas(["probe", "containers", host, "docker"], wsPath())).trimEnd();
        if (!out) return [new XRayNode("(no containers)", "info", vscode.TreeItemCollapsibleState.None)];
        return out.split("\n").map((line) => new XRayNode(line.replace(/\t/g, "  "), "info", vscode.TreeItemCollapsibleState.None));
      }
      if (element.kind === "section-ports") {
        const out = (await runAtlas(["probe", "ports", host], wsPath())).trimEnd();
        if (!out) return [new XRayNode("(no listening sockets)", "info", vscode.TreeItemCollapsibleState.None)];
        return out.split("\n").map((line) => new XRayNode(line.replace(/\t/g, "  "), "info", vscode.TreeItemCollapsibleState.None));
      }
      if (element.kind === "section-timers") {
        const out = (await runAtlas(["probe", "timers", host], wsPath())).trimEnd();
        if (!out) return [new XRayNode("(no timers)", "info", vscode.TreeItemCollapsibleState.None)];
        return out.split("\n").slice(0, 50).map((line) => new XRayNode(line.trim(), "info", vscode.TreeItemCollapsibleState.None));
      }
      if (element.kind === "section-vitals") {
        const out = (await runAtlas(["probe", "vitals", host], wsPath())).trimEnd();
        if (!out) return [new XRayNode("(no vitals returned)", "info", vscode.TreeItemCollapsibleState.None)];
        return out.split("\n").filter((l) => l.trim().length > 0).map((line) => new XRayNode(line.trim(), "info", vscode.TreeItemCollapsibleState.None));
      }
      if (element.kind === "section-net") {
        const out = (await runAtlas(["probe", "net", host], wsPath())).trimEnd();
        if (!out) return [new XRayNode("(no firewall/wireguard info)", "info", vscode.TreeItemCollapsibleState.None)];
        return out.split("\n").filter((l) => l.trim().length > 0).map((line) => new XRayNode(line.trim(), "info", vscode.TreeItemCollapsibleState.None));
      }
    } catch (err) {
      const node = new XRayNode(`Error: ${(err as Error).message}`, "info", vscode.TreeItemCollapsibleState.None);
      node.iconPath = new vscode.ThemeIcon("error");
      return [node];
    }
    return [];
  }
}

class ForwardNode extends vscode.TreeItem {
  constructor(
    public readonly idKey: string,
    public readonly host: string,
    public readonly localPort: number,
    public readonly remoteSpec: string,
    public readonly terminal: vscode.Terminal,
  ) {
    super(`127.0.0.1:${localPort} -> ${host} (${remoteSpec})`, vscode.TreeItemCollapsibleState.None);
    this.contextValue = "forward";
    this.iconPath = new vscode.ThemeIcon("arrow-swap");
  }
}

class ApprovalNode extends vscode.TreeItem {
  constructor(public readonly ticket: ApprovalTicket) {
    super(`${ticket.host}: ${ticket.target}`, vscode.TreeItemCollapsibleState.None);
    this.description = `${ticket.id} (${ticket.diffSha256.slice(0, 10)}...)`;
    this.tooltip = `Ticket: ${ticket.id}\nState: ${ticket.state}\nHost: ${ticket.host}\nTarget: ${ticket.target}\nSHA-256: ${ticket.diffSha256}\nExpires (epoch): ${ticket.expiresAtSec}`;
    this.contextValue = "pendingApproval";
    this.iconPath = new vscode.ThemeIcon("watch");
  }
}

class ContractsProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private readonly emitter = new vscode.EventEmitter<vscode.TreeItem | undefined>();
  readonly onDidChangeTreeData = this.emitter.event;
  private forwards: ForwardNode[] = [];

  addForward(node: ForwardNode): void {
    this.forwards.push(node);
    this.refresh();
  }

  removeForward(idKey: string): void {
    const found = this.forwards.find((f) => f.idKey === idKey);
    found?.terminal.dispose();
    this.forwards = this.forwards.filter((f) => f.idKey !== idKey);
    this.refresh();
  }

  removeForwardByTerminal(terminal: vscode.Terminal): void {
    const next = this.forwards.filter((f) => f.terminal !== terminal);
    if (next.length !== this.forwards.length) {
      this.forwards = next;
      this.refresh();
    }
  }

  refresh(): void {
    this.emitter.fire(undefined);
  }

  getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  async getChildren(): Promise<vscode.TreeItem[]> {
    const items: vscode.TreeItem[] = [];
    try {
      const status = (await runAtlas(["contract", "check"], wsPath())).trim();
      const node = new vscode.TreeItem(status, vscode.TreeItemCollapsibleState.None);
      node.iconPath = new vscode.ThemeIcon("shield");
      items.push(node);
    } catch {
      items.push(new vscode.TreeItem("No .ssh-atlas/policy.yaml in workspace"));
    }

    try {
      const apprOut = await runAtlas(["approval", "list"], wsPath());
      const pending = parseApprovalTickets(apprOut).filter((t) => t.state.toLowerCase() === "pending");
      if (pending.length > 0) {
        const hdr = new vscode.TreeItem(`Pending Approvals (${pending.length})`, vscode.TreeItemCollapsibleState.None);
        hdr.iconPath = new vscode.ThemeIcon("bell-dot");
        items.push(hdr);
        items.push(...pending.map((t) => new ApprovalNode(t)));
      }
    } catch {
      // Non-fatal if approval store is not initialized yet.
    }

    for (const [label, icon, command] of [
      ["Attach Remote Debugger (SSH Tunnel)...", "debug-alt", "sshAtlas.attachDebugger"],
      ["Remote Git SCM Panel...", "git-branch", "sshAtlas.remoteGit"],
      ["Run Remote Build / Test Task...", "play", "sshAtlas.runRemoteTask"],
      ["Opt-In Dev Mode (code-server / openvscode)...", "remote", "sshAtlas.devMode"],
      ["Forward Local Port (Tunnel)...", "arrow-swap", "sshAtlas.portForward"],
      ["MultiExec (Broadcast Command)...", "broadcast", "sshAtlas.multiExec"],
      ["Convert PuTTY .ppk Key...", "key", "sshAtlas.importPpk"],
      ["Plan Change (Preflight Check)...", "checklist", "sshAtlas.planChange"],
      ["Verify Audit Ledger", "verified", "sshAtlas.verifyAudit"],
      ["Open Audit Ledger", "history", "sshAtlas.openAuditLog"],
      ["Setup Zero-Secret MCP Config...", "json", "sshAtlas.mcpInit"],
    ] as const) {
      const item = new vscode.TreeItem(label, vscode.TreeItemCollapsibleState.None);
      item.iconPath = new vscode.ThemeIcon(icon);
      item.command = { command, title: label };
      items.push(item);
    }
    items.push(...this.forwards);
    return items;
  }
}

function launchSshTerminal(host: string): void {
  if (!isSafeHostTarget(host)) {
    void vscode.window.showErrorMessage(`Invalid SSH host target '${host}' (blocked for safety).`);
    return;
  }
  const term = vscode.window.createTerminal({
    name: `SSH: ${host}`,
    shellPath: "ssh",
    shellArgs: ["-o", "StrictHostKeyChecking=yes", "--", host],
  });
  term.show();
}

export function activate(context: vscode.ExtensionContext): void {
  extensionRoot = context.extensionPath;
  const output = vscode.window.createOutputChannel("SSH Atlas");
  const diffProvider = new AtlasDiffProvider();
  const hostsProvider = new HostsProvider();
  const xrayProvider = new XRayProvider();
  const contractsProvider = new ContractsProvider();
  const remoteScm = new RemoteScmManager({
    runAtlas,
    runAtlasBuffer,
    diffSink: diffProvider,
    wsPath,
  });
  context.subscriptions.push({ dispose: () => remoteScm.dispose() });

  const resolveHostTarget = async (arg?: HostNode): Promise<string | undefined> => {
    if (arg?.alias) return arg.alias;
    const aliases = hostsProvider.getAliases();
    const pick = await vscode.window.showQuickPick(
      [...aliases, "$(edit) Type user@host manually..."],
      { placeHolder: "Select SSH host or enter user@host" },
    );
    if (!pick) return undefined;
    if (pick.startsWith("$(edit)")) {
      return vscode.window.showInputBox({
        prompt: "Enter SSH target (e.g. ubuntu@203.0.113.10 or prod-web-01)",
        placeHolder: "user@hostname",
      });
    }
    return pick;
  };

  context.subscriptions.push(
    vscode.workspace.registerFileSystemProvider("sshatlas", new AtlasRemoteFs(diffProvider), { isCaseSensitive: true }),
    vscode.workspace.registerTextDocumentContentProvider("sshatlas-diff", diffProvider),
    vscode.window.registerTreeDataProvider("sshAtlas.hosts", hostsProvider),
    vscode.window.registerTreeDataProvider("sshAtlas.xray", xrayProvider),
    vscode.window.registerTreeDataProvider("sshAtlas.contracts", contractsProvider),
    vscode.window.onDidCloseTerminal((term) => contractsProvider.removeForwardByTerminal(term)),

    vscode.commands.registerCommand("sshAtlas.connectHost", async () => {
      const target = await resolveHostTarget();
      if (!target) return;
      xrayProvider.setHost(target, "/");
      const mode = await vscode.window.showQuickPick(
        ["Open SSH Terminal + Inspect in X-Ray", "Inspect in Server X-Ray Only", "Open SSH Terminal Only"],
        { placeHolder: `Connect to ${target}` },
      );
      if (mode === "Open SSH Terminal + Inspect in X-Ray" || mode === "Open SSH Terminal Only") {
        launchSshTerminal(target);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.openTerminal", async (node?: HostNode) => {
      const target = await resolveHostTarget(node);
      if (!target) return;
      xrayProvider.setHost(target, xrayProvider.rootPath);
      launchSshTerminal(target);
    }),

    vscode.commands.registerCommand("sshAtlas.selectHost", async (node?: HostNode) => {
      const target = await resolveHostTarget(node);
      if (!target) return;
      xrayProvider.setHost(target, "/");
    }),

    vscode.commands.registerCommand("sshAtlas.addHost", () => {
      const panel = vscode.window.createWebviewPanel(
        "sshAtlas.addHostForm",
        "Add New SSH Host",
        vscode.ViewColumn.One,
        { enableScripts: true, retainContextWhenHidden: true },
      );
      const nonce = crypto.randomBytes(16).toString("base64");
      panel.webview.html = renderAddHostHtml(hostsProvider.getAliases(), nonce);

      panel.webview.onDidReceiveMessage(
        async (msg: { type?: string; payload?: AddHostPayload }) => {
          if (msg.type === "cancel") {
            panel.dispose();
            return;
          }
          if (msg.type === "browseKey") {
            const sshDir = path.join(os.homedir(), ".ssh");
            const defaultUri = fs.existsSync(sshDir) ? vscode.Uri.file(sshDir) : vscode.Uri.file(os.homedir());
            const picked = await vscode.window.showOpenDialog({
              canSelectMany: false,
              defaultUri,
              title: "Select SSH Private Key (Path Only — Never Copied)",
            });
            if (picked?.[0]) {
              void panel.webview.postMessage({ type: "identitySelected", path: picked[0].fsPath });
            }
            return;
          }
          if (msg.type === "save" && msg.payload) {
            const check = validateAddHostPayload(msg.payload);
            if (!check.ok) {
              void panel.webview.postMessage({ type: "error", message: check.error });
              return;
            }
            try {
              const res = await runAtlas(check.value.args, wsPath());
              hostsProvider.refresh();
              if (check.value.inspectAfter) {
                xrayProvider.setHost(check.value.alias, "/");
              }
              void vscode.window.showInformationMessage(res.trim());
              panel.dispose();
              if (check.value.installKeyAfter) {
                await vscode.commands.executeCommand("sshAtlas.installKey", new HostNode(check.value.alias, "", "Other"));
              }
            } catch (err) {
              void panel.webview.postMessage({ type: "error", message: (err as Error).message });
            }
          }
        },
        undefined,
        context.subscriptions,
      );
    }),

    vscode.commands.registerCommand("sshAtlas.installKey", async (node?: HostNode) => {
      const target = await resolveHostTarget(node);
      if (!target) return;
      if (!isSafeHostTarget(target)) {
        void vscode.window.showErrorMessage(`Invalid SSH host target '${target}' (blocked for safety).`);
        return;
      }
      const pubPath = path.join(os.homedir(), ".ssh", "id_ed25519.pub");
      const term = vscode.window.createTerminal({ name: `SSH Key Setup: ${target}` });
      term.show();
      if (process.platform === "win32") {
        const psCmd = fs.existsSync(pubPath)
          ? `type "$env:USERPROFILE\\.ssh\\id_ed25519.pub" | ssh -o StrictHostKeyChecking=yes -- ${target} "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"`
          : `ssh-keygen -t ed25519 -f "$env:USERPROFILE\\.ssh\\id_ed25519"; type "$env:USERPROFILE\\.ssh\\id_ed25519.pub" | ssh -o StrictHostKeyChecking=yes -- ${target} "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"`;
        term.sendText(psCmd);
      } else {
        const shCmd = fs.existsSync(pubPath)
          ? `ssh-copy-id -o StrictHostKeyChecking=yes -- ${target}`
          : `ssh-keygen -t ed25519 && ssh-copy-id -o StrictHostKeyChecking=yes -- ${target}`;
        term.sendText(shCmd);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.browsePath", async () => {
      if (!xrayProvider.activeHost) {
        const target = await resolveHostTarget();
        if (!target) return;
        xrayProvider.activeHost = target;
      }
      const nextPath = await vscode.window.showInputBox({
        prompt: `Browse directory on ${xrayProvider.activeHost}`,
        value: xrayProvider.rootPath,
      });
      if (!nextPath) return;
      xrayProvider.setHost(xrayProvider.activeHost, nextPath);
    }),

    vscode.commands.registerCommand("sshAtlas.editRemoteFile", async (node?: XRayNode) => {
      if (!xrayProvider.activeHost || !node?.remotePath) return;
      const uri = vscode.Uri.from({
        scheme: "sshatlas",
        authority: xrayProvider.activeHost,
        path: node.remotePath,
      });
      try {
        const doc = await vscode.workspace.openTextDocument(uri);
        await vscode.window.showTextDocument(doc, { preview: false });
      } catch (err) {
        void vscode.window.showErrorMessage(`Open failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.editRemoteFileSudo", async (node?: XRayNode) => {
      if (!xrayProvider.activeHost || !node?.remotePath) return;
      const uri = vscode.Uri.from({
        scheme: "sshatlas",
        authority: xrayProvider.activeHost,
        path: node.remotePath,
        query: "sudo=1",
      });
      try {
        const doc = await vscode.workspace.openTextDocument(uri);
        await vscode.window.showTextDocument(doc, { preview: false });
      } catch (err) {
        void vscode.window.showErrorMessage(`Sudo open failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.openAuditLog", async () => {
      const ws = wsPath();
      if (!ws) return;
      const logPath = path.join(ws, ".ssh-atlas", ".state", "audit.jsonl");
      if (!fs.existsSync(logPath)) {
        void vscode.window.showInformationMessage("No audit ledger yet — run an MCP or remote probe write action first.");
        return;
      }
      const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(logPath));
      await vscode.window.showTextDocument(doc, { preview: true });
    }),

    vscode.commands.registerCommand("sshAtlas.uploadFile", async () => {
      const target = xrayProvider.activeHost ?? (await resolveHostTarget());
      if (!target) return;
      const picked = await vscode.window.showOpenDialog({ canSelectMany: false, title: `Upload to ${target}` });
      if (!picked?.[0]) return;
      const defaultRemote = joinPosix(xrayProvider.rootPath, path.basename(picked[0].fsPath));
      const remotePath = await vscode.window.showInputBox({ prompt: "Remote destination path", value: defaultRemote });
      if (!remotePath) return;
      try {
        const res = await runAtlas(["probe", "upload", target, picked[0].fsPath, remotePath], wsPath());
        xrayProvider.refresh();
        void vscode.window.showInformationMessage(res.trim());
      } catch (err) {
        void vscode.window.showErrorMessage(`Upload failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.downloadFile", async (node?: XRayNode) => {
      if (!xrayProvider.activeHost || !node?.remotePath) return;
      const dest = await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(path.basename(node.remotePath)),
        title: `Download ${node.remotePath}`,
      });
      if (!dest) return;
      try {
        const res = await runAtlas(["probe", "download", xrayProvider.activeHost, node.remotePath, dest.fsPath], wsPath());
        void vscode.window.showInformationMessage(res.trim());
      } catch (err) {
        void vscode.window.showErrorMessage(`Download failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.viewJournal", async (node?: XRayNode) => {
      if (!xrayProvider.activeHost || !node?.unitName) return;
      try {
        const content = await runAtlas(["probe", "journal", xrayProvider.activeHost, node.unitName, "150"], wsPath());
        const doc = await vscode.workspace.openTextDocument({ content, language: "log" });
        await vscode.window.showTextDocument(doc, { preview: true });
      } catch (err) {
        void vscode.window.showErrorMessage(`Journal read failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.refresh", () => {
      hostsProvider.refresh();
      xrayProvider.refresh();
      contractsProvider.refresh();
    }),

    vscode.commands.registerCommand("sshAtlas.doctor", async () => {
      try {
        const res = await runAtlas(["doctor"]);
        output.clear();
        output.appendLine(res);
        output.show(true);
      } catch (err) {
        void vscode.window.showErrorMessage(`Doctor failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.mcpInit", async () => {
      const ws = wsPath();
      try {
        const cfg = await runAtlas(["mcp", "init", ws ?? "."]);
        const choice = await vscode.window.showQuickPick(
          ws
            ? ["Write to .agents/mcp_config.json (Zero-Secret)", "Preview in Output Channel"]
            : ["Preview in Output Channel"],
          { placeHolder: "Zero-secret MCP server configuration (20 typed tools)" },
        );
        if (!choice) return;
        if (choice.startsWith("Write") && ws) {
          const targetDir = path.join(ws, ".agents");
          const targetFile = path.join(targetDir, "mcp_config.json");
          if (fs.existsSync(targetFile)) {
            const confirm = await vscode.window.showWarningMessage(
              "Overwrite existing .agents/mcp_config.json with zero-secret SSH Atlas config?",
              { modal: true },
              "Overwrite",
            );
            if (confirm !== "Overwrite") return;
          }
          fs.mkdirSync(targetDir, { recursive: true });
          fs.writeFileSync(targetFile, cfg, "utf8");
          const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(targetFile));
          await vscode.window.showTextDocument(doc, { preview: true });
          void vscode.window.showInformationMessage("Wrote zero-secret .agents/mcp_config.json");
          return;
        }
        output.clear();
        output.appendLine(cfg);
        output.show(true);
      } catch (err) {
        void vscode.window.showErrorMessage(`MCP init failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.openVitalsDashboard", async (arg?: string | HostNode) => {
      const target =
        typeof arg === "string"
          ? arg
          : arg?.alias ?? xrayProvider.activeHost ?? (await resolveHostTarget());
      if (!target || !isSafeHostTarget(target)) {
        if (target) void vscode.window.showErrorMessage(`Invalid host target '${target}'`);
        return;
      }
      try {
        const [vitalsRaw, netRaw] = await Promise.all([
          runAtlas(["probe", "vitals", target], wsPath()),
          runAtlas(["probe", "net", target], wsPath()),
        ]);
        const summary = parseVitalsReport(vitalsRaw);
        const panel = vscode.window.createWebviewPanel(
          "sshAtlas.vitals",
          `Vitals: ${target}`,
          vscode.ViewColumn.One,
          { enableScripts: false },
        );
        panel.webview.html = renderVitalsHtml(target, summary, netRaw);
      } catch (err) {
        void vscode.window.showErrorMessage(`Vitals dashboard failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.approveTicket", async (node?: ApprovalNode) => {
      if (!node?.ticket) return;
      const t = node.ticket;
      const confirm = await vscode.window.showWarningMessage(
        `Approve HITL ticket ${t.id} for '${t.host}:${t.target}' (SHA-256 ${t.diffSha256.slice(0, 12)}...)?`,
        { modal: true },
        "Approve",
      );
      if (confirm !== "Approve") return;
      try {
        const res = await runAtlas(["approval", "approve", t.id], wsPath());
        contractsProvider.refresh();
        void vscode.window.showInformationMessage(res.trim());
      } catch (err) {
        void vscode.window.showErrorMessage(`Approve failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.rejectTicket", async (node?: ApprovalNode) => {
      if (!node?.ticket) return;
      const t = node.ticket;
      try {
        const res = await runAtlas(["approval", "reject", t.id], wsPath());
        contractsProvider.refresh();
        void vscode.window.showInformationMessage(res.trim());
      } catch (err) {
        void vscode.window.showErrorMessage(`Reject failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.attachDebugger", async (arg?: string | HostNode) => {
      const target =
        typeof arg === "string"
          ? arg
          : arg?.alias ?? xrayProvider.activeHost ?? (await resolveHostTarget());
      if (!target || !isSafeHostTarget(target)) {
        if (target) void vscode.window.showErrorMessage(`Invalid host target '${target}'`);
        return;
      }
      const picked = await vscode.window.showQuickPick(
        DEBUG_PRESETS.map((p) => ({ label: p.label, description: `default port ${p.defaultPort}`, preset: p })),
        { placeHolder: `Select remote debugger runtime on ${target}` },
      );
      if (!picked) return;
      const portStr = await vscode.window.showInputBox({
        prompt: "Local & remote debugger port (127.0.0.1)",
        value: String(picked.preset.defaultPort),
      });
      if (!portStr) return;
      const port = Number.parseInt(portStr, 10);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        void vscode.window.showErrorMessage("Invalid port (1..65535).");
        return;
      }
      const remoteRoot = await vscode.window.showInputBox({
        prompt: "Remote repository root path",
        value: xrayProvider.rootPath || "/srv/app",
      });
      if (!remoteRoot || !remoteRoot.startsWith("/")) {
        void vscode.window.showErrorMessage("Remote root must be an absolute POSIX path.");
        return;
      }
      const spec = `127.0.0.1:${port}`;
      const term = vscode.window.createTerminal({
        name: `Debug Tunnel ${port}->${target}`,
        shellPath: "ssh",
        shellArgs: ["-o", "StrictHostKeyChecking=yes", "-o", "ExitOnForwardFailure=yes", "-o", "ForwardAgent=no", "-N", "-L", `127.0.0.1:${port}:${spec}`, "--", target],
      });
      term.show(true);
      contractsProvider.addForward(new ForwardNode(`${target}:dbg:${port}`, target, port, spec, term));

      const cfg = buildDebugLaunchConfig(picked.preset.runtime, target, port, remoteRoot);
      const ws = wsPath();
      if (ws) {
        const save = await vscode.window.showInformationMessage(
          `Debug tunnel open on 127.0.0.1:${port}. Add attach config to .vscode/launch.json?`,
          "Update launch.json",
          "Preview Only",
        );
        if (save === "Update launch.json") {
          const vsDir = path.join(ws, ".vscode");
          const launchPath = path.join(vsDir, "launch.json");
          let docJson: { version: string; configurations: Record<string, unknown>[] } = {
            version: "0.2.0",
            configurations: [],
          };
          if (fs.existsSync(launchPath)) {
            try {
              const parsed = JSON.parse(fs.readFileSync(launchPath, "utf8")) as {
                version?: string;
                configurations?: Record<string, unknown>[];
              };
              docJson = {
                version: parsed.version ?? "0.2.0",
                configurations: Array.isArray(parsed.configurations) ? parsed.configurations : [],
              };
            } catch {
              void vscode.window.showWarningMessage("Existing launch.json has comments/invalid JSON; previewing snippet instead.");
              output.clear();
              output.appendLine(JSON.stringify(cfg, null, 2));
              output.appendLine(`\n# Start remotely:\n${picked.preset.remoteHint}`);
              output.show(true);
              return;
            }
          }
          docJson.configurations.push(cfg);
          fs.mkdirSync(vsDir, { recursive: true });
          fs.writeFileSync(launchPath, `${JSON.stringify(docJson, null, 2)}\n`, "utf8");
          const opened = await vscode.workspace.openTextDocument(vscode.Uri.file(launchPath));
          await vscode.window.showTextDocument(opened, { preview: true });
        } else if (save === "Preview Only") {
          output.clear();
          output.appendLine(JSON.stringify(cfg, null, 2));
          output.appendLine(`\n# Start remotely:\n${picked.preset.remoteHint}`);
          output.show(true);
        }
      }
      output.appendLine(`[ssh-atlas] Start remote debugger:\n  ${picked.preset.remoteHint}`);
    }),

    vscode.commands.registerCommand("sshAtlas.remoteGit", async (arg?: string | HostNode) => {
      const target =
        typeof arg === "string"
          ? arg
          : arg?.alias ?? xrayProvider.activeHost ?? (await resolveHostTarget());
      if (!target || !isSafeHostTarget(target)) {
        if (target) void vscode.window.showErrorMessage(`Invalid host target '${target}'`);
        return;
      }
      const repoPath = await vscode.window.showInputBox({
        prompt: `Remote Git repository path on ${target}`,
        value: remoteScm.activeHost === target && remoteScm.activeRepo ? remoteScm.activeRepo : xrayProvider.rootPath || "/srv/app",
      });
      if (!repoPath || !repoPath.startsWith("/")) {
        void vscode.window.showErrorMessage("Repository path must be an absolute POSIX path.");
        return;
      }
      await remoteScm.open(target, repoPath);
      await vscode.commands.executeCommand("workbench.view.scm");
    }),

    vscode.commands.registerCommand("sshAtlas.scmOpenDiff", (arg?: vscode.SourceControlResourceState | vscode.Uri) => remoteScm.openDiff(arg)),
    vscode.commands.registerCommand("sshAtlas.scmRefresh", () => remoteScm.refresh()),
    vscode.commands.registerCommand("sshAtlas.scmStage", (arg?: vscode.SourceControlResourceState) => remoteScm.stage(arg)),
    vscode.commands.registerCommand("sshAtlas.scmUnstage", (arg?: vscode.SourceControlResourceState) => remoteScm.unstage(arg)),
    vscode.commands.registerCommand("sshAtlas.scmDiscard", (arg?: vscode.SourceControlResourceState) => remoteScm.discard(arg)),
    vscode.commands.registerCommand("sshAtlas.scmCommit", () => remoteScm.commit()),
    vscode.commands.registerCommand("sshAtlas.scmPull", () => remoteScm.pull()),
    vscode.commands.registerCommand("sshAtlas.scmPush", () => remoteScm.push()),
    vscode.commands.registerCommand("sshAtlas.scmLog", () => remoteScm.showLog()),
    vscode.commands.registerCommand("sshAtlas.scmClose", () => {
      remoteScm.dispose();
      void vscode.window.showInformationMessage("Closed Remote Git SCM panel.");
    }),

    vscode.commands.registerCommand("sshAtlas.devMode", async (arg?: string | HostNode) => {
      const target =
        typeof arg === "string"
          ? arg
          : arg?.alias ?? xrayProvider.activeHost ?? (await resolveHostTarget());
      if (!target || !isSafeHostTarget(target)) {
        if (target) void vscode.window.showErrorMessage(`Invalid host target '${target}'`);
        return;
      }
      const isProdLike = requiresProdConfirmation(target);
      const panel = vscode.window.createWebviewPanel(
        "sshAtlas.devModeView",
        `Dev Mode: ${target}`,
        vscode.ViewColumn.One,
        { enableScripts: true, retainContextWhenHidden: true },
      );

      const loadState = async (): Promise<void> => {
        try {
          const [vitalsRaw, statusRaw] = await Promise.all([
            runAtlas(["probe", "vitals", target], wsPath()),
            runAtlas(["probe", "devmode-status", target], wsPath()),
          ]);
          const vitals = parseVitalsReport(vitalsRaw);
          const check = checkDevModeResources(vitals);
          const status = parseDevModeStatus(statusRaw);
          const nonce = crypto.randomBytes(16).toString("base64");
          panel.webview.html = renderDevModeHtml(
            target,
            isProdLike,
            vitals,
            check,
            status,
            status.workspace || xrayProvider.rootPath || "/srv/app",
            nonce,
          );
        } catch (err) {
          void vscode.window.showErrorMessage(`Dev Mode status check failed: ${(err as Error).message}`);
          panel.dispose();
        }
      };

      await loadState();

      panel.webview.onDidReceiveMessage(
        async (msg: { type?: string; payload?: DevModeStartPayload }) => {
          if (msg.type === "refresh") {
            await loadState();
            return;
          }
          if (msg.type === "stop") {
            const args = ["probe", "devmode-stop", target];
            if (isProdLike) {
              const confirm = await vscode.window.showWarningMessage(
                `Stop remote Dev Mode server on '${target}'?`,
                { modal: true },
                "Stop",
              );
              if (confirm !== "Stop") return;
              args.push("--approve-prod");
            }
            try {
              const res = await runAtlas(args, wsPath());
              void vscode.window.showInformationMessage(res.trim());
              await loadState();
            } catch (err) {
              void panel.webview.postMessage({ type: "error", message: (err as Error).message });
            }
            return;
          }
          if (msg.type === "uninstall") {
            const confirm = await vscode.window.showWarningMessage(
              `Uninstall Dev Mode (~/.local/share/ssh-atlas/devmode) and delete its token file on '${target}'?`,
              { modal: true },
              "Uninstall",
            );
            if (confirm !== "Uninstall") return;
            const args = ["probe", "devmode-uninstall", target];
            if (isProdLike) args.push("--approve-prod");
            try {
              const res = await runAtlas(args, wsPath());
              void vscode.window.showInformationMessage(res.trim());
              await loadState();
            } catch (err) {
              void panel.webview.postMessage({ type: "error", message: (err as Error).message });
            }
            return;
          }
          if (msg.type === "start" && msg.payload) {
            const check = validateDevModePayload(msg.payload);
            if (!check.ok) {
              void panel.webview.postMessage({ type: "error", message: check.error });
              return;
            }
            const v = check.value;
            const args = ["probe", "devmode-start", target, v.backend, String(v.port), v.workspace];
            if (isProdLike) {
              const confirm = await vscode.window.showWarningMessage(
                `Start ${v.backend} on Prod/unclassified host '${target}' (127.0.0.1:${v.port}, tunnel-only)?`,
                { modal: true },
                "Start",
              );
              if (confirm !== "Start") return;
              args.push("--approve-prod");
            } else if (v.allowLowRam) {
              args.push("--allow-low-ram");
            }
            // Ephemeral 32-byte token streamed via stdin only — never logged or passed on CLI.
            const token = crypto.randomBytes(32).toString("base64url");
            try {
              const res = await runAtlas(args, wsPath(), Buffer.from(`${token}\n`, "utf8"));
              const spec = `127.0.0.1:${v.port}`;
              const term = vscode.window.createTerminal({
                name: `DevMode ${v.port}->${target}`,
                shellPath: "ssh",
                shellArgs: [
                  "-o", "StrictHostKeyChecking=yes",
                  "-o", "ExitOnForwardFailure=yes",
                  "-o", "ForwardAgent=no",
                  "-N", "-L", `127.0.0.1:${v.port}:${spec}`,
                  "--", target,
                ],
              });
              term.show(true);
              contractsProvider.addForward(new ForwardNode(`${target}:devmode:${v.port}`, target, v.port, spec, term));

              const url =
                v.backend === "openvscode-server"
                  ? `http://127.0.0.1:${v.port}/?tkn=${encodeURIComponent(token)}&folder=${encodeURIComponent(v.workspace)}`
                  : `http://127.0.0.1:${v.port}/?folder=${encodeURIComponent(v.workspace)}`;
              if (v.backend === "code-server") {
                await vscode.env.clipboard.writeText(token);
                void vscode.window.showInformationMessage(`${res.trim()} — password copied to clipboard (never logged).`);
              } else {
                void vscode.window.showInformationMessage(`${res.trim()} — tunnel active on 127.0.0.1:${v.port}.`);
              }
              if (v.openInSimpleBrowser) {
                await vscode.commands.executeCommand("simpleBrowser.show", url);
              } else {
                await vscode.env.openExternal(vscode.Uri.parse(url));
              }
              await loadState();
            } catch (err) {
              void panel.webview.postMessage({ type: "error", message: (err as Error).message });
            }
          }
        },
        undefined,
        context.subscriptions,
      );
    }),

    vscode.commands.registerCommand("sshAtlas.runRemoteTask", async (arg?: string | HostNode) => {
      const target =
        typeof arg === "string"
          ? arg
          : arg?.alias ?? xrayProvider.activeHost ?? (await resolveHostTarget());
      if (!target || !isSafeHostTarget(target)) {
        if (target) void vscode.window.showErrorMessage(`Invalid host target '${target}'`);
        return;
      }
      const remoteDir = await vscode.window.showInputBox({
        prompt: `Remote working directory on ${target}`,
        value: xrayProvider.rootPath || "/srv/app",
      });
      if (!remoteDir || !remoteDir.startsWith("/")) {
        void vscode.window.showErrorMessage("Working directory must be an absolute POSIX path.");
        return;
      }
      const cmd = await vscode.window.showInputBox({
        prompt: `Build / test command to run on ${target}`,
        value: "cargo test",
      });
      if (!cmd?.trim()) return;
      if (requiresProdConfirmation(target)) {
        const confirm = await vscode.window.showWarningMessage(
          `Run '${cmd}' on Prod/unclassified host '${target}' in '${remoteDir}'?`,
          { modal: true },
          "Run Task",
        );
        if (confirm !== "Run Task") return;
      }
      const remoteCmd = buildRemoteTaskCommand(remoteDir, cmd.trim());
      const term = vscode.window.createTerminal({
        name: `Task: ${target}`,
        shellPath: "ssh",
        shellArgs: ["-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", "-t", "--", target, remoteCmd],
      });
      term.show(true);
    }),

    vscode.commands.registerCommand("sshAtlas.contractCheck", async () => {
      try {
        const res = await runAtlas(["contract", "check"], wsPath());
        contractsProvider.refresh();
        void vscode.window.showInformationMessage(res.trim());
      } catch (err) {
        void vscode.window.showErrorMessage(`Contract check failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.planChange", async () => {
      const target = xrayProvider.activeHost ?? (await resolveHostTarget());
      if (!target) return;
      const remotePath = await vscode.window.showInputBox({
        prompt: `Remote path to check preflight/contract on ${target}`,
        value: "/etc/nginx/nginx.conf",
      });
      if (!remotePath) return;
      try {
        const res = await runAtlas(["preflight", "detect", remotePath], wsPath());
        output.clear();
        output.appendLine(`Host: ${target}`);
        output.appendLine(res);
        output.show(true);
      } catch (err) {
        void vscode.window.showErrorMessage(`Preflight plan failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.verifyAudit", async () => {
      try {
        const res = await runAtlas(["audit", "verify"], wsPath());
        void vscode.window.showInformationMessage(res.trim());
      } catch (err) {
        void vscode.window.showErrorMessage(`Audit verify failed: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.portForward", async (node?: HostNode) => {
      const target = await resolveHostTarget(node);
      if (!target || !isSafeHostTarget(target)) {
        if (target) void vscode.window.showErrorMessage(`Invalid host target '${target}'`);
        return;
      }
      const localStr = await vscode.window.showInputBox({ prompt: "Local port (127.0.0.1)", value: "8080" });
      if (!localStr) return;
      const remoteHost = (await vscode.window.showInputBox({ prompt: "Remote target host", value: "127.0.0.1" })) || "127.0.0.1";
      const remoteStr = await vscode.window.showInputBox({ prompt: "Remote target port", value: "80" });
      if (!remoteStr) return;
      const localPort = Number.parseInt(localStr, 10);
      const remotePort = Number.parseInt(remoteStr, 10);
      if (!Number.isInteger(localPort) || localPort < 1 || localPort > 65535 || !Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535 || !isSafeHostTarget(remoteHost)) {
        void vscode.window.showErrorMessage("Invalid host or port (1..65535).");
        return;
      }
      const spec = `${remoteHost}:${remotePort}`;
      const term = vscode.window.createTerminal({
        name: `Forward ${localPort}->${target}:${remotePort}`,
        shellPath: "ssh",
        shellArgs: ["-o", "StrictHostKeyChecking=yes", "-o", "ExitOnForwardFailure=yes", "-o", "ForwardAgent=no", "-N", "-L", `127.0.0.1:${localPort}:${spec}`, "--", target],
      });
      term.show(true);
      contractsProvider.addForward(new ForwardNode(`${target}:${localPort}:${spec}`, target, localPort, spec, term));
      void vscode.window.showInformationMessage(`Tunnel active: http://127.0.0.1:${localPort} -> ${target} (${spec})`);
    }),

    vscode.commands.registerCommand("sshAtlas.stopForward", (node?: ForwardNode) => {
      if (node?.idKey) contractsProvider.removeForward(node.idKey);
    }),

    vscode.commands.registerCommand("sshAtlas.openForwardBrowser", async (node?: ForwardNode) => {
      if (!node) return;
      await vscode.env.openExternal(vscode.Uri.parse(`http://127.0.0.1:${node.localPort}`));
    }),

    vscode.commands.registerCommand("sshAtlas.multiExec", async () => {
      const aliases = hostsProvider.getAliases();
      if (aliases.length === 0) {
        void vscode.window.showWarningMessage("No hosts configured in ~/.ssh/config yet.");
        return;
      }
      const picked = await vscode.window.showQuickPick(aliases, {
        canPickMany: true,
        placeHolder: "Select hosts for MultiExec broadcast (Prod requires confirmation)",
      });
      if (!picked || picked.length === 0) return;
      const cmd = await vscode.window.showInputBox({ prompt: "Command to execute across selected hosts", value: "uptime" });
      if (!cmd) return;
      const hasProd = picked.some((h) => requiresProdConfirmation(h));
      const args = ["multiexec", picked.join(",")];
      if (hasProd) {
        const confirm = await vscode.window.showWarningMessage(
          `Run '${cmd}' on Prod hosts (${picked.join(", ")})?`,
          { modal: true },
          "Run on Prod",
        );
        if (confirm !== "Run on Prod") return;
        args.push("--allow-prod");
      }
      args.push("--", "/bin/sh", "-c", cmd);
      try {
        const res = await runAtlas(args, wsPath());
        output.clear();
        output.appendLine(res);
        output.show(true);
      } catch (err) {
        void vscode.window.showErrorMessage(`MultiExec stopped: ${(err as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.importPpk", async () => {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: { "PuTTY Key": ["ppk"] },
        title: "Select PuTTY .ppk key to convert to OpenSSH",
      });
      if (!picked?.[0]) return;
      const outPath = path.join(os.homedir(), ".ssh", path.basename(picked[0].fsPath, ".ppk"));
      try {
        const res = await runAtlas(["key", "convert-ppk", picked[0].fsPath, outPath]);
        void vscode.window.showInformationMessage(res.trim());
      } catch (err) {
        void vscode.window.showErrorMessage((err as Error).message);
      }
    }),

    vscode.commands.registerCommand("sshAtlas.openRdp", (node?: HostNode) => {
      const host = node?.alias;
      if (!host || !isSafeHostTarget(host)) return;
      if (process.platform !== "win32") {
        void vscode.window.showInformationMessage(`Use your local RDP client to connect to ${host}:3389`);
        return;
      }
      const term = vscode.window.createTerminal({ name: `RDP: ${host}`, shellPath: "mstsc", shellArgs: [`/v:${host}`] });
      term.show(true);
    }),

    vscode.commands.registerCommand("sshAtlas.openX11", async (node?: HostNode) => {
      const target = await resolveHostTarget(node);
      if (!target || !isSafeHostTarget(target)) return;
      const term = vscode.window.createTerminal({
        name: `SSH X11: ${target}`,
        shellPath: "ssh",
        shellArgs: ["-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", "-X", "--", target],
      });
      term.show();
    }),
  );
}

export function deactivate(): void {
  // Independent binary lifecycle keeps MCP sessions active.
}
