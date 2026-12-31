import * as vscode from "vscode";
import { requiresProdConfirmation } from "./helpers";
import { type GitScmEntry, parseGitStatusSplit } from "./workspace_bridge";

export interface DiffContentSink {
  setContent(uri: vscode.Uri, text: string): void;
}

export interface RemoteScmDeps {
  runAtlas: (args: string[], cwd?: string, stdin?: Uint8Array) => Promise<string>;
  runAtlasBuffer: (args: string[], cwd?: string, stdin?: Uint8Array) => Promise<Buffer>;
  diffSink: DiffContentSink;
  wsPath: () => string | undefined;
}

function formatStatusLabel(section: "staged" | "working", entry: GitScmEntry): string {
  if (entry.untracked) return "U";
  return section === "staged" ? entry.indexCode : entry.workCode;
}

export class RemoteScmManager {
  private scm: vscode.SourceControl | undefined;
  private stagedGroup: vscode.SourceControlResourceGroup | undefined;
  private workingGroup: vscode.SourceControlResourceGroup | undefined;
  private readonly entryMap = new Map<string, { section: "staged" | "working"; entry: GitScmEntry }>();
  activeHost: string | undefined;
  activeRepo: string | undefined;
  activeBranch = "";

  constructor(private readonly deps: RemoteScmDeps) {}

  async open(host: string, repoPath: string): Promise<void> {
    if (this.activeHost !== host || this.activeRepo !== repoPath || !this.scm) {
      this.dispose();
      this.activeHost = host;
      this.activeRepo = repoPath;
      const scm = vscode.scm.createSourceControl("ssh-atlas-git", `SSH Atlas: ${host} (${repoPath})`);
      scm.inputBox.placeholder = "Commit message (streamed via stdin — zero CLI quoting)";
      scm.acceptInputCommand = { command: "sshAtlas.scmCommit", title: "Commit" };
      const staged = scm.createResourceGroup("staged", "Staged Changes");
      const working = scm.createResourceGroup("working", "Changes");
      staged.hideWhenEmpty = false;
      working.hideWhenEmpty = false;
      this.scm = scm;
      this.stagedGroup = staged;
      this.workingGroup = working;
    }
    await this.refresh();
  }

  private ensureActive(): { host: string; repo: string } | undefined {
    if (!this.activeHost || !this.activeRepo) {
      void vscode.window.showInformationMessage("Open Remote Git SCM from a host first.");
      return undefined;
    }
    return { host: this.activeHost, repo: this.activeRepo };
  }

  private resourceKey(section: "staged" | "working", file: string): vscode.Uri {
    return vscode.Uri.from({
      scheme: "sshatlas-scm",
      authority: this.activeHost ?? "host",
      path: `/${file}`,
      query: `section=${section}`,
    });
  }

  private toResourceState(section: "staged" | "working", entry: GitScmEntry): vscode.SourceControlResourceState {
    const uri = this.resourceKey(section, entry.file);
    this.entryMap.set(uri.toString(), { section, entry });
    const badge = formatStatusLabel(section, entry);
    return {
      resourceUri: uri,
      decorations: {
        strikeThrough: badge === "D",
        tooltip: `${section === "staged" ? "Staged" : "Working"} (${badge}): ${entry.file}`,
      },
      command: {
        command: "sshAtlas.scmOpenDiff",
        title: "Open Remote Diff",
        arguments: [uri],
      },
    };
  }

  async refresh(): Promise<void> {
    const ctx = this.ensureActive();
    if (!ctx || !this.scm || !this.stagedGroup || !this.workingGroup) return;
    try {
      const raw = await this.deps.runAtlas(["probe", "git-status", ctx.host, ctx.repo], this.deps.wsPath());
      const parsed = parseGitStatusSplit(raw);
      this.activeBranch = parsed.branch;
      this.entryMap.clear();
      this.stagedGroup.resourceStates = parsed.staged.map((e) => this.toResourceState("staged", e));
      this.workingGroup.resourceStates = parsed.unstaged.map((e) => this.toResourceState("working", e));
      this.scm.count = parsed.staged.length + parsed.unstaged.length;
      this.scm.statusBarCommands = [
        { command: "sshAtlas.scmLog", title: `$(git-branch) ${parsed.branch}`, tooltip: "View recent 15 commits" },
      ];
    } catch (err) {
      void vscode.window.showErrorMessage(`Remote Git refresh failed: ${(err as Error).message}`);
    }
  }

  private resolveEntry(arg?: vscode.SourceControlResourceState | vscode.Uri): { section: "staged" | "working"; entry: GitScmEntry } | undefined {
    const uri = arg instanceof vscode.Uri ? arg : arg?.resourceUri;
    if (!uri) return undefined;
    return this.entryMap.get(uri.toString());
  }

  async openDiff(arg?: vscode.SourceControlResourceState | vscode.Uri): Promise<void> {
    const ctx = this.ensureActive();
    const resolved = this.resolveEntry(arg);
    if (!ctx || !resolved) return;
    const { section, entry } = resolved;
    const remoteAbs = `${ctx.repo.replace(/\/+$/, "")}/${entry.file}`;
    const stamp = Date.now();
    const leftLabel = section === "staged" ? "HEAD" : "index";
    const rightLabel = section === "staged" ? "index" : "working";

    const safeShow = async (rev: "head" | "index"): Promise<string> => {
      try {
        return await this.deps.runAtlas(["probe", "git-show", ctx.host, ctx.repo, rev, entry.file], this.deps.wsPath());
      } catch {
        return "";
      }
    };

    try {
      const leftText =
        section === "staged"
          ? entry.indexCode === "A"
            ? ""
            : await safeShow("head")
          : entry.untracked
            ? ""
            : await safeShow("index");
      const rightText =
        section === "staged"
          ? entry.indexCode === "D"
            ? ""
            : await safeShow("index")
          : entry.workCode === "D"
            ? ""
            : (await this.deps.runAtlasBuffer(["probe", "read-raw", ctx.host, remoteAbs], this.deps.wsPath())).toString("utf8");

      const leftUri = vscode.Uri.from({
        scheme: "sshatlas-diff",
        authority: `${ctx.host}-${leftLabel}`,
        path: `/${entry.file}`,
        query: `t=${stamp}`,
      });
      const rightUri = vscode.Uri.from({
        scheme: "sshatlas-diff",
        authority: `${ctx.host}-${rightLabel}`,
        path: `/${entry.file}`,
        query: `t=${stamp}`,
      });
      this.deps.diffSink.setContent(leftUri, leftText);
      this.deps.diffSink.setContent(rightUri, rightText);
      await vscode.commands.executeCommand(
        "vscode.diff",
        leftUri,
        rightUri,
        `${ctx.host}: ${entry.file} (${leftLabel} ↔ ${rightLabel})`,
      );
    } catch (err) {
      void vscode.window.showErrorMessage(`Remote diff failed: ${(err as Error).message}`);
    }
  }

  private async maybeConfirmProd(host: string, actionLabel: string, forceModal = false): Promise<string[] | undefined> {
    if (forceModal || requiresProdConfirmation(host)) {
      const pick = await vscode.window.showWarningMessage(
        `${actionLabel} on '${host}'?`,
        { modal: true },
        "Proceed",
      );
      if (pick !== "Proceed") return undefined;
      return ["--approve-prod"];
    }
    return [];
  }

  async stage(arg?: vscode.SourceControlResourceState): Promise<void> {
    const ctx = this.ensureActive();
    const resolved = this.resolveEntry(arg);
    if (!ctx || !resolved) return;
    const extra = await this.maybeConfirmProd(ctx.host, `Stage '${resolved.entry.file}'`);
    if (!extra) return;
    try {
      await this.deps.runAtlas(["probe", "git-stage", ctx.host, ctx.repo, resolved.entry.file, ...extra], this.deps.wsPath());
      await this.refresh();
    } catch (err) {
      void vscode.window.showErrorMessage(`Stage failed: ${(err as Error).message}`);
    }
  }

  async unstage(arg?: vscode.SourceControlResourceState): Promise<void> {
    const ctx = this.ensureActive();
    const resolved = this.resolveEntry(arg);
    if (!ctx || !resolved) return;
    const extra = await this.maybeConfirmProd(ctx.host, `Unstage '${resolved.entry.file}'`);
    if (!extra) return;
    try {
      await this.deps.runAtlas(["probe", "git-unstage", ctx.host, ctx.repo, resolved.entry.file, ...extra], this.deps.wsPath());
      await this.refresh();
    } catch (err) {
      void vscode.window.showErrorMessage(`Unstage failed: ${(err as Error).message}`);
    }
  }

  async discard(arg?: vscode.SourceControlResourceState): Promise<void> {
    const ctx = this.ensureActive();
    const resolved = this.resolveEntry(arg);
    if (!ctx || !resolved) return;
    if (resolved.entry.untracked) {
      void vscode.window.showInformationMessage("Discard only applies to tracked files (remove untracked files via SSH terminal).");
      return;
    }
    const extra = await this.maybeConfirmProd(
      ctx.host,
      `Discard ALL unstaged edits in '${resolved.entry.file}' (cannot be undone)`,
      true,
    );
    if (!extra) return;
    try {
      await this.deps.runAtlas(["probe", "git-discard", ctx.host, ctx.repo, resolved.entry.file, ...extra], this.deps.wsPath());
      await this.refresh();
    } catch (err) {
      void vscode.window.showErrorMessage(`Discard failed: ${(err as Error).message}`);
    }
  }

  async commit(): Promise<void> {
    const ctx = this.ensureActive();
    if (!ctx || !this.scm) return;
    const message = this.scm.inputBox.value.trim();
    if (!message) {
      void vscode.window.showWarningMessage("Enter a commit message in the Remote Git input box first.");
      return;
    }
    const extra = await this.maybeConfirmProd(ctx.host, `Commit staged changes in '${ctx.repo}'`);
    if (!extra) return;
    try {
      const res = await this.deps.runAtlas(
        ["probe", "git-commit", ctx.host, ctx.repo, ...extra],
        this.deps.wsPath(),
        Buffer.from(`${message}\n`, "utf8"),
      );
      this.scm.inputBox.value = "";
      void vscode.window.showInformationMessage(res.trim() || "Commit created.");
      await this.refresh();
    } catch (err) {
      void vscode.window.showErrorMessage(`Commit failed: ${(err as Error).message}`);
    }
  }

  async pull(): Promise<void> {
    const ctx = this.ensureActive();
    if (!ctx) return;
    const extra = await this.maybeConfirmProd(ctx.host, `Pull (--ff-only) into '${ctx.repo}'`);
    if (!extra) return;
    try {
      const res = await this.deps.runAtlas(["probe", "git-pull", ctx.host, ctx.repo, ...extra], this.deps.wsPath());
      void vscode.window.showInformationMessage(res.trim() || "Pulled (--ff-only).");
      await this.refresh();
    } catch (err) {
      void vscode.window.showErrorMessage(`Pull failed: ${(err as Error).message}`);
    }
  }

  async push(): Promise<void> {
    const ctx = this.ensureActive();
    if (!ctx) return;
    const extra = await this.maybeConfirmProd(
      ctx.host,
      `Push '${ctx.repo}' (${this.activeBranch || "HEAD"}) to remote origin`,
      requiresProdConfirmation(ctx.host) || ctx.host.toLowerCase().includes("stag"),
    );
    if (!extra) return;
    try {
      const res = await this.deps.runAtlas(["probe", "git-push", ctx.host, ctx.repo, ...extra], this.deps.wsPath());
      void vscode.window.showInformationMessage(res.trim() || "Push complete.");
      await this.refresh();
    } catch (err) {
      void vscode.window.showErrorMessage(`Push failed: ${(err as Error).message}`);
    }
  }

  async showLog(): Promise<void> {
    const ctx = this.ensureActive();
    if (!ctx) return;
    try {
      const logRaw = await this.deps.runAtlas(["probe", "git-log", ctx.host, ctx.repo, "15"], this.deps.wsPath());
      const doc = await vscode.workspace.openTextDocument({
        content: logRaw || "(no commits)",
        language: "log",
      });
      await vscode.window.showTextDocument(doc, { preview: true });
    } catch (err) {
      void vscode.window.showErrorMessage(`Git log failed: ${(err as Error).message}`);
    }
  }

  dispose(): void {
    this.entryMap.clear();
    this.stagedGroup?.dispose();
    this.workingGroup?.dispose();
    this.scm?.dispose();
    this.stagedGroup = undefined;
    this.workingGroup = undefined;
    this.scm = undefined;
    this.activeHost = undefined;
    this.activeRepo = undefined;
    this.activeBranch = "";
  }
}
