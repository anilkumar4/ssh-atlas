export type DebugRuntime = "debugpy" | "node" | "dlv" | "gdbserver";

export interface DebugPreset {
  runtime: DebugRuntime;
  label: string;
  defaultPort: number;
  remoteHint: string;
}

export const DEBUG_PRESETS: DebugPreset[] = [
  {
    runtime: "debugpy",
    label: "Python (debugpy)",
    defaultPort: 5678,
    remoteHint: "python3 -m debugpy --listen 127.0.0.1:5678 --wait-for-client app.py",
  },
  {
    runtime: "node",
    label: "Node.js (--inspect)",
    defaultPort: 9229,
    remoteHint: "node --inspect=127.0.0.1:9229 app.js",
  },
  {
    runtime: "dlv",
    label: "Go (dlv headless)",
    defaultPort: 2345,
    remoteHint: "dlv debug --headless --listen=127.0.0.1:2345 --api-version=2 --accept-multiclient",
  },
  {
    runtime: "gdbserver",
    label: "C / C++ / Rust (gdbserver)",
    defaultPort: 1234,
    remoteHint: "gdbserver 127.0.0.1:1234 ./target/debug/app",
  },
];

export function buildDebugLaunchConfig(
  runtime: DebugRuntime,
  host: string,
  localPort: number,
  remoteRoot: string,
): Record<string, unknown> {
  if (runtime === "debugpy") {
    return {
      name: `SSH Atlas: Python (${host}:${localPort})`,
      type: "debugpy",
      request: "attach",
      connect: { host: "127.0.0.1", port: localPort },
      pathMappings: [{ localRoot: "${workspaceFolder}", remoteRoot }],
    };
  }
  if (runtime === "node") {
    return {
      name: `SSH Atlas: Node.js (${host}:${localPort})`,
      type: "pwa-node",
      request: "attach",
      address: "127.0.0.1",
      port: localPort,
      localRoot: "${workspaceFolder}",
      remoteRoot,
      skipFiles: ["<node_internals>/**"],
    };
  }
  if (runtime === "dlv") {
    return {
      name: `SSH Atlas: Go (${host}:${localPort})`,
      type: "go",
      request: "attach",
      mode: "remote",
      host: "127.0.0.1",
      port: localPort,
      remotePath: remoteRoot,
    };
  }
  return {
    name: `SSH Atlas: gdbserver (${host}:${localPort})`,
    type: "cppdbg",
    request: "launch",
    program: "${workspaceFolder}/target/debug/app",
    cwd: "${workspaceFolder}",
    MIMode: "gdb",
    miDebuggerServerAddress: `127.0.0.1:${localPort}`,
    sourceFileMap: { [remoteRoot]: "${workspaceFolder}" },
  };
}

export interface GitStatusEntry {
  code: string;
  file: string;
}

export interface GitStatusReport {
  branch: string;
  changes: GitStatusEntry[];
}

export interface GitScmEntry {
  indexCode: string;
  workCode: string;
  file: string;
  untracked: boolean;
}

export interface GitStatusSplit {
  branch: string;
  staged: GitScmEntry[];
  unstaged: GitScmEntry[];
}

export function parseGitStatusSplit(output: string): GitStatusSplit {
  let branch = "(detached)";
  const staged: GitScmEntry[] = [];
  const unstaged: GitScmEntry[] = [];

  for (const rawLine of output.split(/\r?\n/)) {
    if (!rawLine) continue;
    if (rawLine.startsWith("## ")) {
      branch = rawLine.slice(3).trim();
      continue;
    }
    if (rawLine.length < 4) continue;
    const x = rawLine[0];
    const y = rawLine[1];
    const filePart = rawLine.slice(3).trim();
    const arrowIdx = filePart.indexOf(" -> ");
    const file = arrowIdx >= 0 ? filePart.slice(arrowIdx + 4).trim() : filePart;
    if (!file) continue;

    if (x === "?" && y === "?") {
      unstaged.push({ indexCode: "?", workCode: "?", file, untracked: true });
      continue;
    }
    if (x !== " ") {
      staged.push({ indexCode: x, workCode: y, file, untracked: false });
    }
    if (y !== " ") {
      unstaged.push({ indexCode: x, workCode: y, file, untracked: false });
    }
  }
  return { branch, staged, unstaged };
}

export function parseGitStatusPorcelain(output: string): GitStatusReport {
  let branch = "(detached)";
  const changes: GitStatusEntry[] = [];
  for (const rawLine of output.split(/\r?\n/)) {
    if (!rawLine) continue;
    if (rawLine.startsWith("## ")) {
      branch = rawLine.slice(3).trim();
      continue;
    }
    if (rawLine.length >= 4) {
      const code = rawLine.slice(0, 2).trim() || "??";
      const filePart = rawLine.slice(3).trim();
      const arrowIdx = filePart.indexOf(" -> ");
      const file = arrowIdx >= 0 ? filePart.slice(arrowIdx + 4).trim() : filePart;
      if (file) changes.push({ code, file });
    }
  }
  return { branch, changes };
}

export function posixQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

export function buildRemoteTaskCommand(remoteDir: string, command: string): string {
  return `cd -- ${posixQuote(remoteDir)} && ${command}`;
}
