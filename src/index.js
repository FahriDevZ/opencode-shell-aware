import os from "node:os";
import { spawnSync } from "node:child_process";

/**
 * @typedef {Object} ProcessChainEntry
 * @property {number} pid Parent process ID captured from the runtime process tree.
 * @property {number} ppid Parent process' parent ID.
 * @property {string} name Process executable name as reported by the OS.
 * @property {string} path Full executable path when the OS provides it.
 */

/**
 * @typedef {"environment" | "process-chain" | "unknown"} DetectionSource
 */

/**
 * @typedef {Object} TerminalMatch
 * @property {string} label Human-readable terminal label.
 * @property {DetectionSource} source Where the terminal information came from.
 */

/**
 * @typedef {Object} ShellCandidate
 * @property {string} name Normalized process name such as `pwsh` or `bash`.
 * @property {string} executable Executable path or raw process name.
 * @property {"environment" | "process-chain"} source Where the shell information came from.
 */

/**
 * @typedef {Object} ShellContext
 * @property {string} family Stable shell family identifier.
 * @property {string} label Human-readable shell label.
 * @property {string} commandStyle Command syntax family the agent should prefer.
 * @property {string} pathStyle Path syntax family the agent should prefer.
 */

/**
 * @typedef {Object} RuntimeContext
 * @property {string} platform Node.js platform ID.
 * @property {string} arch CPU architecture label.
 * @property {string} release OS release string.
 * @property {string} osLabel Human-readable OS label.
 * @property {string} family Stable shell family identifier.
 * @property {string} label Human-readable shell label.
 * @property {string} executable Shell executable path when available.
 * @property {string} commandStyle Command syntax family the agent should prefer.
 * @property {string} pathStyle Path syntax family the agent should prefer.
 * @property {"high" | "medium" | "low"} confidence Detection confidence used in prompt and environment hints.
 * @property {string} terminalProgram Human-readable terminal host label when detected.
 * @property {DetectionSource} terminalSource Where terminal information came from.
 */

const SHELL_TOOL_IDS = new Set(["bash", "shell", "command"]);
const KNOWN_SHELL_PROCESS_NAMES = new Set([
  "pwsh",
  "pwsh-preview",
  "powershell",
  "cmd",
  "bash",
  "sh",
  "zsh",
  "fish",
  "nu",
  "nushell",
  "mintty",
]);
const WINDOWS_GIT_BASH_PROCESS_NAMES = new Set(["bash", "sh", "mintty"]);
const POWERSHELL_PROCESS_NAMES = new Set(["pwsh", "pwsh-preview", "powershell"]);

const SHELL_LABELS = {
  powershell: "PowerShell",
  cmd: "Command Prompt",
  "git-bash": "Git Bash",
  bash: "Bash",
  zsh: "zsh",
  fish: "fish",
  nushell: "Nushell",
  sh: "POSIX sh",
  unknown: "Unknown shell",
};

const TERMINAL_ENV_LABELS = {
  vscode: "VS Code integrated terminal",
  "vscode-insiders": "VS Code integrated terminal",
  cursor: "Cursor integrated terminal",
  wezterm: "WezTerm",
  warpterminal: "Warp",
  "warp-terminal": "Warp",
  apple_terminal: "Apple Terminal",
  "iterm.app": "iTerm2",
};

const TERMINAL_PROCESS_LABELS = {
  windowsterminal: "Windows Terminal",
  wt: "Windows Terminal",
  wezterm: "WezTerm",
  "wezterm-gui": "WezTerm",
  code: "VS Code integrated terminal",
  "code-insiders": "VS Code integrated terminal",
  cursor: "Cursor integrated terminal",
  warp: "Warp",
  "warp-terminal": "Warp",
  mintty: "Git Bash terminal",
  tabby: "Tabby",
  alacritty: "Alacritty",
  kitty: "kitty",
  hyper: "Hyper",
  konsole: "Konsole",
  "gnome-terminal": "GNOME Terminal",
  "gnome-terminal-server": "GNOME Terminal",
  terminal: "Apple Terminal",
  iterm2: "iTerm2",
  tmux: "tmux",
};

/**
 * Reads the first non-empty environment variable from the provided keys.
 *
 * @param {NodeJS.ProcessEnv | Record<string, string | undefined>} env
 * @param {...string} keys
 * @returns {string}
 */
function getEnvValue(env, ...keys) {
  for (const key of keys) {
    const value = env[key];
    if (typeof value === "string" && value.trim()) {
      return value.trim();
    }
  }

  return "";
}

/**
 * Normalizes an executable path into a lowercase process name.
 *
 * Examples:
 * - `C:\\Windows\\System32\\cmd.exe` -> `cmd`
 * - `/usr/bin/zsh` -> `zsh`
 *
 * @param {string | undefined | null} value
 * @returns {string}
 */
function normalizeProcessName(value) {
  if (!value) {
    return "";
  }

  const normalized = String(value)
    .trim()
    .replace(/^"+|"+$/g, "")
    .replace(/\\/g, "/");
  const basename = normalized.slice(normalized.lastIndexOf("/") + 1);
  return basename.replace(/\.exe$/i, "").toLowerCase();
}

/**
 * Normalizes terminal program identifiers such as `TERM_PROGRAM`.
 *
 * @param {string | undefined | null} value
 * @returns {string}
 */
function normalizeTermProgram(value) {
  return String(value || "").trim().toLowerCase();
}

/**
 * Converts `process.platform` into a user-facing operating system label.
 *
 * @param {string} platform
 * @returns {string}
 */
function buildOsLabel(platform) {
  if (platform === "win32") {
    return "Windows";
  }

  if (platform === "darwin") {
    return "macOS";
  }

  if (platform === "linux") {
    return "Linux";
  }

  return platform;
}

/**
 * Detects the terminal host from environment variables.
 *
 * This is less authoritative than process-chain inspection, but still useful
 * when the parent shell cannot be inspected.
 *
 * @param {NodeJS.ProcessEnv | Record<string, string | undefined>} env
 * @param {string} platform
 * @returns {TerminalMatch | null}
 */
function detectTerminalFromEnv(env, platform) {
  const termProgram = normalizeTermProgram(getEnvValue(env, "TERM_PROGRAM"));
  if (termProgram && TERMINAL_ENV_LABELS[termProgram]) {
    return {
      label: TERMINAL_ENV_LABELS[termProgram],
      source: "environment",
    };
  }

  if (getEnvValue(env, "WT_SESSION")) {
    return {
      label: "Windows Terminal",
      source: "environment",
    };
  }

  if (getEnvValue(env, "TABBY_CONFIG_DIRECTORY")) {
    return {
      label: "Tabby",
      source: "environment",
    };
  }

  if (getEnvValue(env, "TERMUX_VERSION")) {
    return {
      label: "Termux",
      source: "environment",
    };
  }

  if (platform === "win32" && getEnvValue(env, "MSYSTEM")) {
    return {
      label: "Git Bash terminal",
      source: "environment",
    };
  }

  return null;
}

/**
 * Detects the terminal host from the captured parent process chain.
 *
 * @param {ProcessChainEntry[]} processChain
 * @returns {TerminalMatch | null}
 */
function detectTerminalFromProcessChain(processChain) {
  for (const processInfo of processChain) {
    const name = normalizeProcessName(processInfo.name || processInfo.path);
    if (TERMINAL_PROCESS_LABELS[name]) {
      return {
        label: TERMINAL_PROCESS_LABELS[name],
        source: "process-chain",
      };
    }
  }

  return null;
}

/**
 * Picks the first shell-like process from the parent process chain.
 *
 * @param {ProcessChainEntry[]} processChain
 * @returns {ShellCandidate | null}
 */
function detectShellCandidate(processChain) {
  for (const processInfo of processChain) {
    const name = normalizeProcessName(processInfo.name || processInfo.path);
    if (KNOWN_SHELL_PROCESS_NAMES.has(name)) {
      return {
        name,
        executable: processInfo.path || processInfo.name || "",
        source: "process-chain",
      };
    }
  }

  return null;
}

/**
 * Falls back to shell detection through environment variables.
 *
 * @param {NodeJS.ProcessEnv | Record<string, string | undefined>} env
 * @param {string} platform
 * @returns {ShellCandidate | null}
 */
function detectShellFromEnv(env, platform) {
  const shellPath = getEnvValue(env, "SHELL");
  const shellName = normalizeProcessName(shellPath);
  if (shellName) {
    return {
      name: shellName,
      executable: shellPath,
      source: "environment",
    };
  }

  if (platform === "win32" && getEnvValue(env, "MSYSTEM")) {
    return {
      name: "bash",
      executable: shellPath || "bash.exe",
      source: "environment",
    };
  }

  const comSpec = getEnvValue(env, "ComSpec", "COMSPEC");
  const comSpecName = normalizeProcessName(comSpec);
  if (platform === "win32" && comSpecName) {
    return {
      name: comSpecName,
      executable: comSpec,
      source: "environment",
    };
  }

  return null;
}

/**
 * Maps a raw shell candidate into the behavioral contract the agent should use.
 *
 * @param {ShellCandidate | null} candidate
 * @param {NodeJS.ProcessEnv | Record<string, string | undefined>} env
 * @param {string} platform
 * @returns {ShellContext}
 */
function resolveShellFamily(candidate, env, platform) {
  const name = candidate?.name || "";
  const msystem = getEnvValue(env, "MSYSTEM");

  if (platform === "win32") {
    if (msystem || WINDOWS_GIT_BASH_PROCESS_NAMES.has(name)) {
      return {
        family: "git-bash",
        label: SHELL_LABELS["git-bash"],
        commandStyle: "bash",
        pathStyle: "git-bash",
      };
    }

    if (POWERSHELL_PROCESS_NAMES.has(name)) {
      return {
        family: "powershell",
        label: SHELL_LABELS.powershell,
        commandStyle: "powershell",
        pathStyle: "windows",
      };
    }

    if (name === "cmd") {
      return {
        family: "cmd",
        label: SHELL_LABELS.cmd,
        commandStyle: "cmd",
        pathStyle: "windows",
      };
    }
  }

  if (name === "bash") {
    return {
      family: "bash",
      label: SHELL_LABELS.bash,
      commandStyle: "bash",
      pathStyle: "posix",
    };
  }

  if (name === "zsh") {
    return {
      family: "zsh",
      label: SHELL_LABELS.zsh,
      commandStyle: "bash",
      pathStyle: "posix",
    };
  }

  if (name === "fish") {
    return {
      family: "fish",
      label: SHELL_LABELS.fish,
      commandStyle: "fish",
      pathStyle: "posix",
    };
  }

  if (name === "nu" || name === "nushell") {
    return {
      family: "nushell",
      label: SHELL_LABELS.nushell,
      commandStyle: "nushell",
      pathStyle: platform === "win32" ? "windows" : "posix",
    };
  }

  if (name === "sh") {
    return {
      family: "sh",
      label: SHELL_LABELS.sh,
      commandStyle: "sh",
      pathStyle: "posix",
    };
  }

  if (platform === "win32") {
    return {
      family: "powershell",
      label: SHELL_LABELS.powershell,
      commandStyle: "powershell",
      pathStyle: "windows",
    };
  }

  return {
    family: "bash",
    label: SHELL_LABELS.bash,
    commandStyle: "bash",
    pathStyle: "posix",
  };
}

/**
 * Produces the command-syntax rules appended to prompts and tool descriptions.
 *
 * @param {RuntimeContext} context
 * @returns {string}
 */
function buildCommandGuidance(context) {
  switch (context.commandStyle) {
    case "powershell":
      return "Prefer PowerShell syntax, cmdlets, and `$env:NAME`. Do not default to bash, zsh, or Unix-only flags when a PowerShell-native form exists.";
    case "cmd":
      return "Prefer cmd.exe syntax such as `%NAME%`, `dir`, and `copy`. Do not emit PowerShell cmdlets unless you explicitly invoke PowerShell.";
    case "bash":
      if (context.family === "git-bash") {
        return "Use POSIX shell syntax because the session was launched from Git Bash on Windows. Avoid PowerShell cmdlets and cmd.exe-only syntax.";
      }
      return "Use POSIX shell syntax. Avoid Windows PowerShell and cmd.exe syntax.";
    case "fish":
      return "Prefer fish-compatible syntax and avoid assuming bash-specific features unless you explicitly invoke bash.";
    case "nushell":
      return "Prefer Nushell-compatible syntax and pipelines. Avoid assuming bash or PowerShell semantics.";
    case "sh":
      return "Use portable POSIX sh syntax and avoid shell-specific extensions when possible.";
    default:
      return "Use commands that match the detected shell instead of defaulting to Linux/macOS examples.";
  }
}

/**
 * Produces the path-style rules appended to prompts and tool descriptions.
 *
 * @param {RuntimeContext} context
 * @returns {string}
 */
function buildPathGuidance(context) {
  switch (context.pathStyle) {
    case "windows":
      return "Use Windows path semantics. Prefer backslashes for examples that target the active shell directly.";
    case "git-bash":
      return "When the shell interprets the path, prefer Git Bash style paths such as `/c/Users/...` or project-relative paths. Use `C:\\...` only when a Windows-native program explicitly requires it.";
    case "posix":
      return "Use POSIX path semantics with forward slashes.";
    default:
      return "Prefer project-relative paths when possible.";
  }
}

/**
 * Formats a compact shell-tool hint so the model sees shell constraints before
 * writing commands.
 *
 * @param {RuntimeContext} context
 * @returns {string}
 */
function buildShellToolGuidance(context) {
  return [
    `Runtime detected by opencode-shell-aware: ${context.label} on ${context.osLabel}.`,
    buildCommandGuidance(context),
    buildPathGuidance(context),
    "If you need a different shell, say so explicitly before suggesting the command.",
  ].join(" ");
}


/**
 * Builds the system prompt fragment injected into every OpenCode chat session.
 *
 * @param {RuntimeContext} context
 * @returns {string}
 */
export function buildSystemPrompt(context) {
  const lines = [
    "Runtime context for shell commands in this session:",
    `OS: ${context.osLabel} (${context.platform}/${context.arch}).`,
    `Shell: ${context.label}${context.executable ? ` via ${context.executable}` : ""}.`,
  ];

  if (context.confidence !== "high") {
    lines.push(
      `Detection confidence: ${context.confidence}. If user input or tool output contradicts this, prefer the newer evidence.`,
    );
  }

  lines.push(
    "When suggesting or executing shell commands:",
    `- ${buildCommandGuidance(context)}`,
    `- ${buildPathGuidance(context)}`,
    "- If a step requires a different shell, explain the mismatch before suggesting that command.",
  );

  return lines.join("\n");
}


/**
 * Converts PowerShell JSON output into a normalized process chain.
 *
 * @param {string} stdout
 * @returns {ProcessChainEntry[]}
 */
function parseWindowsProcessChain(stdout) {
  if (!stdout.trim()) {
    return [];
  }

  try {
    const parsed = JSON.parse(stdout);
    const items = Array.isArray(parsed) ? parsed : [parsed];
    return items
      .map((item) => ({
        pid: Number(item.pid ?? item.ProcessId ?? 0),
        ppid: Number(item.ppid ?? item.ParentProcessId ?? 0),
        name: item.name ?? item.Name ?? "",
        path: item.path ?? item.ExecutablePath ?? "",
      }))
      .filter((item) => item.pid > 0);
  } catch {
    return [];
  }
}

/**
 * Walks the Windows parent process tree using PowerShell/CIM.
 *
 * The plugin prefers this route on Windows because it can reliably distinguish
 * `pwsh`, `powershell`, `cmd`, and Git Bash launch chains.
 *
 * @param {number} [startPid=process.ppid]
 * @returns {ProcessChainEntry[]}
 */
function collectWindowsProcessChain(startPid = process.ppid) {
  const script = `
$seen = @{}
$rows = New-Object System.Collections.Generic.List[Object]
$current = ${startPid}
while ($current -gt 0 -and -not $seen.ContainsKey($current)) {
  $seen[$current] = $true
  $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $current"
  if (-not $proc) { break }
  $rows.Add([PSCustomObject]@{
    pid = [int]$proc.ProcessId
    ppid = [int]$proc.ParentProcessId
    name = [string]$proc.Name
    path = [string]$proc.ExecutablePath
  })
  $current = [int]$proc.ParentProcessId
}
$rows | ConvertTo-Json -Compress -Depth 3
`.trim();

  for (const binary of ["powershell.exe", "pwsh.exe"]) {
    const result = spawnSync(binary, ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], {
      encoding: "utf8",
      windowsHide: true,
    });

    if (!result.error && result.status === 0) {
      return parseWindowsProcessChain(result.stdout || "");
    }
  }

  return [];
}

/**
 * Walks the POSIX parent process tree using `ps`.
 *
 * @param {number} [startPid=process.ppid]
 * @returns {ProcessChainEntry[]}
 */
function collectPosixProcessChain(startPid = process.ppid) {
  const chain = [];
  const seen = new Set();
  let currentPid = startPid;

  while (currentPid > 0 && !seen.has(currentPid)) {
    seen.add(currentPid);
    const result = spawnSync("ps", ["-o", "pid=,ppid=,comm=", "-p", String(currentPid)], {
      encoding: "utf8",
    });

    if (result.error || result.status !== 0) {
      break;
    }

    const line = (result.stdout || "").trim();
    if (!line) {
      break;
    }

    const match = line.match(/^(\d+)\s+(\d+)\s+(.+)$/);
    if (!match) {
      break;
    }

    const [, pidText, parentPidText, name] = match;
    const pid = Number(pidText);
    const ppid = Number(parentPidText);

    chain.push({
      pid,
      ppid,
      name: name.trim(),
      path: name.trim(),
    });

    currentPid = ppid;
  }

  return chain;
}

/**
 * Collects the active process chain using the platform-appropriate strategy.
 *
 * @returns {ProcessChainEntry[]}
 */
function collectProcessChain() {
  if (process.platform === "win32") {
    return collectWindowsProcessChain();
  }

  return collectPosixProcessChain();
}

/**
 * Converts detection evidence into a confidence label for prompt messaging.
 *
 * @param {ShellCandidate | null} shellCandidate
 * @returns {"high" | "medium" | "low"}
 */
function buildConfidence(shellCandidate) {
  if (shellCandidate?.source === "process-chain") {
    return "high";
  }

  if (shellCandidate?.source === "environment") {
    return "medium";
  }

  return "low";
}

/**
 * Generates the environment variables injected into every shell invocation.
 *
 * @param {RuntimeContext} runtimeContext
 * @returns {Record<string, string>}
 */
function buildRuntimeEnv(runtimeContext) {
  return {
    OPENCODE_RUNTIME_OS: runtimeContext.osLabel,
    OPENCODE_RUNTIME_SHELL: runtimeContext.family,
    OPENCODE_RUNTIME_COMMAND_STYLE: runtimeContext.commandStyle,
    OPENCODE_RUNTIME_PATH_STYLE: runtimeContext.pathStyle,
    OPENCODE_RUNTIME_CONFIDENCE: runtimeContext.confidence,
  };
}

/**
 * Infers the runtime context from a mix of process-chain and environment data.
 *
 * `processChain` is injectable so the detection logic can be unit-tested
 * without depending on the local machine state.
 *
 * @param {Object} [options]
 * @param {string} [options.platform=process.platform]
 * @param {string} [options.arch=process.arch]
 * @param {string} [options.release=os.release()]
 * @param {NodeJS.ProcessEnv | Record<string, string | undefined>} [options.env=process.env]
 * @param {ProcessChainEntry[]} [options.processChain=[]]
 * @returns {RuntimeContext}
 */
export function inferRuntimeContext({
  platform = process.platform,
  arch = process.arch,
  release = os.release(),
  env = process.env,
  processChain = [],
} = {}) {
  const shellCandidate = detectShellCandidate(processChain) || detectShellFromEnv(env, platform) || null;
  const shellContext = resolveShellFamily(shellCandidate, env, platform);
  const terminalContext = detectTerminalFromEnv(env, platform) || detectTerminalFromProcessChain(processChain);
  const confidence = buildConfidence(shellCandidate);

  const context = {
    platform,
    arch,
    release,
    osLabel: buildOsLabel(platform),
    family: shellContext.family,
    label: shellContext.label,
    executable: shellCandidate?.executable || "",
    commandStyle: shellContext.commandStyle,
    pathStyle: shellContext.pathStyle,
    confidence,
    terminalProgram: terminalContext?.label || "",
    terminalSource: terminalContext?.source || "unknown",
  };

  return context;
}

/**
 * Detects runtime context from the current Node.js process.
 *
 * @returns {RuntimeContext}
 */
export function detectRuntimeContext() {
  return inferRuntimeContext({
    processChain: collectProcessChain(),
  });
}

/**
 * Limits tool-definition patching to shell execution tools.
 *
 * @param {string} toolID
 * @returns {boolean}
 */
function shouldPatchShellTool(toolID) {
  if (SHELL_TOOL_IDS.has(toolID)) {
    return true;
  }

  return toolID.includes("bash") || toolID.includes("shell");
}

/**
 * OpenCode plugin entry point.
 *
 * The plugin injects shell-aware instructions into the model system prompt,
 * strengthens shell tool descriptions, and exports runtime metadata as
 * environment variables for executed commands.
 *
 * @param {{ client: { app?: { log?: (payload: unknown) => Promise<unknown> } } }} input
 * @returns {Promise<Record<string, Function>>}
 */
export const ShellAwarePlugin = async ({ client }) => {
  const runtimeContext = detectRuntimeContext();
  const systemPrompt = buildSystemPrompt(runtimeContext);
  const shellToolGuidance = buildShellToolGuidance(runtimeContext);
  const runtimeEnv = buildRuntimeEnv(runtimeContext);

  try {
    await client.app.log({
      body: {
        service: "opencode-shell-aware",
        level: "info",
        message: "Detected runtime context",
        extra: runtimeContext,
      },
    });
  } catch {
    // Logging is optional; failures here should never block plugin initialization.
  }

  return {
    "experimental.chat.system.transform": async (_input, output) => {
      output.system.push(systemPrompt);
    },
    "tool.definition": async (input, output) => {
      if (!shouldPatchShellTool(input.toolID)) {
        return;
      }

      output.description = `${output.description}\n\n${shellToolGuidance}`.trim();
    },
    "shell.env": async (_input, output) => {
      Object.assign(output.env, runtimeEnv);
    },
  };
};

export default ShellAwarePlugin;
