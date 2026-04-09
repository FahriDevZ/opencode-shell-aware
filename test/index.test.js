import test from "node:test";
import assert from "node:assert/strict";

import { buildSystemPrompt, inferRuntimeContext } from "../src/index.js";

test("detects PowerShell launched from Windows Terminal", () => {
  const context = inferRuntimeContext({
    platform: "win32",
    arch: "x64",
    release: "10.0.22631",
    env: {
      WT_SESSION: "1",
      ComSpec: "C:\\Windows\\System32\\cmd.exe",
    },
    processChain: [
      {
        pid: 1200,
        ppid: 1100,
        name: "pwsh.exe",
        path: "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
      },
      {
        pid: 1100,
        ppid: 1000,
        name: "WindowsTerminal.exe",
        path: "C:\\Program Files\\WindowsApps\\Microsoft.WindowsTerminal\\WindowsTerminal.exe",
      },
    ],
  });

  assert.equal(context.family, "powershell");
  assert.equal(context.commandStyle, "powershell");
  assert.equal(context.pathStyle, "windows");
  assert.equal(context.terminalProgram, "Windows Terminal");
  assert.equal(context.confidence, "high");
});

test("detects cmd.exe on Windows", () => {
  const context = inferRuntimeContext({
    platform: "win32",
    arch: "x64",
    release: "10.0.19045",
    env: {
      ComSpec: "C:\\Windows\\System32\\cmd.exe",
    },
    processChain: [
      {
        pid: 2200,
        ppid: 2100,
        name: "cmd.exe",
        path: "C:\\Windows\\System32\\cmd.exe",
      },
    ],
  });

  assert.equal(context.family, "cmd");
  assert.equal(context.commandStyle, "cmd");
  assert.equal(context.pathStyle, "windows");
});

test("detects Git Bash on Windows", () => {
  const context = inferRuntimeContext({
    platform: "win32",
    arch: "x64",
    release: "10.0.22631",
    env: {
      MSYSTEM: "MINGW64",
      SHELL: "/usr/bin/bash",
    },
    processChain: [
      {
        pid: 3200,
        ppid: 3100,
        name: "bash.exe",
        path: "C:\\Program Files\\Git\\bin\\bash.exe",
      },
      {
        pid: 3100,
        ppid: 3000,
        name: "mintty.exe",
        path: "C:\\Program Files\\Git\\usr\\bin\\mintty.exe",
      },
    ],
  });

  assert.equal(context.family, "git-bash");
  assert.equal(context.commandStyle, "bash");
  assert.equal(context.pathStyle, "git-bash");
  assert.equal(context.terminalProgram, "Git Bash terminal");
});

test("falls back to zsh on macOS from environment", () => {
  const context = inferRuntimeContext({
    platform: "darwin",
    arch: "arm64",
    release: "24.4.0",
    env: {
      SHELL: "/bin/zsh",
      TERM_PROGRAM: "iTerm.app",
    },
    processChain: [],
  });

  assert.equal(context.family, "zsh");
  assert.equal(context.commandStyle, "bash");
  assert.equal(context.pathStyle, "posix");
  assert.equal(context.terminalProgram, "iTerm2");
  assert.equal(context.confidence, "medium");
});

test("system prompt includes shell-specific guidance", () => {
  const prompt = buildSystemPrompt(
    inferRuntimeContext({
      platform: "win32",
      arch: "x64",
      release: "10.0.22631",
      env: {
        WT_SESSION: "1",
      },
      processChain: [
        {
          pid: 4200,
          ppid: 4100,
          name: "pwsh.exe",
          path: "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
        },
        {
          pid: 4100,
          ppid: 4000,
          name: "WindowsTerminal.exe",
          path: "C:\\Program Files\\WindowsApps\\Microsoft.WindowsTerminal\\WindowsTerminal.exe",
        },
      ],
    }),
  );

  assert.match(prompt, /Runtime context for shell commands in this session:/i);
  assert.match(prompt, /PowerShell syntax/i);
  assert.match(prompt, /Windows path semantics/i);
  assert.ok(!prompt.includes("Detection confidence:"));
  assert.ok(!prompt.includes("Terminal:"));
});

test("system prompt includes confidence guidance when detection is not high", () => {
  const prompt = buildSystemPrompt(
    inferRuntimeContext({
      platform: "darwin",
      arch: "arm64",
      release: "24.4.0",
      env: {
        SHELL: "/bin/zsh",
        TERM_PROGRAM: "iTerm.app",
      },
      processChain: [],
    }),
  );

  assert.match(prompt, /Detection confidence: medium/i);
  assert.match(prompt, /prefer the newer evidence/i);
});
