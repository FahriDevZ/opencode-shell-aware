# opencode-shell-aware

[Source](https://github.com/FahriDevZ/opencode-shell-aware) | [Issues](https://github.com/FahriDevZ/opencode-shell-aware/issues)

OpenCode plugin that tells the agent which OS and shell are active in the current session, so it stops defaulting to Linux or macOS command syntax when you are actually in Windows PowerShell, `cmd`, or Git Bash.

## What it does

- Detects the runtime OS, architecture, and release.
- Detects the active shell when possible by inspecting the parent process chain.
- Distinguishes Windows PowerShell, `cmd.exe`, Git Bash, and common POSIX shells.
- Detects common terminal hosts such as Windows Terminal, VS Code, Cursor, iTerm2, and WezTerm for diagnostics and heuristics.
- Injects that context into the active OpenCode session through `experimental.chat.system.transform`.
- Patches the shell tool description so the model sees the shell-specific rules before generating commands.
- Exports a small set of runtime hints into every shell execution through environment variables.

## Install from npm

Add the package name to your OpenCode config:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "plugin": ["opencode-shell-aware"]
}
```

OpenCode installs npm plugins automatically using Bun at startup and caches them in `~/.cache/opencode/node_modules/`.

After updating the config, restart OpenCode.

## Install from a local file

Use this while developing the plugin locally. Copy or symlink [`src/index.js`](src/index.js) into one of these locations:

- Project-local: `.opencode/plugins/shell-aware.js`
- Global: `~/.config/opencode/plugins/shell-aware.js`

Windows PowerShell example:

```powershell
New-Item -ItemType Directory -Force "$HOME\.config\opencode\plugins" | Out-Null
Copy-Item ".\src\index.js" "$HOME\.config\opencode\plugins\shell-aware.js"
```

POSIX example:

```bash
mkdir -p ~/.config/opencode/plugins
cp ./src/index.js ~/.config/opencode/plugins/shell-aware.js
```

After that, restart OpenCode.

## Exported environment variables

- `OPENCODE_RUNTIME_OS`
- `OPENCODE_RUNTIME_SHELL`
- `OPENCODE_RUNTIME_COMMAND_STYLE`
- `OPENCODE_RUNTIME_PATH_STYLE`
- `OPENCODE_RUNTIME_CONFIDENCE`

## Notes

- The plugin currently relies on OpenCode's experimental hook `experimental.chat.system.transform` to append runtime guidance to the session system prompt.
- The injected system prompt is intentionally compact and scoped to shell/runtime decisions because that guidance is evaluated on every model turn.
- Terminal-host detection is kept out of the system prompt because the shell and path rules are the primary behavior signals.
- Git Bash on Windows is treated as POSIX shell syntax with Windows-specific path caveats.
- If process-chain inspection fails, the plugin falls back to environment-variable heuristics and marks the confidence as `medium` or `low`.

## Development

Run the test suite with:

```bash
npm test
```

Before publishing, verify the package contents with:

```bash
npm pack --dry-run
```

## Publish

For this unscoped package, publish with:

```bash
npm publish
```