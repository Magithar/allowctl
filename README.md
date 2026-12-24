# allowctl

AI coding agents like Claude Code can run commands and change files on your computer. Every time you choose "always allow", they keep that permission.

`allowctl` shows what your agents can do without asking you, and can switch them to look-but-don't-touch. You can undo it anytime.

It is not on npm yet, so you need [Rust](https://rustup.rs) for now. Open a terminal and install it:

```sh
cargo install --locked --git https://github.com/Magithar/allowctl allowctl
```

Then run:

```sh
allowctl
```

If it says `command not found`, run this once and try again (on macOS; on Linux, use `~/.bashrc`):

```sh
echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
```

You will see something like this:

```text
Claude Code
  Can do this without asking you:
    ! Run any command on this computer
    ! Use the connected github tools (MCP)
    - Open docs.example.com

Want them to look but not touch? allowctl can make them read-only until you undo it.
...
Make this change? You can undo it anytime with allowctl undo. [y/N]
```

Answer `y`, then start a new chat in your agent (OpenCode 2 applies it right away). Changed your mind? `allowctl undo` puts your settings back.

**Prefer to click?** Run `allowctl setup` once, start a new chat in Claude Code, Codex, or OpenCode, and say "Use allowctl to make you read-only". See [Use it from your agent](#use-it-from-your-agent).

It works with **Claude Code**, **OpenAI Codex**, and **OpenCode**, with **Gemini CLI** as a preview. It runs only on your computer and needs no account or token. It edits settings; it is not a sandbox, and it tells you what it can't control.

## What it does

- Scans user, project, project-local, system, and managed configuration without changing it.
- Classifies shell execution, file writes, network egress, credential reads, MCP servers, trust bypasses, and related grants.
- Labels access it cannot control: OAuth credentials, live sessions, hooks, plugins, runtime flags, and the dynamic tool surface of MCP servers.
- Produces a dry-run plan before any edit.
- Takes an owner-only snapshot, applies only the files it owns, verifies the result, and writes an audit trail.
- Restores the snapshot, with conflict detection and an explicit `--force` override.

## What it does not do

`allowctl` needs no login, token, API key, or network access: every command reads and edits local configuration only.

`allowctl` does **not** revoke OAuth tokens, close running sessions, inspect live process state, enforce managed enterprise policy, or claim that an agent is unable to reach something outside its configuration. It edits configuration; it is not a sandbox.

## Compatibility

How far each agent has been tested. "Fixture-tested" means the adapter passes the automated suite against sample configuration files but has not been checked against a real installation.

| Agent | Status | Last tested version | Evidence |
| --- | --- | --- | --- |
| Claude Code | Supported | 2.1.335 (2026-12-24) | A live runtime check on macOS (also passed on 2.1.296, 2026-10-25): after `readonly` and after `off`, real `Write` and `Bash` calls could not run, including with `bypassPermissions` and `--dangerously-skip-permissions`; `restore` returned settings byte for byte ([p0-audit 058](docs/p0-audit.md#058-claude-code-runtime-enforcement-test)) |
| OpenAI Codex | Supported | 0.172.0 (2026-12-24) | The real program on macOS, driven by a scripted local model: after `readonly` and after `off`, file writes, a patch, command network access, and an MCP tool were all refused, also with a trusted project that allowed everything (locked from inside that project). A request to leave the sandbox went to the user, and declining it changed nothing. On 0.155.1 only the effective sandbox was checked, for each config layer ([p0-audit 057](docs/p0-audit.md#057-codex-layers-requirements-profiles-web_search)) |
| OpenCode | Supported from 2.2.3 | 2.4.5 (2026-12-24) | The real program on macOS, driven by a scripted local model with `--auto`: after `readonly` and after `off`, file writes, edits, commands, subagents, and an MCP tool were all refused. The `readonly` run used a project whose own settings allowed everything; `undo` returned the file byte for byte. OpenCode 1.x was not run; see [OpenCode](#opencode) |
| Gemini CLI | Preview | — | Fixture-tested only. Not yet checked against a real Gemini CLI install |

Agent configuration formats change between releases. Newer versions than those listed may add settings that allowctl does not model; those should surface as `INCOMPLETE` or `FAIL`, never `PASS`. Please report any version that behaves differently.

### Other agents

`scan`, `status`, and `verify` also report other coding agents found on the machine that allowctl does not support yet: Cursor, GitHub Copilot CLI, Grok Build, Windsurf, Amp, Goose, Crush, Kiro, Qwen Code, Cline CLI, Continue, Factory Droid, Augment, and Aider. allowctl finds them only by checking whether their default configuration location exists (honoring `CURSOR_CONFIG_DIR`, `COPILOT_HOME`, `GROK_HOME`, and `XDG_CONFIG_HOME`). It never reads or edits their files, so their permissions are not checked, and a `PASS` from `verify` covers only the supported agents. An agent installed somewhere else, or only as an editor extension, is not detected.

| Platform | Binary | Status |
| --- | --- | --- |
| macOS arm64 and x64 | Yes | Tests run in CI on arm64; live agent checks were run on macOS |
| Linux x64 and arm64 | Yes, statically linked (musl) | Tests run in CI on x64. The binary needs no particular glibc version; the arm64 build was checked on Ubuntu 20.04, Debian 11, and Alpine |
| Windows x64 and arm64 | Experimental | Only the build and `--version` are checked in CI; the test suite does not run on Windows yet, so review every `--dry-run` before applying |

Known issue: when Claude Code has cached a server-managed policy (`~/.claude/remote-settings.json`), allowctl reports it as residual access, so the result is `INCOMPLETE` and `verify` exits 2, even if the cache holds no policy. It fails safe (no false `PASS`). See [docs/p0-audit.md](docs/p0-audit.md#incomplete-in-the-isolated-home-explained).

## Install

With npm (Node.js 18 or newer), once the first release is published. Until then, install from source below.

```sh
npm install --global allowctl
# or
npx allowctl scan --all
```

The npm package selects a prebuilt binary for macOS, Linux, or Windows on x64 or arm64. See [packages/npm/README.md](packages/npm/README.md) for supported platforms and offline options.

Or download an archive for your platform from [GitHub Releases](https://github.com/Magithar/allowctl/releases) and check it against `SHA256SUMS`. Each archive has a build provenance attestation you can check with `gh attestation verify <archive> --repo Magithar/allowctl`.

On macOS, the binaries are not yet signed with an Apple Developer ID. An archive downloaded in a browser is quarantined, and Gatekeeper refuses to run the binary, saying Apple cannot verify it. Installs with npm, `curl`, or `gh release download` do not set the quarantine flag and are not affected. If you downloaded in a browser, check the archive against `SHA256SUMS` first, then remove the quarantine flag from the extracted binary:

```sh
xattr -d com.apple.quarantine ./allowctl
```

From a checkout of this repository (Rust 1.85 or newer):

```sh
cargo install --locked --path crates/allowctl-cli
```

Cargo installs to `~/.cargo/bin`. If your shell then says `command not found: allowctl`, add that folder to your `PATH` as shown at the top of this page.

### Agent Skill

The repository ships an Agent Skill that teaches coding agents to audit and reduce
permissions without changing anything unless explicitly asked. Copy it into your
agent's skills directory:

```sh
mkdir -p ~/.claude/skills
cp -R skills/allowctl ~/.claude/skills/allowctl
```

See [skills/README.md](skills/README.md) for project-scope installation and other
Agent Skills hosts.

## Build

```sh
cargo build --release
# binary: target/release/allowctl
```

Run the test suite:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
npm test --prefix packages/npm
node scripts/validate-skills.mjs
```

Build npm tarballs for one or more Rust targets:

```sh
./scripts/package-npm.sh aarch64-apple-darwin x86_64-unknown-linux-musl
```

## Everyday commands

```sh
allowctl                      # see what your agents can do, and offer to make them read-only
allowctl readonly             # let agents look but not touch
allowctl off                  # the same, and also no web access
allowctl verify               # check that the restrictions are still in place
allowctl undo                 # undo the last change; repeat to undo earlier ones
allowctl setup                # approve changes from inside Claude Code, Codex, or OpenCode
```

Every change shows a plan and asks first. Add `--dry-run` to only see the plan, `--details` for every rule, file, and check, or `--agent claude` for one agent.

Non-interactive use requires `--yes`:

```sh
allowctl off --yes
```

### Commands

| Command | Purpose |
| --- | --- |
| *(none)* | Show what your agents can do. In a terminal, offer to make them read-only. |
| `scan [--agent <id>] [--json]` | Discover agents, sources, permissions, findings, and coverage. |
| `status [--json]` | Summarized table and highest-risk grants. With `--json`, the same report as `scan`. |
| `mcp [--agent <id>] [--json]` | Inventory MCP servers with enabled, disabled, or blocked status. |
| `off` | Deny shell, writes, delegation, MCP, and network; revoke trusted Codex project access. |
| `readonly` | Preserve reads and network, deny shell, writes, delegation, MCP, and sandbox escalation. |
| `revoke --grant <id>` | Revoke only the selected grant(s). Repeat `--grant`. |
| `verify [--agent <id>] [--json]` | Re-evaluate saved checks and rescan for remaining modeled access, for the agents the last operation targeted. |
| `restore [--snapshot <id>] [--force] [--yes]` | Restore a snapshot, refusing to overwrite unrelated edits unless forced. Without `--snapshot`, undoes the latest change not yet undone. Alias: `undo`. |
| `diff [--json]` | Compare the two most recent scans. If they covered different agents, for example after `--agent`, the other agents' permissions show as added or removed. |
| `setup [--agent <id>] [--yes]` | Connect allowctl to Claude Code, Codex, and OpenCode as an MCP server. |
| `serve` | Run a local MCP server so an agent can scan, preview, and, with your approval, restrict. See [Use it from your agent](#use-it-from-your-agent). |
| `completions <shell>` | Generate bash, zsh, fish, PowerShell, or Elvish completions. |

`--json` and `--details` are global flags and may appear before or after the subcommand.

### Use it from your agent

```sh
allowctl setup
```

This connects allowctl to Claude Code, Codex, and OpenCode. Start a new session and say "Use allowctl to make you read-only". The agent shows every change first and then asks for your approval; the change is applied only if it still matches what was shown. The approval prompt says in plain words what will change; allowctl writes that text and refuses any other wording.

`setup` registers `allowctl serve`, a local MCP server that opens no network port and needs no token. For Claude Code it runs `claude mcp add`, so the `claude` command must be installed. For Codex it adds an `mcp_servers.allowctl` table to `config.toml`, with approval always required for restricting. Run `allowctl setup` again if you move or reinstall allowctl elsewhere. It refuses to run under `npx`, whose temporary folder can disappear, and while restrictions are in place, because they block the server; run `allowctl undo` first. Unlike `off` and `readonly`, it takes no snapshot, so `allowctl undo` does not remove the connection. To disconnect, run `claude mcp remove allowctl -s user` or `codex mcp remove allowctl`; for OpenCode, delete the `allowctl` entry under `mcp` (or `mcp.servers`) and the `allowctl_restrict` rule from the global `opencode.json` or `opencode.jsonc`.

- **Approval.** Claude Code is told to ask a person on every `restrict` call, including in `bypassPermissions` mode. That prompt is enforced by the agent, not by allowctl.
- **Undo from a terminal.** The server has no restore tool and refuses changes that would give access back. Run `allowctl undo`.
- **It turns itself off.** `off` and `readonly` block MCP tools, including this server.
- **Results go to your agent's model.** They include file paths, settings, and redacted rule summaries.
- **OpenCode.** `setup` sets `allowctl_restrict` to `ask`. Choose "Allow once", so that it asks every time; in the app, it is under the small arrow next to "Allow always". OpenCode skips that question when it runs with `--auto`, after you choose "Allow always", or when a project's own settings allow the tool.
- **Codex.** If `approvals_reviewer` is `auto_review`, a model answers the approval request instead of you, until the restrictions are applied.
- **Custom locations in Codex.** Codex does not pass every environment variable to MCP servers. `setup` lists the ones you have set (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `GEMINI_CLI_HOME`, `OPENCODE_CONFIG_DIR`, `XDG_CONFIG_HOME`, `ALLOWCTL_HOME`); run it again if that changes.

### Shell completions

```sh
allowctl completions bash > ~/.local/share/bash-completion/completions/allowctl
allowctl completions zsh > ~/.zfunc/_allowctl
allowctl completions fish > ~/.config/fish/completions/allowctl.fish
```

For PowerShell, evaluate `allowctl completions powershell | Out-String | Invoke-Expression` from your profile.

### Targeting

- Without a target, or with `--all`, a profile applies to every installed supported agent.
- `--agent claude|codex|gemini|opencode` applies it to one agent.
- `--grant <id>` (repeatable) revokes only those grant IDs and does not enforce a profile.

When a grant target is used, `verify` checks only the selected grants and does not report unrelated permissions as violations.

## Profiles

| | `off` | `readonly` |
| --- | --- | --- |
| Shell execution | denied | denied |
| File writes / edits | denied | denied |
| Agent delegation | denied | denied |
| MCP tool access | denied | denied |
| Network tools | denied | preserved |
| Additional read roots | removed | preserved |
| Codex approval policy | `on-request` | `on-request` |
| Codex approval reviewer | `user` | `user` |
| Codex sandbox | `read-only` | `read-only` |
| Codex writable roots | removed | removed |
| Codex project trust | revoked | preserved |
| Claude Code permission mode | `default`, or a stricter `plan` or `dontAsk` | `default`, or a stricter `plan` or `dontAsk` |
| Gemini approval mode | `default`, or a stricter `plan` | `default`, or a stricter `plan` |
| Gemini YOLO / always-allow | disabled | disabled |
| Gemini user policy | shell, writes, delegation, network, MCP denied | shell, writes, delegation, MCP denied |
| Gemini folder trust checking | enabled | enabled |
| Gemini trusted folders | reported, not edited | reported, not edited |
| OpenCode policies | shell, edits, subagents, web, MCP denied | shell, edits, subagents, MCP denied |

Claude Code deny rules, `defaultMode: default` (a stricter `plan` or `dontAsk` is kept), and `disableBypassPermissionsMode` are written to the user settings file (`~/.claude/settings.json`, created if missing), the only file Claude Code loads in every project; deny rules there override allow rules from any scope. Project files in the working directory that set an auto-approving mode are reset to `default`. Existing unrelated keys, comments (Codex TOML), and unrelated permission rules are preserved. `~/.claude.json` and `.mcp.json` are scanned but never rewritten. MCP tools are denied with `mcp__*`; revoking a project `.mcp.json` server also adds it to `disabledMcpjsonServers` so Claude Code does not start it. Use `allowctl mcp` to inspect server status.

### Codex

- **`readonly` keeps projects trusted**, and Codex applies a trusted project's own `.codex/config.toml` over yours. allowctl restricts the project you run it in. For other trusted projects and their git worktrees, it reads the file in the top folder and reports `INCOMPLETE` if it could undo the restrictions. Settings deeper inside those projects are not checked. `off` stops trusting all of them.
- **Who approves.** Codex can let a model answer approval requests (`approvals_reviewer`). allowctl sets that back to you. The launch flag `--approve-for-me` still turns it on for one session.

### OpenCode

OpenCode allows almost everything unless told otherwise, so `scan` lists those defaults too. allowctl adds deny entries to `policies` in the global `opencode.json` or `opencode.jsonc` (both, if both exist) and keeps your comments. Global policies outrank project settings, agent settings, saved approvals, and `--auto`. OpenCode 2 picks them up within a moment, even in a chat that is already open; a command already on its way may still finish.

- **OpenCode 1.x ignores policies.** allowctl also writes the older `permission` setting, but a project can override it. When allowctl sees no sign of version 2, `verify` reports `INCOMPLETE`.
- **Plugins and custom tools** run their own code and are reported as residual access.
- **Git worktrees and scheduled prompts** are not covered by policies. allowctl hides those tools, but a project can turn them back on.
- **Organization policy** from the OpenCode Console can lift a global policy, and allowctl cannot see it.

### Gemini CLI

Gemini CLI is restricted through a user-level settings file and an allowctl-managed policy file (`~/.gemini/allowctl-policy.toml`, added to `policyPaths`). Gemini stops loading `~/.gemini/policies/` once `policyPaths` lists anything, so when no other path is configured allowctl also lists that directory, keeping your own policy rules in force. The policy is global to every Gemini project: it denies shell, writes, delegation, and all MCP servers, and it denies network tools for `off` but not `readonly`. This is required because Gemini disables workspace policy files; dangerous project `settings.json` grants are read-only and are shadowed by the user policy. The `allowctl-policy.toml` file is created if `~/.gemini` exists, and `settings.json` is created if missing. In `settings.json`, allowctl also limits `tools.core`: a list you already have loses its write, shell, network, and MCP tools as the profile requires, and otherwise a read-only set is written. Folder trust checking is enabled; `trustedFolders.json` is read but never edited, so a trusted folder remains residual access.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. `off`/`readonly` can be `0` while reporting `INCOMPLETE` residual access. |
| `1` | Operational error: I/O, parse failure, conflict, unsafe path, missing state. |
| `2` | Verification failure, a change refused without `--yes` in a non-interactive session, or an invalid request: an unknown flag, targets that cannot be combined, or an agent the command does not cover. |

`verify` exits `2` for failed checks **and** for residual access outside allowctl's control, including hooks, plugins, extensions, commands set in Claude Code settings (such as `statusLine` and `apiKeyHelper`), allow rules for tools allowctl does not recognize, trusted Gemini folders, managed policy, and Codex execution-policy rules, which can act outside the applied policy. `off` and `readonly` exit `0` when all controllable checks pass, even if residual access is reported; the output says `INCOMPLETE` in that case.

## State and safety

- State lives in `${ALLOWCTL_HOME:-~/.allowctl}` with `0700` directories and `0600` files.
- Every change made by `off`, `readonly`, and `revoke` is preceded by a snapshot. `setup` is the exception: it adds one server entry and takes no snapshot.
- Snapshots contain the exact prior bytes of edited files. They may contain credentials, so they are owner-only.
- Edits use a temp file, `fsync`, and atomic rename.
- Before writing, allowctl re-hashes each target and aborts on a conflict.
- Claude Code settings with invalid values (for example `"allow": "Bash"` instead of a list) are refused, because Claude Code can ignore the whole file, deny rules included.
- If a write or receipt fails, already-written files are rolled back.
- Snapshot IDs and stored filenames are validated; symlinked configuration is never modified.
- Raw permission-rule text is never printed or persisted by allowctl. Rules are shown as redacted summaries such as `Bash(curl …)` plus a stable id; receipts store a SHA-256 of a rule instead of the rule. Only snapshots hold exact prior bytes, for restore.
- MCP environment values are never printed; output redacts control characters.

## Configuration discovery

Claude Code:

- `$CLAUDE_CONFIG_DIR` or `~/.claude/settings.json`
- `.claude/settings.json` in the working directory
- `.claude/settings.local.json` at the git root and, as a legacy location, in the working directory
- managed settings, read-only: the server-managed cache (`~/.claude/remote-settings.json`), `managed-settings.json`, `managed-settings.d/*.json`, and `managed-mcp.json` in the system directory; an MDM profile (`com.anthropic.claudecode`) is detected but cannot be read, so it reports `INCOMPLETE`
- `~/.claude.json` project `allowedTools`/`mcpServers` (read-only)
- project `.mcp.json` (read-only; enforcement uses permission deny rules and `disabledMcpjsonServers`)

OpenCode:

- `$OPENCODE_CONFIG_DIR`, `$XDG_CONFIG_HOME/opencode`, or `~/.config/opencode`: `opencode.json` and `opencode.jsonc` (editable)
- `opencode.json(c)` and `.opencode/opencode.json(c)` in the working directory and its parents; read-only
- `opencode.json(c)` at `/etc/opencode/` on Linux, `/Library/Application Support/opencode/` on macOS, or `%ProgramData%\opencode\` on Windows; read-only
- `OPENCODE_CONFIG` and `OPENCODE_CONFIG_CONTENT`, reported as residual access when set

Gemini CLI:

- `$GEMINI_CLI_HOME` or `$HOME`, with configuration under `.gemini/` (`~/.gemini`)
- `~/.gemini/settings.json` (editable user settings)
- `.gemini/settings.json` in the working directory, only when the folder is trusted; read-only
- `~/.gemini/trustedFolders.json` (`GEMINI_CLI_TRUSTED_FOLDERS_PATH`), including `//` comments
- `~/.gemini/policies/*.toml`, `policyPaths`, and `adminPolicyPaths`; read-only except `~/.gemini/allowctl-policy.toml`
- system defaults and system settings at `/etc/gemini-cli/` on Linux, `/Library/Application Support/GeminiCli/` on macOS, or `%ProgramData%\gemini-cli\` on Windows, with `GEMINI_CLI_SYSTEM_DEFAULTS_PATH` and `GEMINI_CLI_SYSTEM_SETTINGS_PATH` overrides; read-only
- MCP servers, custom tool commands, extensions, hooks, commands, and skills as modeled or residual access

Codex:

- `$CODEX_HOME` or `~/.codex/config.toml`
- project `.codex/config.toml` layers from the project root (git root, else the working directory) down to the working directory, only when that project root is trusted in the user config
- `default_permissions`, which overrides `sandbox_mode` (reported, not edited)
- execution-policy rule files in `~/.codex/rules` and trusted project `.codex/rules` (reported, not edited)
- `/etc/codex/config.toml` (below the user file), `/etc/codex/managed_config.toml` (overrides it), `/etc/codex/requirements.toml`, and the `com.openai.codex` MDM profile, all read-only
- `$CODEX_HOME/<name>.config.toml` profiles, reported as configured but not effective; they apply only with `--profile` and block a PASS when permissive
- `web_search`, including the legacy feature flags

See [docs/tasks.md](docs/tasks.md) for the active roadmap, and [docs/architecture.md](docs/architecture.md) and [docs/threat-model.md](docs/threat-model.md) for design details.

## Limitations

- Claude Code and Gemini user settings files are created only when the agent's configuration directory already exists. Codex requires an existing writable config. If an installed agent has no usable config location, the policy cannot be enforced and verification fails rather than claiming success.
- Enterprise managed policy may override local changes; it is reported as residual, not silently overwritten.
- Agents other than Claude Code, Codex, OpenCode, and Gemini CLI are only detected and named, never read or restricted. See [Other agents](#other-agents).
- Hooks, plugins, extensions, OAuth credentials, sessions, trusted folders, and launch flags remain outside allowctl's control.
- The Codex adapter models the stable approval/sandbox/MCP/trust settings. Beta permission profiles are reported as unknown. Per-profile config files are read and reported as configured but not effective, and never edited.
- The Gemini adapter models user/project settings, trusted folders, MCP servers, and TOML policy rules. Workspace policy files are not loaded by Gemini itself; admin policy, extensions, hooks, custom tools, and a trusted folder remain residual.
- Conditional Gemini policy rules (`argsPattern`, `commandRegex`, `modes`, `interactive`, `toolAnnotations`, `subagent`) are reported as warnings and are not used to prove that access was removed.
- Gemini CLI has been superseded upstream by Antigravity CLI; this adapter targets Gemini CLI configuration only.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

Apache-2.0.
