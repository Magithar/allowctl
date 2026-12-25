# Changelog

All notable changes to allowctl are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, minor versions may change command behavior; any such change is listed here.

## [Unreleased]

## [0.1.1] - 2026-12-25

### Changed

- The npm page says what allowctl does and how to start. The six platform packages have a README that points to `allowctl`.

## [0.1.0] - 2026-12-25

First public developer preview. Claude Code, OpenAI Codex, and OpenCode 2 are supported; Gemini CLI is a preview. See the compatibility matrix in the README for tested versions.

### Added

- `scan`, `status`, and `diff`: discover persistent permissions for Claude Code, Codex, OpenCode, and Gemini CLI across user, project, system, and managed configuration, with risk classification and explicit coverage limits. `diff` compares only the agents that both scans covered, and names the others.
- `off`, `readonly`, and `revoke --grant`: dry-run plans, owner-only snapshots, atomic edits, and conflict detection before any write.
- `verify`: re-checks the applied policy and reports `INCOMPLETE` or `FAIL`, never `PASS`, when access outside allowctl's control remains.
- `restore` (alias `undo`): returns configuration to a snapshot and refuses to overwrite unrelated edits unless `--force` is given. Without `--snapshot` it undoes the latest change, and repeating it undoes earlier ones. It works even if allowctl was stopped partway through a change.
- Only one allowctl changes settings at a time; another one waits for it.
- `status --line`: one line saying what agents can do without asking, for a status bar or a dashboard such as modBOARD. It names no paths, rules, or servers, and does not save the scan, so running it often leaves `diff` alone. `--names` adds the names of the connected MCP servers, for a screen only you see. `--card` adds a second line, of JSON, that a dashboard can draw: each problem with its fix, and per agent which commands, websites, and tools it may use.
- `mcp`: MCP server inventory with enabled, disabled, and blocked status.
- Detection of unsupported agents (Cursor, GitHub Copilot CLI, Grok Build, Windsurf, and others) by their configuration location. `scan`, `status`, and `verify` name them and state that their permissions were not checked; JSON output lists them under `unsupported_agents`. Their files are never read or modified.
- `allowctl` on its own shows what your agents can do and offers to make them read-only.
- `setup` connects allowctl to Claude Code, Codex, and OpenCode in one step. It takes no snapshot, so `undo` does not remove the connection.
- Plain-English output by default; `--details` prints every rule, path, and check. `--json` is unchanged.
- `off` and `readonly` cover every installed supported agent when no target is given.
- `serve`: a local MCP server that lets Claude Code, Codex, and OpenCode scan, preview, restrict, and verify. Restricting needs the user's approval in the agent and must match a preview. It cannot restore access.
- OpenCode: restrictions are global `policies`, which a project, `--auto`, or a saved approval cannot override. Comments in `opencode.jsonc` are kept.
- `completions` for bash, zsh, fish, PowerShell, and Elvish.
- npm package `allowctl` with prebuilt binaries for macOS, Linux, and Windows (experimental) on x64 and arm64, also on GitHub Releases. Linux binaries are statically linked.
- Agent Skill in `skills/allowctl/` for read-only-by-default permission audits.

### Security

- `off` and `readonly` keep a stricter existing mode (Claude Code `plan` or `dontAsk`, Gemini CLI `plan`) instead of resetting it to `default`.
- `off` and `readonly` deny Claude Code's `PowerShell` and `Workflow` tools as well as `Bash`; `off` also denies `Monitor`.
- `off` and `readonly` send Codex approval requests back to the user when `approvals_reviewer` lets a model answer them.
- `verify` never reports `PASS` when another trusted Codex project, or one of its git worktrees, has settings that could undo the restrictions.
- `verify` never reports `PASS` when Claude Code settings contain invalid values, an allow rule for an unrecognized tool, or a command that runs outside the permission system (`statusLine`, `awsAuthRefresh`, and similar).
- Raw permission-rule text is never printed or persisted outside snapshots; output uses redacted summaries.
- State, snapshots, and receipts are owner-only (`0700` directories, `0600` files). Symlinked configuration is never modified.
- No network access, login, API key, or telemetry.

[Unreleased]: https://github.com/Magithar/allowctl/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/Magithar/allowctl/releases/tag/v0.1.1
[0.1.0]: https://github.com/Magithar/allowctl/releases/tag/v0.1.0
