# Changelog

All notable changes to allowctl are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, minor versions may change command behavior; any such change is listed here.

## [Unreleased]

## [0.1.0] - Unreleased

First public developer preview. Claude Code and OpenAI Codex are supported; Gemini CLI is a preview. See the compatibility matrix in the README for tested versions.

### Added

- `scan`, `status`, and `diff`: discover persistent permissions for Claude Code, Codex, and Gemini CLI across user, project, system, and managed configuration, with risk classification and explicit coverage limits.
- `off`, `readonly`, and `revoke --grant`: dry-run plans, owner-only snapshots, atomic edits, and conflict detection before any write.
- `verify`: re-checks the applied policy and reports `INCOMPLETE` or `FAIL`, never `PASS`, when access outside allowctl's control remains.
- `restore`: returns configuration to a snapshot and refuses to overwrite unrelated edits unless `--force` is given. Without `--snapshot` it undoes the latest change, and repeating it undoes earlier ones.
- `mcp`: MCP server inventory with enabled, disabled, and blocked status.
- Detection of unsupported agents (Cursor, GitHub Copilot CLI, Grok Build, Windsurf, opencode, and others) by their configuration location. `scan`, `status`, and `verify` name them and state that their permissions were not checked; JSON output lists them under `unsupported_agents`. Their files are never read or modified.
- `completions` for bash, zsh, fish, PowerShell, and Elvish.
- npm package `allowctl` with prebuilt binaries for macOS, Linux, and Windows (experimental) on x64 and arm64. Linux binaries are statically linked.
- Agent Skill in `skills/allowctl/` for read-only-by-default permission audits.

### Security

- `off` and `readonly` deny Claude Code's `PowerShell` and `Workflow` tools as well as `Bash`; `off` also denies `Monitor`.
- `verify` never reports `PASS` when Claude Code settings contain invalid values, an allow rule for an unrecognized tool, or a command that runs outside the permission system (`statusLine`, `awsAuthRefresh`, and similar).
- Raw permission-rule text is never printed or persisted outside snapshots; output uses redacted summaries.
- State, snapshots, and receipts are owner-only (`0700` directories, `0600` files). Symlinked configuration is never modified.
- No network access, login, API key, or telemetry.

[Unreleased]: https://github.com/Magithar/allowctl/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Magithar/allowctl/releases/tag/v0.1.0
