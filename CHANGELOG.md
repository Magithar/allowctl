# Changelog

All notable changes to allowctl are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, minor versions may change command behavior; any such change is listed here.

## [Unreleased]

## [0.3.1] - 2027-01-02

The program works the same as in 0.3.0.

### Changed

- The npm packages are published by the release workflow instead of by hand, so npm shows a signed record (provenance) that each was built from this repository.
- The README says how allowctl was tested with the real agents, and that it is a developer preview.

## [0.3.0] - 2027-01-02

### Fixed

- `allowctl` no longer says "You're in good shape" when an agent may do something risky. It missed rules such as `Read(~/**)`, `cat:*`, `npm run deploy`, `git diff --output`, and `rg --pre`. When it finds nothing, it now says "Nothing risky found in your saved permissions".
- Commands that only look, such as `gh pr list`, `date`, or `test -f`, are no longer marked as risky.
- Every permission that would change is listed before you confirm. A long list was cut after ten.
- On Windows, `tidy` names the folders it would forget. Each was shown as `…`.
- The Agent Skill no longer says that undo refuses when a file was edited since. Undo keeps those edits, so `--force`, which discards them, is not needed.

### Changed

- What agents can do comes in two levels: `!` for what is worth being asked about, and "Worth knowing" for the rest of the risky things, such as searching the web, changing files in a project folder, or running `eslint`. "Ask me first", and `risky` in `revoke`, take only those marked `!`.
- Each risky command comes with the reason in plain words.
- The first screen shows at most five warnings for each agent, the most serious first. `allowctl scan` lists them all.
- "Ask me first" covers more than commands: changing files, opening websites, reading files outside the project, and connected tools (MCP).
- After "Ask me first", `allowctl` says what Claude Code now asks about, for as long as that holds, instead of offering read-only.
- Common developer tools, such as `tsc`, `eslint`, `pytest`, and `swiftlint`, are recognized, also behind `npx` or `uv run`.
- `--help` lists only `undo` and `help`, and names the other commands below. They all still work.
- The README is shorter and says how allowctl differs from an agent's own permissions menu. Other ways to install are in `docs/install.md`, and the modBOARD dashboard is in `docs/reference.md`.

## [0.2.1] - 2026-12-29

### Fixed

- "Ask me first" is offered again when Claude Code accepts edits and `rm`, `mv`, or a similar command is always allowed. That mode allows those whatever the rules say, and one of them hid the offer for every other command. Now `allowctl` offers the ones Claude Code can ask about and says why the rest are left out. `revoke` does the same.
- `revoke` says so when an agent's mode lets it do anything, because the list then isn't all it can do.
- `verify` before any change says there is nothing to check yet.

### Changed

- `allowctl` opens with less to read: what your agents can do in plain words, such as `Delete files (rm)`, how many lower-risk things there are, and two choices. `allowctl scan` lists everything.
- After a change, `allowctl` says what is different now, such as `Claude Code will ask you before git push and curl`, once it has checked that it holds. Before, it said `PASS`, which `verify` still does.
- `allowctl` says when an agent is read-only already, and offers nothing when no agent may do anything risky.
- `--help` lists `undo`. `restore` still works.
- On the card, risky commands that asking can't fix are a problem of their own, `always-allowed-commands`. Where Claude Code's mode is the reason, the fix is to change the mode.
- `--help` mentions asking first.

## [0.2.0] - 2026-12-29

### Added

- `revoke --ask`: Claude Code asks before each use instead of being blocked. It only takes allow rules away: it adds no deny rule and leaves the other agents' files alone. If any of the grants is gone or can't be set to ask, nothing is changed. That includes when Claude Code would still not ask, because another rule allows the same, or its permission mode or sandbox settings answer for you.
- `tidy`: Codex stops trusting folders that no longer exist. A folder on a disk that may only be unplugged is kept, and so is everything else in `config.toml`. `undo` brings them back. On the card, `"tidy": true` marks the problem it fixes.
- `status --line --card`: a problem `revoke --ask` fixes lists its commands under `ask`, each with its name, its risk where known, and its grant IDs, for a dashboard to offer.
- `allowctl revoke` on its own lists what your agents can do without asking, and lets you pick by number. For Claude Code it offers to ask you each time instead of blocking.
- `scripts/agent-check.py` runs the real Claude Code and Gemini CLI against a scripted model on your computer, with no account. The weekly check now runs it.

### Changed

- `undo` keeps edits made since. It takes back only what allowctl changed, instead of stopping because the file is different. A setting that both changed keeps the newer value, and `undo` names it. Changes made with 0.1.1 or older still stop, because their snapshots don't hold enough.
- `allowctl` on its own offers two things: have Claude Code ask before each risky command, or make your agents read-only. Before, it offered only read-only.
- `undo` names the change before asking, such as `ask first: git push, rm`, and says so right away when there is nothing left to undo.
- `scan` gives the riskiest commands a line each, with the reason. The project's own scripts, such as `npm run test`, are no longer marked as risky, and no longer counted on the card.
- `revoke` lists the riskiest permissions first and takes `risky` for all of those marked. A long list starts with 15.
- A change to a settings file that belongs to the project, which a team may share, is pointed out before you confirm.
- Rewritten JSON settings keep their indentation and line endings.
- `tidy` shows folder names made of plain words, such as `private-notes`, instead of `…`.
- `status`, `mcp`, and `diff` still work, but are no longer listed in `--help`.
- `verify` says what your agents can do again and which command fixes it, instead of listing every check. `--details` still lists them.
- `revoke` and `tidy` say what will change in plain words. `--details` shows the full plan.
- `scan` names a command as exactly as its rules do, such as `npm run test` instead of `npm`. Arguments that could hold a secret stay hidden.
- Only the ten newest scans are kept. Older ones are deleted at the next scan.
- `verify --json` lists every operation it checked under `operations`. The MCP server's `verify` has a null `profile` and sets `only_selected_permissions_checked` when no profile is in force.

### Security

- Undoing an older change with `undo --snapshot` no longer removes a later `readonly` or `off` with it. That happened without a word. Now only that change is taken back, and if a later one would not hold without it, nothing is changed.
- `undo` deletes the saved copies of settings it no longer needs. They can hold secrets, and used to stay in `~/.allowctl` forever. The first `undo` with this version also deletes the ones left by changes undone earlier.

### Fixed

- `verify` could say `PASS` with `readonly` or `off` no longer in place, if a permission was revoked after it. It looked only at the latest change; it now checks every change that was not undone.
- `verify` no longer says `FAIL` after `undo` when an earlier change is still in place.
- A `PASS` for single permissions says that nothing else was checked.
- `revoke --grant` on one folder Codex trusts no longer untrusts all of them. They shared one grant ID; each now has its own, so those IDs change.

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

[Unreleased]: https://github.com/Magithar/allowctl/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/Magithar/allowctl/releases/tag/v0.3.0
[0.2.1]: https://github.com/Magithar/allowctl/releases/tag/v0.2.1
[0.2.0]: https://github.com/Magithar/allowctl/releases/tag/v0.2.0
[0.1.1]: https://github.com/Magithar/allowctl/releases/tag/v0.1.1
[0.1.0]: https://github.com/Magithar/allowctl/releases/tag/v0.1.0
