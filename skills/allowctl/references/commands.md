# allowctl command reference

All commands work on local configuration only, and the inspection commands do not change
it. No command needs a login, token, API key, or network access.

## Global options

| Option | Meaning |
| --- | --- |
| `--json` | Print structured JSON. May appear before or after the subcommand. |
| `--details` | Print every rule, file path, and check instead of the plain summary. Ignored with `--json`. |
| `--help` | Show help for the command. |
| `--version` | Print the installed version. |

Agent IDs accepted by `--agent`:

- `claude` — Claude Code
- `codex` — OpenAI Codex
- `gemini` — Gemini CLI
- `opencode` — OpenCode

JSON output uses `claude_code`, `codex`, `gemini_cli`, and `opencode` instead.

## Read-only inspection

### `allowctl scan [--all] [--agent <id>] [--json]`

Discovers configuration, permissions, findings, and coverage. `scan --all` includes
every supported agent; `scan --agent claude` limits discovery to one agent.

Important JSON fields:

| Field | Meaning |
| --- | --- |
| `schema_version`, `tool_version` | Report compatibility and binary version. |
| `cwd` | Directory the scan ran in. |
| `agents[].installed` | Whether that agent's configuration was detected. |
| `agents[].sources[]` | Files and scopes discovered, with readable/mutable state. |
| `agents[].permissions[]` | Modeled rules. Use `id`, `display`, `effective`, `risk`. |
| `agents[].findings[]` | Higher-level risk findings. |
| `agents[].coverage` | `discovery`, `enforcement`, and `unknown_access`. |
| `agents[].warnings[]` | Conditions that limit the scan's conclusions. |
| `unsupported_agents[]` | Other agents found by their config location (`id`, `name`, `evidence`). Their permissions were not read or checked. Empty when `--agent` is given. |

Permission rules include `effect` (`allow`, `deny`, `ask`), `pool`, `tool`, `scope`,
`source_path`, `controllable`, `effective`, `shadowed_by`, and `risk`. The exact rule
text is deliberately not serialized. Use `display` and `id` in reports.

### `allowctl status [--json]`

Compact risk view across agents: counts by severity and highest-risk grants. This is
the fastest read-only answer to "how exposed is this machine?" The table leaves out the
source and coverage detail of `scan`; with `--json` it prints the same report as `scan`.

### `allowctl status --line`

One line, never shortened, for a status bar or dashboard, for example
`Claude: some shell, web, 2 MCP · Codex: 4 MCP`. The most serious agent and
ability come first, and `5 unchecked` counts unsupported agents. It leaves out plugins, trusted Codex projects, and most read
access, and does not save the scan. It names no servers unless asked: `--names` prints
`2 MCP (docs, github)`. `--card` adds a second line of JSON for a dashboard: its
`problems`, each with a `level` (`high`, `review`, `tidy`) and a `fix`, and, where `revoke --ask` fixes it, `ask`: each command's `name`, `why` it is a risk, and grant `ids`; then the facts per agent. It names
commands, websites, and servers, never a full command or a path. For an audit, use `scan`.

### `allowctl mcp [--agent <id>] [--json]`

Inventories MCP servers as `enabled`, `disabled`, or `blocked`.

| JSON field | Meaning |
| --- | --- |
| `cwd` | Directory used for project `.mcp.json` lookup. |
| `servers[].agent`, `.name` | Owning agent and redacted server name. |
| `servers[].status` | `enabled`, `disabled`, or `blocked`. |
| `servers[].risk` | `critical`, `high`, `medium`, `low`, or `unknown`. |
| `servers[].trusted` | Whether the server is explicitly trusted. |
| `servers[].scope`, `.source` | Where the server is configured. |
| `servers[].grant_id` | Permission grant ID suitable for `revoke`. |
| `servers[].blocked_by` | Rule that blocks an otherwise enabled server. |
| `servers[].detail` | Risk reasons. |
| `summary` | `total`, `enabled`, `disabled`, and `blocked` counts. |

### `allowctl diff [--json]`

Compares the two most recent saved scans. A dry run and `verify` also save scans, so the
comparison may include a planning scan as well as an applied change. Use it to explain
what changed, not as proof that a write occurred.

The two scans may cover different agents, for example after
`allowctl readonly --agent claude`. Only agents in both scans are compared: JSON lists
them in `compared` and the rest in `not_compared`. Say that nothing is known about
changes to the agents in `not_compared`. To compare every agent, run
`allowctl scan --all` before and after the change.

### `allowctl verify [--agent <id>] [--json]`

Checks every operation that was not undone, for the agents each one targeted. A later
`off` or `readonly` replaces an earlier one for the same agent. A grant-targeted
operation only checks those grants, so if there is no profile in force, unrelated
permissions are not reported as violations.

| JSON field | Meaning |
| --- | --- |
| `operation_id`, `profile`, `grant_ids` | The newest profile in force, or else the newest operation. `grant_ids` is null for a profile; if it is set, only selected grants were checked. |
| `operations[]` | Every operation that was checked, newest first. |
| `snapshot_id` | Snapshot created before the operation. |
| `passed` | All checks passed and no residual access remains. |
| `control_failures` | Checks allowctl can control that failed. |
| `residual` | Residual items outside allowctl's control. |
| `checks[]` | Individual check descriptions, status, and detail. |
| `violations[]` | Remaining access, with `controllable` and `severity`. |
| `coverage[]` | Per-agent discovery/enforcement state and unknown-access count. |
| `unsupported_agents[]` | Agents allowctl found but does not support. `passed` says nothing about them. |

Exit code `2` means verification is not clean. Distinguish `control_failures` from
`residual`; they call for different explanations.

### `allowctl completions <bash|zsh|fish|powershell|elvish>`

Prints a completion script to stdout. It does not read configuration or create state.

## Mutating commands

Every mutation requires `--yes` in a non-interactive session. `--yes` is a prompt
suppression flag, not user authorization. Always dry-run first. Without `--all` or
`--agent`, `off` and `readonly` change every installed agent: always name the target.

### `allowctl off --all|--agent <id> [--dry-run] [--yes]`

Denies shell, writes, edits, agent delegation, MCP, and network tools. Also revokes
Codex project trust and writable roots.

Codex is restricted through its sandbox instead: under both profiles it can still run
commands that only read, and must ask the user before it writes a file or uses the
network from a command. Its built-in web search is not turned off; `off` reports it as
residual when it is on.

### `allowctl readonly --all|--agent <id> [--dry-run] [--yes]`

Preserves reads and network access while denying shell, writes, edits, delegation,
MCP, and sandbox escalation. Codex project trust and additional read roots are
preserved.

### `allowctl revoke --grant <id> [--grant <id> ...] [--ask] [--dry-run] [--yes]`

Revokes only the named grants. Without `--grant` it asks a person to pick from a list, which
needs a terminal, so always pass IDs. IDs come from a fresh scan or MCP inventory. `revoke`
does not enforce a profile, so new grants created later are unaffected. It cannot be
combined with `--all` or `--agent`.

The removed rule is also denied, so the agent can't use it at all. With `--ask`, nothing
is denied and Claude Code asks before each use. `--ask` works on Claude Code's allow rules
only, and changes nothing unless every grant named can be set to ask. It refuses when
Claude Code would still not ask: another allow rule covers the command, the permission
mode or a sandbox set to allow commands answers for the user, or the mode is `dontAsk`.

### `allowctl tidy [--dry-run] [--yes]`

Drops Codex's trust in folders that no longer exist, and nothing else. A folder on a disk
that may only be unplugged is kept. It takes a snapshot, so `undo` brings them back.

### Plan JSON

`--dry-run --json` returns:

| Field | Meaning |
| --- | --- |
| `operation_id` | Identifier for this planned operation. |
| `profile` | `off`, `readonly`, or the internal profile used for targeted revoke. |
| `grant_ids` | Selected grant IDs. |
| `dry_run` | `true` for a plan. |
| `already_compliant` | No further edits are needed for the selected scope. |
| `agents[]` | Agents included in the plan. |
| `files[]` | `path`, `scope`, `format`, `changes`, `before_hash`, `after_hash`. |
| `checks[]` | Post-apply checks the plan expects to pass. |
| `warnings[]` | Conditions that limit the result. |
| `skipped[]` | Items intentionally not edited, with a reason. |

### Apply JSON

A successful non-dry-run apply with `--json` returns `operation_id`, `profile`,
`grant_ids`, `already_compliant`, `snapshot_id`, `files[]`, `warnings[]`, `skipped[]`,
and a nested `verify` object. Record `snapshot_id`; it is the input to `restore`.

If `off` or `readonly` exits `0` but reports residual access, the policy is applied but
incomplete. Do not turn that into a claim of full lockdown.

### `allowctl restore [--snapshot <id>] [--force] [--yes]`

Restores a snapshot. **The default is the latest snapshot not yet restored,
which may not be the one you intend.** Repeating it undoes earlier changes one at a
time. Always pass the snapshot ID returned by the apply operation you are undoing. If
the ID is unknown, do not run `restore`; inspect the operation output or ask the user.
`allowctl undo` is the same command.

Only the named change is undone. If a later one would not hold without it, nothing is
changed and the error names the one to undo first. In a file that changed after the apply, restore takes back only allowctl's own settings
and keeps the other edits. If it can't tell them apart, it refuses unless `--force` is
passed. `--force` can discard unrelated edits and must be an explicit user choice.

| JSON field | Meaning |
| --- | --- |
| `restore_id` | Identifier for this restore. |
| `snapshot_id`, `source_operation_id`, `profile` | The snapshot restored and the operation that created it. |
| `forced` | Whether `--force` was used. |
| `newer_edits_kept_in[]` | Files edited since the apply, with those edits kept. |
| `later_changes_overwritten[]` | With `--force`, later changes it overwrote. Run `verify` and tell the user. |
| `settings_left_at_newer_value[]` | Settings changed since, so not put back. Tell the user. |
| `remaining_snapshot_id` | The next snapshot that can be undone, or `null`. |
| `files[]` | `path`, `before_hash`, `after_hash`. |

### `allowctl setup [--agent claude|codex|opencode] [--yes]`

Registers `allowctl serve` as an MCP server in Claude Code, Codex, and OpenCode. This
changes agent configuration, so run it only when the user asks for it. It takes no
snapshot, so `restore` does not undo it. It refuses to run under `npx` or while
restrictions are in place.

With `--json` it returns `agents[]` with `agent`, `status` (`connected`,
`already_connected`, or `not_connected`), and `reason`. It exits `1` if any agent could
not be connected.

### `allowctl serve`

Runs a local MCP server with `scan`, `preview`, `restrict`, and `verify`. The agent
starts it; do not run it in a shell. If these tools are available, prefer them to shell
commands. Show the user the `preview` result before calling `restrict` with its
`plan_id` and `what_will_change`, both copied exactly. There is no restore tool: tell
the user to run `allowctl undo`.

## Standard safe sequence

```sh
# 1. Audit
allowctl scan --agent claude --json
allowctl mcp --agent claude --json

# 2. Plan
allowctl readonly --agent claude --dry-run --json

# 3. Get explicit approval for the exact command and scope

# 4. Apply
allowctl readonly --agent claude --yes --json

# 5. Verify
allowctl verify --agent claude --json

# 6. Undo only on request, using the recorded snapshot ID (restore has no dry run)
allowctl restore --snapshot <snapshot-id> --yes --json
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. `off`/`readonly` can exit `0` while reporting `INCOMPLETE` residual access. |
| `1` | Operational error: I/O, parse failure, conflict, unsafe path, or missing state. |
| `2` | Verification failure, a refused non-interactive mutation without `--yes`, or an invalid request: an unknown flag, targets that cannot be combined, or an agent the command does not cover. |

Read the error text before treating `2` as a failed check. `verify` exits `2` for failed
checks and for residual access outside allowctl's control. `off` and `readonly`
exit `2` only when a controllable check fails.
