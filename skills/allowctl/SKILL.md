---
name: allowctl
description: Audit, explain, and reduce persistent permissions for local AI coding agents (Claude Code, OpenAI Codex, OpenCode, Gemini CLI) with allowctl. Use when asked to inspect allowed tools or MCP servers, revoke grants, lock down an agent, verify a lockdown, compare scans, or restore prior permissions.
license: Apache-2.0
---

# allowctl

Use this skill to inspect and change the persistent permissions of local AI coding
agents. `allowctl` edits configuration files; it is not a sandbox.

## Operating contract

- **Read-only by default.** Do not change permissions unless the user explicitly asks
  for that change.
- **Never apply a mutation on your own initiative.** `off`, `readonly`, `revoke`, and
  `restore` require explicit authorization for the exact scope and action.
- **`--yes` is not authorization.** It only suppresses an interactive prompt. A
  same-user process cannot prove that a human approved the command.
- **Never edit agent configuration by hand.** Let `allowctl` snapshot, apply, verify,
  and audit the change.
- **Never claim full safety.** Report residual access and unknown coverage. A clean
  configuration does not revoke credentials, stop running sessions, or override
  managed policy.
- **Do not install or upgrade tools without permission.** Ask before adding a binary,
  changing a global package, or using `sudo`.

## Phase 0 — Confirm the tool

```sh
allowctl --version
```

If it is missing, offer the install options and stop:

```sh
npm install --global allowctl
# or, with Rust 1.89 or newer
cargo install --locked --git https://github.com/Magithar/allowctl allowctl
# or, inside this repository
cargo install --locked --path crates/allowctl-cli
```

Do not install merely to inspect a repository that does not use `allowctl`.

## Phase 1 — Audit without changing anything

Run the smallest set of read-only commands that answers the question:

```sh
allowctl status --json
allowctl scan --all --json
allowctl mcp --json
```

- `status` is the fast overview: per-agent risk and top grants.
- `scan` is the evidence: permissions, source scope, effective/shadowed state,
  coverage, and unknown access.
- `mcp` is the MCP inventory: `enabled`, `disabled`, or `blocked`, plus the reason.
- Add `--agent claude`, `--agent codex`, `--agent opencode`, or `--agent gemini` to `scan`
  or `mcp` when the user named one agent. Do not scan every agent just because
  `--all` is available.
- Use `allowctl diff --json` to explain what changed between the two most recent scans.

Report in this order:

1. Scope and agents audited.
2. Highest-risk effective grants, using display names and grant IDs.
3. MCP servers that are still enabled or blocked.
4. Residual access: permissions `allowctl` can see but cannot edit.
5. Unknown or incomplete coverage, including managed policy and runtime-only state.
6. Unsupported agents from `unsupported_agents[]` (for example Cursor or Copilot CLI):
   name them and say their permissions were not checked.

Do not dump raw configuration or complete JSON unless the user asked for it. Do not
reproduce secrets, tokens, environment values, or command text beyond the minimum
needed to identify a grant.

## Phase 2 — Choose the narrowest action

| User intent | Action |
| --- | --- |
| Understand current access | Stop after Phase 1. |
| Remove specific grants | `revoke --grant <id>` with fresh IDs from a scan. It blocks them; add `--ask` for Claude Code to ask first instead. If it refuses, tell the user what still allows the command. |
| Deny shell, writes, delegation, MCP, and network | `off`. |
| Keep reads and network, deny the rest | `readonly`. |
| Undo an applied change | `restore` to the snapshot recorded by that change. |

For Codex, both profiles use a read-only sandbox: it can still run commands that only read.
See [Safety and limits](references/safety.md#what-the-profiles-do).

`revoke` is surgical but does not establish a lasting profile. A profile (`off` or
`readonly`) is the durable option. Do not combine `--grant` with `--all` or `--agent`.

`off` and `readonly` without a target change **every** installed agent, so always pass
`--agent` or an approved `--all`. Prefer a named agent over `--all`. Use `--all` only
when the user explicitly asked to change every installed agent.

## Phase 3 — Dry-run and confirm

Always show the plan before applying it:

```sh
allowctl off --all --dry-run --json
allowctl readonly --agent claude --dry-run --json
allowctl revoke --grant <id> --dry-run --json
```

Summarize the files, scopes, snapshots, and permission changes in the plan. Then ask
for explicit approval of the exact command and scope. If the user has not approved a
mutation, stop here.

Never treat a request to "audit", "check", "explain", "review", or "see" as approval
to apply a profile. Never escalate `off --agent claude` to `off --all`.

## Phase 4 — Apply only after approval

```sh
allowctl off --all --yes
allowctl readonly --agent codex --yes
allowctl revoke --grant <id> --yes
```

Record the snapshot ID and the exact scope from the result. If the command fails
before applying, do not retry with broader flags.

## Phase 5 — Verify and report

```sh
allowctl verify --json
```

`verify` checks every change that was not undone. If `grant_ids` is set, only selected
grants were checked, so do not call the agent restricted. Exit code `2` means the policy
is not fully verified: inspect `control_failures` and `residual` instead of treating
the command as infrastructure failure.

Report:

- What was applied, to which agents, and the snapshot ID.
- Which checks passed and which failed.
- Remaining residual access.
- Whether the result is **verified**, **partially verified**, or **incomplete**.
- Any `unsupported_agents[]`. A verified result covers only the supported agents.

If a controllable check fails, do not describe the operation as successful. Offer the
restore command, but do not run it without a new explicit request.

## Phase 6 — Restore

Restoring re-enables previously revoked access. Do this only when the user explicitly
asks to undo a specific change.

`restore` has no dry run. Before asking for approval, tell the user which snapshot
will be restored and which files it rewrites, using the apply output that recorded
it. Files nobody edited since get their exact prior bytes back. In a file edited since,
restore takes back only what allowctl changed and keeps the newer edits; a setting that
both changed keeps its newer value and is named in the result.

```sh
allowctl restore --snapshot <id> --yes
```

Newer edits are no reason for `--force`: it discards them. If restore refuses, tell the
user why, and use `--force` only when they explicitly accept losing those edits. Never
restore automatically as cleanup. `allowctl restore` without `--snapshot` undoes the
latest change not yet undone, so never run it by assumption. If the snapshot ID is
unknown, recover it from the apply output or ask the user.

## Stop conditions

Stop and explain, rather than guessing, when:

- `allowctl` is missing or its version is unknown.
- The requested scope is ambiguous: one agent, this project, or every agent.
- The plan includes files or agents the user did not mention.
- Verification reports managed policy, unknown access, or another residual the tool
  cannot control.
- The user asks to bypass confirmation, hide a change, or claim a guarantee that the
  configuration cannot provide.
- `restore` refuses, and the user has not accepted losing newer edits with `--force`.

## Reporting template

```text
Permission audit — <scope>

Applied: <action and profile>  |  Snapshot: <id>
Verified: <yes/partial/no>

Top risks
- <risk> <display> (<grant id>) — <source scope>

MCP
- <server> — enabled|disabled|blocked — <reason>

Residual / unknown
- <what remains and why>

Next action
- <one exact read-only or proposed mutating command>
```

## References

- [Command reference](references/commands.md): flags, JSON fields, exit codes, and
  copy-paste workflows.
- [Safety and limits](references/safety.md): profiles, authorization rules, residual
  access, and agent-specific behavior.
