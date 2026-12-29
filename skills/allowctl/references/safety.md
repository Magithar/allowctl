# allowctl safety and limits

`allowctl` is a configuration editor with verification, not a sandbox. Its guarantees
end at the files it can read and write. Report that boundary plainly.

## Authorization rules

1. **Reading is safe; writing is not.** `scan`, `status`, `mcp`, `diff`, `verify`,
   and `completions` do not change agent configuration. `setup` does.
2. **A request to inspect is not a request to change.** Words such as audit, check,
   review, explain, or "see what is allowed" authorize read-only commands only.
3. **`--yes` is not consent.** It avoids a prompt in a non-interactive session. Only a
   human can authorize a mutation.
4. **Confirm the exact scope.** One agent, one project, or every installed agent are
   different operations. Do not widen the scope without a new request.
5. **No hidden cleanup.** Do not apply a profile, revoke grants, or restore a snapshot
   as a side effect of another task.
6. **Restoring re-enables access.** Run it only to undo a specific known change, with
   the snapshot ID from that change.

## Dry-run review

Before applying, inspect the plan for:

- The agents included in `agents[]`.
- Every path in `files[]` and whether the scope is what the user intended.
- `warnings[]` and `skipped[]`; these explain what will not be enforced.
- `already_compliant`; if true, no write is needed.
- A proposed snapshot, which is created automatically before a write.

If the plan touches a different agent, project, or system path than expected, stop and
ask. Do not retry with more permissive flags.

## What the profiles do

| Surface | `off` | `readonly` |
| --- | --- | --- |
| Shell execution | denied | denied |
| File writes and edits | denied | denied |
| Agent delegation | denied | denied |
| MCP tools | denied | denied |
| Network tools | denied | preserved |
| Additional read roots | removed | preserved |
| Codex approval reviewer | `user` | `user` |
| Codex sandbox | `read-only` | `read-only` |
| Codex project trust | revoked | preserved |
| Gemini trusted folders | reported, not edited | reported, not edited |

For Codex, "denied" shell and writes means the `read-only` sandbox. Codex can still run
commands that only read, and must ask the user before it writes a file or uses the network
from a command. allowctl does not control Codex's own agent delegation or turn off its
built-in web search. Do not tell the user that Codex cannot run commands.

`revoke --grant` is narrower than a profile. It removes the selected grants but does
not stop a new equivalent grant from being added later. Verify checks only the
selected grants, unless a profile is also in force.

## Residual access

Residual access is access that remains after the apply and is outside allowctl's
control. It is not necessarily a bug. Common sources:

- **Claude Code:** OAuth credentials, live sessions, hooks, plugins, runtime flags,
  managed settings, `~/.claude.json` project grants, and the dynamic tool surface of
  MCP servers. Managed MCP servers are not shadowed.
- **Codex:** settings of other trusted projects under `readonly`, OAuth credentials,
  running sessions, execution-policy rule files, beta permission profiles, managed
  configuration, and per-profile config that is only active at launch. Approval policy
  and sandbox settings reduce access but are not a kernel sandbox.
- **OpenCode:** plugins, custom tools, version 1.x, managed preferences, and
  organization policy.
- **Gemini CLI:** trusted folders, admin policy, extensions, hooks, custom tool
  commands, conditional policy rules, and the dynamic behavior of allowed tools.
  Workspace policy files are not loaded by Gemini itself, so the user-level
  allowctl policy is the enforceable layer.

Also outside scope: network interception, process inspection, credential rotation,
revoking tokens, killing sessions, and detecting a same-user process that rewrites
configuration after verification.

## Managed and conflicting policy

A higher-precedence managed policy can override or replace local settings. `allowctl`
reports this as residual instead of silently claiming success. If verification says
`INCOMPLETE`:

- Do not say the machine is locked down.
- Name the residual source and the agent it affects.
- Recommend contacting the enterprise administrator or policy owner when local edits cannot win.
- Offer the restore command for the apply that was made, but do not run it unasked.

## Secrets and snapshots

- Snapshots contain the exact prior bytes of edited files and may contain credentials
  or tokens. They live under `${ALLOWCTL_HOME:-~/.allowctl}` with owner-only
  permissions.
- Do not print snapshot contents, raw configuration, environment values, or complete
  scan JSON in a report.
- Raw permission-rule text is not printed or persisted by `allowctl`; reports use
  redacted `display` values and stable grant IDs.
- MCP environment values are not printed. Do not work around that by reading the
  configuration directly.
- If a report needs an example of a dangerous command, use the redacted display, not
  the original rule text.

## Conflicts and partial writes

`allowctl` re-hashes each target before writing and aborts on a conflict. If a file
changed after the plan was built, the operation fails rather than overwriting the
change. If a later write fails, already-written files are rolled back.

Do not "fix" a conflict by editing the file by hand or by immediately forcing a
restore. Re-scan, explain the conflict, and ask how to proceed.

## Agent-specific notes

### Claude Code

`allowctl` edits the user settings file because it is loaded in every project. It also
resets auto-approving project modes in the working directory. Deny rules are written
to the user file; project permission grants remain on disk but are shadowed.

Project `.mcp.json` is never rewritten. Revoking a project server adds it to
`disabledMcpjsonServers`, and `off`/`readonly` add a base `mcp__*` deny. Managed MCP
servers remain residual on purpose.

### OpenAI Codex

Codex enforcement uses approval policy, sandbox mode, writable roots, MCP settings,
and project trust. Project `.codex/config.toml` layers are only modeled when the
project root is trusted. Profile files apply only with `--profile` and are reported as
configured but not effective.

Execution-policy rule files can permit actions outside the model and are residual.
Do not describe `sandbox_mode = "read-only"` as a guarantee that no process can write.

### OpenCode

`allowctl` adds deny `policies` to the global `opencode.json` or `opencode.jsonc`. A
project, `--auto`, or a saved approval cannot lift them. OpenCode 2 applies them within a
moment, even in an open chat. OpenCode 1.x ignores `policies`; the older `permission`
setting is also written, but a project can override it, so the result is `INCOMPLETE`
unless there is a sign of version 2.

### Gemini CLI

The allowctl policy is a user-level TOML policy registered through `policyPaths`. It
applies to every Gemini project and denies shell, writes, delegation, and MCP; it
denies network tools for `off` only. A trusted folder, admin policy, extension, hook,
or custom tool can add access outside the policy and is residual.

Listing a file in `policyPaths` stops Gemini from loading `~/.gemini/policies/`, so
when no other path is configured allowctl also lists that directory. The user's own
policy rules stay in force, and `verify` fails if the directory is removed again.

Conditional policy rules are reported as warnings and are not used to prove that
access was removed.

## Claim checklist

Before saying an operation succeeded, confirm:

- [ ] The user approved the exact action and scope.
- [ ] A dry-run plan was reviewed.
- [ ] The apply completed without an operational error.
- [ ] The snapshot ID was recorded.
- [ ] `verify` was run.
- [ ] `control_failures` and `residual` are reported separately.
- [ ] The final claim says verified, partially verified, or incomplete.

Never say "secure", "fully locked down", "no access", or "cannot escape" based only on
a configuration edit.
