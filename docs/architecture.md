# Architecture

## Goals

1. Never mutate agent configuration during discovery.
2. Make every permission change explicit, inspectable, snapshot-backed, and reversible.
3. Prefer honest incompleteness over false claims of enforcement.
4. Keep the initial implementation dependency-light and auditable.

## Crates

```
allowctl (CLI)
  ├── allowctl-policy      orchestration: plan, apply, verify, restore
  ├── allowctl-adapters    Claude Code, Codex, OpenCode, Gemini CLI
  └── allowctl-core        models, discovery, state, filesystem, errors
```

| Crate | Responsibility |
| --- | --- |
| `allowctl-core` | Shared data model, path discovery, safe read/write primitives, scan snapshots, receipts, audit log, scan diffs. |
| `allowctl-adapters` | Agent-specific discovery, risk classification, and edit planning behind `AgentAdapter`. |
| `allowctl-policy` | Merges adapter plans, validates conflicts, snapshots, applies, rolls back, verifies, restores. |
| `allowctl-cli` | Argument parsing, confirmation, plain, detailed, and JSON output, exit codes, `setup`, and the `serve` MCP server. |

## Adapter interface

```rust
trait AgentAdapter {
    fn agent(&self) -> AgentId;
    fn display_name(&self) -> &'static str;
    fn interface_version(&self) -> u32;
    fn capabilities(&self) -> AdapterCapabilities;
    fn scan(&self, ctx: &DiscoveryContext) -> Result<AgentScan>;
    fn plan(&self, ctx: &DiscoveryContext, scan: &AgentScan,
            profile: Profile, selection: &Selection) -> Result<EditPlan>;
}
```

An adapter returns:

- **Findings** — risk observations tied to rules or settings.
- **Permission rules** — normalized grants, with source, scope, risk, effectiveness, and controllability.
- **Unknown access** — access that configuration inspection cannot prove is removed.
- **Edit plans** — exact before/after bytes, expected input hashes, per-file summaries, and independent verification checks.

Adapters never write files. The policy layer makes every permission change. The one other writer is `allowctl setup`, which only registers the MCP server (see [Agent integration](#agent-integration)).

## Scan flow

```
DiscoveryContext → adapters.scan() → AgentScan[] → ScanReport
                                      │
                                      └── persisted under $ALLOWCTL_HOME/scans
```

Discovery resolves `HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `OPENCODE_CONFIG_DIR`, `XDG_CONFIG_HOME`, `GEMINI_CLI_HOME`, `ALLOWCTL_HOME`, project ancestors, and each agent's system and managed paths. Agents without an adapter are only looked up by their default configuration location and named; their files are never opened. Each source is parsed independently. Parse/read failures downgrade coverage and produce warnings; they do not cause a partial scan to be presented as complete.

## Plan flow

```
ScanReport + Profile + Selection
  → adapter.plan() per installed agent
  → merge agents, actions, checks, warnings, skipped access
  → validate no two adapters edit the same file
  → PreparedPlan
```

A `FileAction` carries:

- absolute target path
- scope and format
- optional exact `before`
- exact `after`
- expected input SHA-256
- human-readable change summaries

The plan is printed before confirmation and can be emitted as JSON.

## Apply flow

```
PreparedPlan
  → validate paths (absolute, no `..`, regular target, existing parent)
  → create snapshot of every target (exact bytes, mode, hash)
  → re-read every target and compare hash to plan
  → atomic write each target (temp file + fsync + rename)
  → write AppliedReceipt (checks, hashes, snapshot id)
  → append audit event
```

Failure handling:

- A hash mismatch aborts before any write, and the unused snapshot is discarded.
- A write failure rolls back all files attempted in that operation.
- A receipt failure rolls back all writes and records the outcome.
- A no-op still writes a receipt so that verification reflects the latest requested policy.

Snapshots are immutable inputs to restore. Restore verifies the snapshot file hash before writing it back.

## Verify flow

```
every AppliedReceipt not undone, newest first (all undone: the latest one)
  → give each agent its newest profile; keep every selected-grant receipt
  → re-evaluate their saved Checks
  → rescan, then keep only the agents they targeted
  → enforce profile violations and selected grants
  → VerifyReport
```

A receipt that cannot be read is an error, because skipping it could hide a missing restriction. An apply verifies only its own receipt.

Checks are independent of the adapter that created them: JSON pointers and TOML paths are evaluated directly against the current files. The rescan catches newly introduced or out-of-scope grants.

`VerifyReport` distinguishes:

- **control failures** — failed checks plus controllable violations
- **residual access** — violations in sources allowctl cannot edit

`verify` exits `2` for either. `off`/`readonly` exit `2` only for control failures and print `INCOMPLETE` for residual access.

## Restore flow

```
snapshot (default: the latest one whose change is still in place)
  → verify every stored file against its recorded hash
  → compare each current hash to the snapshot and to what this change wrote
  → a file edited since: merge (below); if that fails it is a conflict: stop, unless --force
  → write snapshot bytes / remove files that did not exist
  → write RestoreReceipt
```

Repeated `restore` calls unwind a chain such as `readonly` followed by `off`. Undoing an older change out of order takes back only that change: the later ones are checked before and after the write, and if one no longer holds, the files are rolled back and the restore is refused. A later change without a receipt can't be checked, so it is refused as well. The receipt's `only` field records that later changes still stand. `undo` is an alias of `restore`.

A snapshot holds each file as it was and as allowctl wrote it. For a file edited since, the merge works on settings, not lines: whatever still has the value allowctl wrote goes back, whatever was edited stays, and lists keep items added since. A setting that both changed keeps the newer value and is reported. TOML and JSON with comments are edited in place.

Restoring does not delete the apply receipt or the snapshot manifest. It deletes the saved files of every snapshot no longer in place. `verify` leaves out changes that were undone. Once all of them are, it reports that the last applied policy is no longer in effect.

## State layout

```
$ALLOWCTL_HOME/
  scans/            <scan-id>.json (the newest ten), latest.json
  snapshots/        <snap-id>/manifest.json, files/000.bin, 000.bin.after, ...
  applied/          <op-id>.json, latest.json
  restores/         <restore-id>.json
  audit.jsonl
```

Directories are `0700`; files are `0600`. The audit log is append-only at the application level and records operation ids, profiles, snapshots, paths, success, and messages.

## Discovery precedence

Claude Code settings are processed in ascending scope precedence:

```
managed (100) > project-local (50) > project (40) > user-local (30) > user (20)
```

Later sources override earlier scalar settings such as `defaultMode`. Permission rules from all sources remain visible, but a deny rule shadows matching allow/ask rules regardless of scope, mirroring the conservative interpretation of Claude's deny precedence.

Claude MCP servers come from `~/.claude.json`, project `.mcp.json`, and organization-managed `managed-mcp.json`; definitions are never rewritten. `off` and `readonly` add a user-level `mcp__*` deny, and revoking one server adds `mcp__<server>__*` plus a `disabledMcpjsonServers` entry for project `.mcp.json` servers so Claude Code does not start them. `allowctl mcp` reports servers as enabled, disabled, or blocked. Organization-managed MCP servers remain residual because their definitions cannot be disabled locally.

Codex user config establishes project trust. Trust is decided for the project root (the git root, else the working directory); when it is trusted, every `.codex/config.toml` from the root down to the working directory is loaded. A linked git worktree inherits the trust of its main checkout. System, user, trusted project, and managed settings are merged by precedence for effective approval, sandbox, and network values: the system scope (10) sits below the user file, and a profile scope (5) holds files that apply only with `--profile`. `requirements.toml`, managed files, and `--profile` files are read-only and reported as residual when they could loosen the result. Under `readonly`, the top-level `.codex` folder of every other trusted project and its worktrees is checked too.

OpenCode evaluates `policies` in the order project, global, system, and the last match wins, so allowctl appends `tool.use` and `mcp.use` denials to the global `opencode.json` and `opencode.jsonc`, whichever exist, or creates `opencode.json` if neither does. A dedicated check fails if a later entry lifts one. OpenCode 1.x ignores `policies`, so allowctl also writes the older `permission` setting, which a project can override; without a sign of version 2 the result is residual.

Gemini CLI policy is layered by tier:

```
admin policy (60_000) > user policy and settings-derived rules (40_000)
```

Workspace policy is disabled upstream and is not loaded. Policy rules are ordered by effective priority and can carry `commandPrefix`, `commandRegex`, `mcpName`, and a deny/ask/allow decision. Conditional qualifiers (`argsPattern`, `commandRegex`, `modes`, `interactive`, `toolAnnotations`, `subagent`) are not modeled; a conditional allow is treated as broad, and conditional deny/ask rules are not used to prove access removed. A workspace `settings.json` is loaded only when the folder is trusted; folder trust checking defaults to enabled, the current folder is trusted only when a matching entry says so, and the longest matching entry in `trustedFolders.json` wins. Apply enables folder trust checking but never edits trusted folder records; they are reported as residual.

Gemini user and project settings are read for effective tool core, approval mode, boolean security flags, and MCP server definitions. Project grants and user policy rules are shadowed when a higher-precedence rule covers the same tool or MCP server. allowctl writes one user policy file (`~/.gemini/allowctl-policy.toml`) at priority 999 and appends its absolute path to `policyPaths`; Gemini rejects workspace policy files, so user policy is the global enforcement point.

## Agent integration

`allowctl setup` registers `allowctl serve` as an MCP server. For Claude Code it runs `claude mcp add --scope user`; for Codex and OpenCode it edits the user configuration directly, with an atomic write but no snapshot. It refuses while restrictions are in place, because they block MCP tools, and under `npx`.

`allowctl serve` speaks MCP over stdio and opens no port. It offers four tools:

| Tool | Effect |
| --- | --- |
| `scan` | Read-only report of current permissions. |
| `preview` | Builds a plan and returns its `plan_id` and `what_will_change`. |
| `restrict` | Applies `off` or `readonly` only if the plan still matches `plan_id` and `what_will_change` is repeated exactly. |
| `verify` | Re-checks every change that was not undone. |

There is no restore tool, and a plan that would drop allowctl's own Gemini denials is refused. The approval prompt for `restrict` belongs to the agent, so allowctl cannot prove that a person answered it.

## Distribution

The CLI is a single Rust binary. `allowctl completions <shell>` renders static completion scripts without reading agent configuration or touching state. The npm root package contains only a Node launcher and metadata; six optional platform packages carry the prebuilt executables, so installs do not run postinstall scripts or download from the network. `ALLOWCTL_BINARY` overrides binary discovery for local builds and tests. `scripts/sync-npm-version.mjs` keeps npm versions aligned with `[workspace.package]`, and `scripts/package-npm.sh` stages target binaries and produces publishable tarballs. `release.yml` builds the six targets (Linux ones as static musl binaries) and, for an approved version tag, attests the archives, creates a draft GitHub Release, and publishes the platform packages before the root package. The Agent Skill in `skills/allowctl/` is distributed as plain files; `scripts/validate-skills.mjs` checks its frontmatter, names, and relative links.

## Integrity and safety invariants

- Discovery never writes agent configuration.
- Every permission change is preceded by a snapshot containing exact prior bytes. `setup` only adds its server entry and takes none.
- All permission changes are hash-checked immediately before the first write.
- Writes are atomic and preserve the target's Unix mode.
- Symlinked configuration is refused for mutation and restore.
- Snapshot ids and stored filenames must be single path components.
- Snapshot file contents are hash-checked before restore.
- Output sanitizes control characters; MCP environment values are counted, never printed.
- JSON output is serialized from structured data, not interpolated strings.
