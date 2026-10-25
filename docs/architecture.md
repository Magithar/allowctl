# Architecture

## Goals

1. Never mutate agent configuration during discovery.
2. Make every mutation explicit, inspectable, snapshot-backed, and reversible.
3. Prefer honest incompleteness over false claims of enforcement.
4. Keep the initial implementation dependency-light and auditable.

## Crates

```
allowctl (CLI)
  ├── allowctl-policy      orchestration: plan, apply, verify, restore
  ├── allowctl-adapters    Claude Code, Codex, Gemini CLI
  └── allowctl-core        models, discovery, state, filesystem, errors
```

| Crate | Responsibility |
| --- | --- |
| `allowctl-core` | Shared data model, path discovery, safe read/write primitives, scan snapshots, receipts, audit log, scan diffs. |
| `allowctl-adapters` | Agent-specific discovery, risk classification, and edit planning behind `AgentAdapter`. |
| `allowctl-policy` | Merges adapter plans, validates conflicts, snapshots, applies, rolls back, verifies, restores. |
| `allowctl-cli` | Argument parsing, confirmation, human/JSON output, exit codes. |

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

Adapters never write files. The policy layer is the only writer.

## Scan flow

```
DiscoveryContext → adapters.scan() → AgentScan[] → ScanReport
                                      │
                                      └── persisted under $ALLOWCTL_HOME/scans
```

Discovery resolves `HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`, `ALLOWCTL_HOME`, project ancestors, and each agent's system and managed paths. Each source is parsed independently. Parse/read failures downgrade coverage and produce warnings; they do not cause a partial scan to be presented as complete.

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

- A hash mismatch aborts before any write.
- A write failure rolls back all files attempted in that operation.
- A receipt failure rolls back all writes and records the outcome.
- A no-op still writes a receipt so that verification reflects the latest requested policy.

Snapshots are immutable inputs to restore. Restore verifies the snapshot file hash before writing it back.

## Verify flow

```
latest AppliedReceipt
  → re-evaluate every saved Check
  → rescan every installed agent
  → enforce profile violations (or only selected grants)
  → VerifyReport
```

Checks are independent of the adapter that created them: JSON pointers and TOML paths are evaluated directly against the current files. The rescan catches newly introduced or out-of-scope grants.

`VerifyReport` distinguishes:

- **control failures** — failed checks plus controllable violations
- **residual access** — violations in sources allowctl cannot edit

`verify` exits `2` for either. `off`/`readonly` exit `2` only for control failures and print `INCOMPLETE` for residual access.

## Restore flow

```
snapshot
  → compare current hash to snapshot hash
  → if changed and not equal to the receipt's after-hash: conflict
  → unless --force, stop
  → write snapshot bytes / remove files that did not exist
  → write RestoreReceipt
```

Restoring does not delete the apply receipt. Running `verify` afterwards therefore reports that the last applied policy is no longer in effect.

## State layout

```
$ALLOWCTL_HOME/
  scans/            <scan-id>.json, latest.json
  snapshots/        <snap-id>/manifest.json, files/000.bin, ...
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

Codex user config establishes project trust. A project `.codex/config.toml` is loaded only if that project is trusted in the user config. User and trusted project settings are merged by precedence for effective approval, sandbox, and network values.

Gemini CLI policy is layered by tier:

```
admin policy (60_000) > user policy and settings-derived rules (40_000)
```

Workspace policy is disabled upstream and is not loaded. Policy rules are ordered by effective priority and can carry `commandPrefix`, `commandRegex`, `mcpName`, and a deny/ask/allow decision. Conditional qualifiers (`argsPattern`, `commandRegex`, `modes`, `interactive`, `toolAnnotations`, `subagent`) are not modeled; a conditional allow is treated as broad, and conditional deny/ask rules are not used to prove access removed. A workspace `settings.json` is loaded only when the folder is trusted; folder trust checking defaults to enabled, the current folder is trusted only when a matching entry says so, and the longest matching entry in `trustedFolders.json` wins. Apply enables folder trust checking but never edits trusted folder records; they are reported as residual.

Gemini user and project settings are read for effective tool core, approval mode, boolean security flags, and MCP server definitions. Project grants and user policy rules are shadowed when a higher-precedence rule covers the same tool or MCP server. allowctl writes one user policy file (`~/.gemini/allowctl-policy.toml`) at priority 999 and appends its absolute path to `policyPaths`; Gemini rejects workspace policy files, so user policy is the global enforcement point.

## Distribution

The CLI is a single Rust binary. `allowctl completions <shell>` renders static completion scripts without reading agent configuration or touching state. The npm root package contains only a Node launcher and metadata; six optional platform packages carry the prebuilt executables, so installs do not run postinstall scripts or download from the network. `ALLOWCTL_BINARY` overrides binary discovery for local builds and tests. `scripts/sync-npm-version.mjs` keeps npm versions aligned with `[workspace.package]`, and `scripts/package-npm.sh` stages target binaries and produces publishable tarballs. The Agent Skill in `skills/allowctl/` is distributed as plain files; `scripts/validate-skills.mjs` checks its frontmatter, names, and relative links.

## Integrity and safety invariants

- Discovery never writes agent configuration.
- Every config write is preceded by a snapshot containing exact prior bytes.
- All writes are hash-checked immediately before the first write.
- Writes are atomic and preserve the target's Unix mode.
- Symlinked configuration is refused for mutation and restore.
- Snapshot ids and stored filenames must be single path components.
- Snapshot file contents are hash-checked before restore.
- Output sanitizes control characters; MCP environment values are counted, never printed.
- JSON output is serialized from structured data, not interpolated strings.
