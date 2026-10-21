# allowctl

`allowctl` discovers the persistent permissions granted to local AI coding agents, reports their risk, and safely restricts them. It is built for the common case where a developer has accumulated broad "always allow" rules for Claude Code or OpenAI Codex and cannot easily see or revoke them.

The first release supports **Claude Code** and **OpenAI Codex**. Gemini CLI is an explicit, non-mutating stub.

## What it does

- Scans user, project, and project-local configuration without changing it.
- Classifies shell execution, file writes, network egress, credential reads, MCP servers, trust bypasses, and related grants.
- Labels access it cannot control: OAuth credentials, live sessions, hooks, plugins, runtime flags, and the dynamic tool surface of MCP servers.
- Produces a dry-run plan before any edit.
- Takes an owner-only snapshot, applies only the files it owns, verifies the result, and writes an audit trail.
- Restores the snapshot, with conflict detection and an explicit `--force` override.

## What it does not do

`allowctl` needs no login, token, API key, or network access: every command reads and edits local configuration only.

`allowctl` does **not** revoke OAuth tokens, close running sessions, inspect live process state, enforce managed enterprise policy, or claim that an agent is unable to reach something outside its configuration. It edits configuration; it is not a sandbox.

## Build

```sh
cargo build --release
# binary: target/release/allowctl
```

Run the test suite:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
```

## Quick start

```sh
allowctl scan --all               # inspect every installed supported agent
allowctl status                   # compact risk table
allowctl off --all --dry-run      # show every proposed edit, write nothing
allowctl off --all                # interactive confirmation, then apply
allowctl verify                   # check the applied policy
allowctl restore --snapshot <id>  # return to the pre-apply snapshot
```

Non-interactive use requires `--yes`:

```sh
allowctl off --all --yes
```

### Commands

| Command | Purpose |
| --- | --- |
| `scan [--all] [--agent <id>] [--json]` | Discover agents, sources, permissions, findings, and coverage. |
| `status [--json]` | Summarized table and highest-risk grants. |
| `off` | Deny shell, writes, delegation, MCP, network, and trusted-project access. |
| `readonly` | Preserve reads and network, deny shell, writes, delegation, MCP, and sandbox escalation. |
| `revoke --grant <id>` | Revoke only the selected grant(s). Repeat `--grant`. |
| `verify [--agent <id>] [--json]` | Re-evaluate saved checks and rescan for remaining modeled access, for the agents the last operation targeted. |
| `restore [--snapshot <id>] [--force] [--yes]` | Restore a snapshot, refusing to overwrite unrelated edits unless forced. |
| `diff [--json]` | Compare the two most recent scans. |

`--json` is a global flag and may appear before or after the subcommand.

### Targeting

- `--all` applies the profile to every installed supported agent.
- `--agent claude|codex` applies it to one agent.
- `--grant <id>` (repeatable) revokes only those grant IDs and does not enforce a profile.

When a grant target is used, `verify` checks only the selected grants and does not report unrelated permissions as violations.

## Profiles

| | `off` | `readonly` |
| --- | --- | --- |
| Shell execution | denied | denied |
| File writes / edits | denied | denied |
| Agent delegation | denied | denied |
| MCP servers | disabled | disabled |
| Network tools | denied | preserved |
| Additional read roots | removed | preserved |
| Codex approval policy | `on-request` | `on-request` |
| Codex sandbox | `read-only` | `read-only` |
| Codex writable roots | removed | removed |
| Codex project trust | revoked | preserved |

Claude Code deny rules, `defaultMode: default`, and `disableBypassPermissionsMode` are written to the user settings file (`~/.claude/settings.json`, created if missing), the only file Claude Code loads in every project; deny rules there override allow rules from any scope. Project files in the working directory that set an auto-approving mode are reset to `default`. Existing unrelated keys, comments (Codex TOML), and unrelated permission rules are preserved. `~/.claude.json` and `.mcp.json` are scanned but not rewritten in this release.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. `off`/`readonly` can be `0` while reporting `INCOMPLETE` residual access. |
| `1` | Operational error: I/O, parse failure, conflict, unsafe path, missing state. |
| `2` | Verification failure, or refused non-interactive mutation without `--yes`. |

`verify` exits `2` for failed checks **and** for residual access outside allowctl's control, including hooks, plugins, and Codex execution-policy rules, which can act outside the applied policy. `off` and `readonly` exit `0` when all controllable checks pass, even if residual access is reported; the output says `INCOMPLETE` in that case.

## State and safety

- State lives in `${ALLOWCTL_HOME:-~/.allowctl}` with `0700` directories and `0600` files.
- Snapshots contain the exact prior bytes of edited files. They may contain credentials, so they are owner-only.
- Edits use a temp file, `fsync`, and atomic rename.
- Before writing, allowctl re-hashes each target and aborts on a conflict.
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
- project `.mcp.json`

Codex:

- `$CODEX_HOME` or `~/.codex/config.toml`
- project `.codex/config.toml` layers from the project root (git root, else the working directory) down to the working directory, only when that project root is trusted in the user config
- `default_permissions`, which overrides `sandbox_mode` (reported, not edited)
- execution-policy rule files in `~/.codex/rules` and trusted project `.codex/rules` (reported, not edited)
- `/etc/codex/config.toml` (below the user file), `/etc/codex/managed_config.toml` (overrides it), `/etc/codex/requirements.toml`, and the `com.openai.codex` MDM profile, all read-only
- `$CODEX_HOME/<name>.config.toml` profiles, reported as configured but not effective; they apply only with `--profile` and block a PASS when permissive
- `web_search`, including the legacy feature flags

See [docs/architecture.md](docs/architecture.md) and [docs/threat-model.md](docs/threat-model.md).

## Limitations

- Only existing configuration files are edited. If an installed agent has no usable config file, the policy cannot be enforced and verification fails rather than claiming success.
- Enterprise managed policy may override local changes; it is reported as residual, not silently overwritten.
- Hooks, plugins, OAuth credentials, sessions, and launch flags remain outside allowctl's control.
- The Codex adapter models the stable approval/sandbox/MCP/trust settings. Beta permission profiles and per-profile config files are reported as unknown.
- The Gemini CLI adapter is not implemented.

## License

Apache-2.0.
