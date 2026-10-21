# P0 security and release-readiness audit

Date: 2026-10-21. Scope: tasks 001–024, `docs/threat-model.md`, and the gates in `docs/implementation-plan.md`. Tested against Claude Code 2.1.296 and codex-cli 0.155.1 on macOS (aarch64). Every test ran with an isolated `HOME`, `CODEX_HOME`, and `ALLOWCTL_HOME` under a scratch directory. No real user configuration or credentials were read or changed.

**Verdict:** six P0 defects were confirmed, and all six are now fixed with regression tests. One verification gap remains: Claude Code enforcement has not been checked end to end. See [Remaining P0 blockers](#remaining-p0-blockers).

## Security gates

| Gate | Before audit | After fixes | Evidence |
| --- | --- | --- | --- |
| A: safe dry run (scan byte-identical, dry run writes nothing) | PASS | PASS | sha256 is unchanged after `scan`; `off --dry-run` creates no snapshot; the CLI tests `scan_discovers_…` and `dry_run_…` pass |
| B: safe apply (`--yes`, 0600 snapshot, concurrent edit, rollback) | PASS, but two sub-gates had no tests | PASS | Non-TTY run exits 2. Snapshot files are 0600 and directories 0700. New tests `concurrent_edit_after_planning_aborts_before_any_write` and `write_failure_rolls_back_files_already_written` |
| C: honest verification | **FAIL** (P0-1 to P0-5) | PASS | allowctl now matches the real Codex binary in every probed case (table below) |
| D: exact restore | **FAIL** (P0-6) | PASS | `restore_with_a_damaged_snapshot_file_writes_nothing` |
| Path traversal (`--snapshot`) | PASS | PASS | `../../x`, `..`, `snap/../../etc`, and `""` are all rejected before any I/O |
| Symlinked config | PASS | PASS (now reports FAIL with exit 2 instead of INCOMPLETE with exit 0) | The symlink target stays byte-identical |
| Malformed config | PASS | PASS | Bad TOML or JSON aborts with exit 1 and nothing is written |
| Permission-denied file | PASS | PASS | Scan degrades coverage; apply aborts with EACCES |
| Idempotency | PASS | PASS | A second `off` is "Already compliant", writes no bytes, and takes no new snapshot |
| Secret redaction: MCP env, URL credentials, headers, args | PASS | PASS | 14 planted secrets: none appear in stdout, stderr, JSON, scans, or the audit log. They appear only in snapshots, by design |
| Secret redaction: permission rule strings | **FAIL** (H1) | FAIL (open) | A token inside a saved `Bash(...)` rule is printed and persisted verbatim |
| Unsupported access never reported as revoked | **FAIL** (P0-5) | PASS | Hooks, plugins, Codex exec-policy rules, and MCP servers in `.mcp.json` or `~/.claude.json` now count as residual. The result is INCOMPLETE, and `verify` exits 2 |
| Read-only genuinely blocks writes in a fresh invocation | Not tested | Codex: PASS (config path). Claude: **NOT VERIFIED** | See below |
| fmt, clippy, tests | PASS | PASS | See [commands](#exact-commands-and-results) |

## Findings, ranked by severity

### P0: confirmed and fixed

| ID | Defect | Reproduction | Fix |
| --- | --- | --- | --- |
| P0-1 | `off` wrote `approval_policy = "untrusted"`. Codex 0.155.1 refuses to load the config: `Error: approval_policy = "untrusted" is no longer supported`. allowctl rated the value Low risk and printed **PASS**, while Codex would not start. | `allowctl off --agent codex --yes`, then `codex sandbox -- true` exits 1 | Both profiles now write `on-request`. `untrusted` is rated Unknown and fails `verify` |
| P0-2 | The Claude policy went to the "highest-precedence existing writable file". From any directory other than `~`, that file was `~/.claude/settings.local.json`, which Claude Code does not load outside `~`. Inside a project, it was that project's local file. User-level `defaultMode: bypassPermissions` was left in place, and allowctl printed **PASS**. | Run `off` from an unrelated project: all denies land in `~/.claude/settings.local.json`, and `~/.claude/settings.json` still has `bypassPermissions` | Deny rules, `defaultMode`, and `disableBypassPermissionsMode` now go to `~/.claude/settings.json`, created if it is missing; deny rules there win over allow rules from any scope. Auto-approving modes in project files are reset. Discovery follows the current documented layers: shared settings from the working directory, local settings from the git root plus the legacy working-directory copy, and no ancestor walk |
| P0-3 | Codex `default_permissions` overrides `sandbox_mode`. Real Codex reports `workspace-write` when both are set, but allowctl did not model the key and reported **PASS**. | `default_permissions = ":workspace"` plus `off` | allowctl now treats it as the effective sandbox. `off` reports FAIL with exit 2. It is not auto-removed |
| P0-4 | Codex trust was checked per directory. Codex checks trust for the project root only and then loads every `.codex/config.toml` from the root down to the working directory. allowctl therefore skipped a `danger-full-access` layer in a subdirectory, so `readonly` reported **PASS** while Codex ran with full access. | Trusted git root, `svc/.codex/config.toml` sets `danger-full-access`, working directory `svc` | `project_layers()` reproduces Codex resolution; scan and plan share it |
| P0-5 | `verify` printed PASS while hooks or plugins were configured, and Codex `~/.codex/rules/*.rules` exec-policy allow rules were not discovered at all. | A rules file with `prefix_rule(["rm"], decision="allow")` gave PASS | Added a `bypasses_policy` flag on unknown access, and plugin and exec-policy rules now count as residual. The result is INCOMPLETE and `verify` exits 2 |
| P0-6 | Restore checked the integrity of each snapshot file only as it wrote it. A damaged third file left files 1 and 2 restored and file 3 still restricted, with no rollback. | Corrupt `files/002.bin`, then `restore` | Every stored file is verified before any write. A symlink found mid-restore now rolls back |

### High (open)

- **H1: secrets in rule strings.** Claude saves approved commands verbatim, for example `Bash(curl -H "Authorization: Bearer …")`. allowctl prints these rule strings in `scan`, `status`, `diff`, JSON output, and finding text, and persists them in every `scans/*.json`. Those files are 0600 but are never pruned. The threat model only promises redaction of MCP env values. Fix before a wider release.
- **H2: Claude end-to-end enforcement is not verified.** Verifying it requires an authenticated model call. Claude enforcement currently rests on documented semantics: deny rules merge across every scope and beat allow rules; `bypassPermissions` and `auto` don't take effect from project files on 2.1.257+.
- **H3: Claude discovery gaps.** Not discovered:
  - `managed-settings.d`, MDM plist, and server-managed settings
  - `$CLAUDE_CONFIG_DIR/.claude.json` (allowctl uses `~/.claude.json` or a non-standard `CLAUDE_JSON_PATH`)
  - `--settings` and other launch flags
  - The unmodeled top-level keys `enableAllProjectMcpServers`, `enabledMcpjsonServers`, `apiKeyHelper`, `env`, `sandbox.*`, and `allowManagedPermissionRulesOnly`
  - Worktree local settings, which live at the main checkout

  In addition, `defaultMode: auto` is rated Medium.
- **H4: Codex discovery gaps.** Not discovered:
  - `requirements.toml`, MDM, and `/etc/codex`
  - `$CODEX_HOME/<name>.config.toml` profile files, selected with `--profile`
  - `web_search = "live"` and `tools.web_search`
  - `approvals_reviewer = "auto_review"`
  - `mcp_servers.*.enabled_tools`
  - The granular `approval_policy` table, which is read as unset. That fails safe, because it produces a violation

### Medium (open)

- **M1.** `verify` evaluates every installed agent, even after `--agent claude`. An unconfigured Codex then makes the Claude-only run FAIL with exit 2. This is a false FAIL, so it fails safe.
- **M2.** Claude JSON is re-serialized with its keys sorted alphabetically. Values are preserved, but the diff is noisy.
- **M3.** An empty `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, or `ALLOWCTL_HOME` is treated as a relative path. Scan then reports the agent as "not installed". Apply rejects relative paths, so this fails closed.
- **M4.** After a failed write, the rollback message says "rollback also failed", because it retries the file that was never written. The on-disk state is correct, as test T2 confirmed.
- **M5.** Paths in a snapshot manifest are not validated, so a tampered manifest can direct restore writes anywhere. This requires a same-user attacker, which is outside the threat model, but it should be constrained to the original targets.
- **M6.** `.mcp.json` is read from every ancestor directory. This over-reports but cannot cause a false PASS.

## Coverage matrix

The states, from strongest to weakest:

- **Verified-restricted:** allowctl's verdict matches the real binary's effective policy.
- **Restricted:** allowctl edits the setting per the documentation, but no end-to-end run was done.
- **Reported (residual):** discovered, never claimed as revoked, and it blocks PASS.
- **Reported:** discovered and listed, but it does not block PASS.
- **Unknown:** not discovered.
- **Unsupported:** out of scope by design.

| Surface | Claude Code | Codex |
| --- | --- | --- |
| Allow, ask, and deny rules (user, project, local) | Restricted | n/a |
| Approval policy or permission mode | Restricted (`defaultMode`, `disableBypassPermissionsMode`) | **Verified-restricted** (`on-request` loads in 0.155.1) |
| Filesystem sandbox | n/a | **Verified-restricted** (`read-only`, per `codex debug prompt-input`) |
| Network | Restricted (`WebFetch`/`WebSearch` deny in `off`) | **Verified-restricted** (network restricted). `web_search` is Unknown |
| Extra directories or writable roots | Restricted (`off`) | Restricted |
| Project trust and layer resolution | n/a | **Verified** (nested layers match the binary) |
| `default_permissions` / `[permissions]` | n/a | Reported (FAIL) / Reported (residual) |
| MCP in the primary config | Reported (residual), via `~/.claude.json` | Restricted (`enabled = false`) |
| MCP in `.mcp.json` | Reported (residual) | n/a |
| MCP tool surface | Reported | Reported |
| Hooks | Reported (residual) | Reported (residual) |
| Plugins | Reported (residual) | Reported (residual) |
| Exec-policy rules | n/a | Reported (residual). Not parsed |
| Notify command | n/a | Reported |
| Managed policy | File: Reported, read-only. MDM and server: Unknown | Unknown (`requirements.toml`, MDM) |
| Profile files or `--settings` | Unknown | Unknown (`<name>.config.toml`) |
| Project settings in other directories | Unknown (user-scope deny rules still apply) | Unknown (trust is revoked by `off`) |
| OAuth, sessions, launch flags | Unsupported | Unsupported |

### How the Codex results were checked

`codex debug prompt-input` renders the permissions block the model receives from the fully resolved config stack, without a network call. It was used as ground truth for each scenario:

| Scenario | Real Codex | allowctl before | allowctl after |
| --- | --- | --- | --- |
| After `off` | config load error | PASS | `read-only`, network restricted, PASS |
| `default_permissions = ":workspace"` + `off` | `workspace-write` | PASS | FAIL |
| Trusted git root, `svc/` layer sets `danger-full-access`, working dir `svc` | `danger-full-access` | reported the layer as ignored | layer loaded; `readonly` edits it; Codex reports `read-only` |
| Only `svc/` trusted, inside a git repo | layer not loaded | layer loaded | layer not loaded |

`codex sandbox -- touch` blocked the write even when the config said `danger-full-access`. That command uses its own seatbelt policy, so it proves the sandbox mechanism, not the config path. A model-driven `codex exec` run was not performed because it needs credentials.

## Exact commands and results

```text
cargo fmt --all -- --check                               → exit 0
cargo clippy --workspace --all-targets -- -D warnings    → exit 0, no warnings
cargo test --workspace                                   → exit 0
  tests/cli.rs        25 passed (16 existing, 9 new)
  adapters unit       10 passed
  policy tests/apply   2 passed (new)
  total               37 passed, 0 failed
cargo build --release                                    → ok
```

The existing assertions that encoded defective behavior were changed. The round-trip test now expects `on-request` and INCOMPLETE, because the fixture has an enabled plugin. The symlink test now expects FAIL with exit 2. The idempotency test now expects INCOMPLETE.

New regression tests:

- `claude_policy_is_written_to_user_settings_that_load_in_every_project`
- `claude_user_settings_are_created_when_missing_and_removed_on_restore`
- `claude_hooks_prevent_a_pass_result`
- `codex_unsupported_untrusted_approval_policy_is_replaced_and_flagged`
- `codex_default_permissions_override_is_not_reported_as_read_only`
- `codex_layers_below_a_trusted_git_root_are_loaded_and_restricted`
- `codex_trust_on_a_subdirectory_of_a_git_root_does_not_load_its_layer`
- `codex_exec_policy_rules_are_reported_as_residual_access`
- `restore_with_a_damaged_snapshot_file_writes_nothing`
- `concurrent_edit_after_planning_aborts_before_any_write`
- `write_failure_rolls_back_files_already_written`

Manual adversarial runs (isolated homes, release binary):

| Run | Result |
| --- | --- |
| T1: unreadable config | Scan exits 0 with partial coverage. `off` exits 1 with EACCES and writes nothing |
| T2: second write fails | Both files byte-identical to the originals |
| T3: tampered snapshot | Before the fix: partial restore. After: nothing written |
| T4/T5: malformed TOML or JSON | Exit 1, nothing changed |
| T6: symlinked user settings | Target untouched |
| T7: traversal ids | All rejected |
| T8: restore conflict | Blocked; `--force` restores exact bytes |
| T9: idempotent re-apply | No new bytes, one snapshot |
| T10: state permissions | Directories 0700, files 0600 |

## Remaining P0 blockers

1. **Claude end-to-end verification (H2).** Run one authenticated fresh session, `claude -p` in a scratch project after `allowctl readonly --agent claude`, and confirm that `Write` and `Bash` are refused. This is a verification task, not a code change. It was not run here because it uses the account's credentials and sends traffic to the API.

None of the six confirmed code-level P0 defects remain open.

## Is it safe for a limited developer preview?

**Yes, after blocker 1 passes, with H1 and M1 listed as known issues.** With the fixes, allowctl no longer reports PASS for any probed scenario where the agent would still have the access, and it no longer leaves Codex unable to start. Every write remains snapshot-backed and exactly restorable.

Before a wider release, fix H1 (redact rule strings), close the H3 and H4 discovery gaps, or at least label them as unknown, and fix M1. Gemini, npm packaging, and release automation should wait until blocker 1 is closed.
