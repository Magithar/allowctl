# Threat model

## Scope and trust boundary

`allowctl` runs as the local user and edits files that the same user owns. It does not defend against a malicious process already running as that user, nor does it elevate or reduce OS privileges. Its security value is preventing accidental over-permissioning and making intentional restriction reversible and auditable.

### Assets

- Agent configuration files: Claude `settings*.json`, `~/.claude.json`, project `.mcp.json`; Codex `config.toml`; Gemini `settings.json`, `trustedFolders.json`, `policies/*.toml`, and `allowctl-policy.toml`; OpenCode `opencode.json(c)`.
- Credentials and session material referenced by those files, including MCP environment variables.
- Snapshot contents, which may contain secrets copied from configuration.
- The audit trail.
- The user's ability to recover the exact prior configuration.

### Non-goals

- Revoking OAuth tokens or invalidating sessions.
- Sandboxing a running agent process.
- Reading process memory, launch flags, or one-off approvals.
- Enforcing enterprise managed policy.
- Proving that an MCP server exposes no dangerous tools.

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| Scanning mutates configuration | Adapters are read-only; the policy layer makes every permission change, after snapshot and confirmation. `allowctl setup` is the only other writer: it registers the MCP server after confirmation, with an atomic write and no snapshot. |
| An OpenCode project, `--auto`, or a saved approval re-allows access | allowctl writes deny `policies` to every existing global file; global policies are evaluated after project ones. `verify` fails if a later entry lifts one. Machine-wide policy, Console policy, plugins, and OpenCode 1.x remain residual. |
| A model approves Codex requests instead of the user | `approvals_reviewer` is set to `user`; `verify` fails if it changes. The `--approve-for-me` launch flag remains residual. |
| A trusted Codex project in another folder loosens `readonly` | The top-level `.codex` folder of every trusted project and its git worktrees is checked, and one that loosens the policy is reported as residual. `off` revokes the trust. |
| Gemini workspace policy is ignored at runtime | allowctl writes a user-level policy listed in `policyPaths`; workspace policy files are not treated as enforcement. |
| Adding `policyPaths` silently disables the user's `~/.gemini/policies/` rules | allowctl lists that directory alongside its own file when no other path is configured, verifies it stays listed, and reports the directory as not loaded when a user-chosen `policyPaths` omits it. |
| Stale or broad Gemini folder trust grants project settings | Trust is parsed with longest-path precedence and reported as residual; allowctl does not widen trust and does not edit `trustedFolders.json`. |
| A user policy file replaces or shadows allowctl rules | Only a marked allowctl file is written; `.gemini/policies/*.toml` and admin paths are scanned and shadowing is reported. Admin policy remains residual. |
| Gemini policy precedence collision | allowctl rules use priority 999 within the user tier; admin policy still outranks user policy and is reported as residual. |
| Concurrent edit overwritten during apply | Every target is re-hashed against the plan immediately before writing; mismatch aborts before any write. |
| Partial write leaves broken config | Temp file + `fsync` + atomic rename; rollback of all attempted files on failure. |
| Crash after some writes | The snapshot is written before the edits and the receipt after them; restore can recover exact bytes. |
| Undoing an older change loosens a later lock | Only that change is taken back. The later ones are checked before and after; if one no longer holds, the files are rolled back and the restore is refused. |
| Restore clobbers unrelated edits | The current hash must equal the snapshot or what the change being undone wrote; otherwise only the settings allowctl wrote are taken back and newer edits stay, or it is a conflict unless `--force`. |
| Path traversal via `--snapshot` | Snapshot ids and stored filenames must be single components; manifests must match the requested id. Target paths inside a manifest are not yet checked against the original files; tampering with one needs a same-user attacker. |
| Symlink attack during edit/restore | Symlinked targets are refused; writes replace rather than follow links. |
| Snapshot tampering | Snapshot file hashes are verified before restore. |
| Secret leakage in output and state | Rule text is held in memory only; output, JSON, scans, receipts, and the audit log carry redacted summaries, ids, and digests. Parser errors omit source lines. MCP env values are never printed; control characters are sanitized. |
| Secret leakage in snapshots | Snapshots are stored `0600` in `0700` directories and documented as secret-bearing. Their files are deleted once the change was undone. |
| Unbounded terminal output | Lists in human output are capped; full data is available via `--json`. What a change would do is never cut, because the user has to approve it. |
| False claim of enforcement | Residual access is separated from controllable violations; `verify` exits non-zero for residual and human output says `INCOMPLETE`. Managed policy (server cache, MDM, files, requirements), hooks, plugins, extensions, trusted folders, launch profiles, and other authority allowctl cannot read or edit block a PASS. |
| Hostile config strings (ANSI escapes) | Human output sanitizes control characters except tab. |
| Invalid JSON/TOML | Parse failure downgrades coverage or aborts mutation; files are never rewritten from a failed parse. |
| Two adapters editing one file | Merge rejects duplicate target paths. |
| Non-interactive accidental apply | Mutation requires a TTY confirmation or explicit `--yes`. |
| Audit log symlink swap | Append refuses symlinked audit targets. |

## Residual risks

1. **Same-user attacker.** A process with the user's privileges can modify state, configs, or snapshots. Hashes detect accidental and simple tampering but are not a signature.

   This includes an AI agent that still has shell or write access: it could edit the configuration directly or run `allowctl restore`. allowctl cannot distinguish an agent from a human under the same OS account, and does not treat `--yes`, process names, or environment variables as proof of either. Denying an agent's shell tool blocks that path only; other tools, running processes, hooks, plugins, and integrations may still act. Restoring should require independent human authorization, but that is a goal, not a current guarantee.

   The MCP server (`allowctl serve`) lets agents reduce permissions only: it has no restore tool, refuses a plan that would drop its own Gemini denials, and applies only a plan that matches a preview. The approval prompt for `restrict` is shown by the agent, so allowctl cannot prove that a person approved.
2. **TOCTOU.** Path checks and rename are not atomic against an attacker who can write the target directory. Atomic rename limits the impact to replacing a link, not following it.
3. **Secrets in snapshots.** The exact prior configuration is required for exact restore; it may contain tokens. Protection is filesystem permissions, not encryption.
4. **Uncontrollable access.** OAuth credentials, live sessions, hooks, plugins, extensions, trusted folders, runtime flags, custom tool commands, and MCP server processes remain. Claude MCP tool calls can be denied and project servers can be disabled, but organization-managed MCP servers and non-tool MCP surfaces remain residual. These are reported, not revoked.
5. **Managed policy.** Enterprise-managed settings may override local denials. The adapter marks managed and Gemini admin policy sources read-only and verification reports the resulting access as residual.
6. **Version drift.** Agent configuration schemas can change. Unknown settings are labeled unknown where recognized; otherwise they may be outside the modeled surface. The adapter interface version is recorded in scans.
7. **Trust semantics.** Codex project config is loaded only when trusted in user config. Gemini project settings are loaded only when the folder is trusted; trust checking defaults to enabled and the current folder is trusted only when a matching entry says so. Changing either trust store outside allowctl can change effective configuration between plan and apply; hash checks protect file contents, not semantic reachability.
8. **No config, no enforcement.** Codex requires an existing writable config. Claude and Gemini settings are created only when their configuration directory exists; without a usable configuration location, allowctl does not fabricate one and verification fails rather than claiming success.

## Verification criteria

- A scan leaves every agent configuration byte-identical.
- Dry run creates no snapshot and changes no agent configuration.
- Apply fails closed on any pre-write hash mismatch.
- The snapshot restores exact bytes and modes.
- `verify` distinguishes controllable failures from residual access and exits non-zero on either.
- Gemini apply writes the marked user policy, keeps unrelated settings, and does not edit `trustedFolders.json` or admin policy.
- No MCP environment value appears in stdout or stderr.
- A snapshot id containing path traversal is rejected before any read or write outside the state directory.
