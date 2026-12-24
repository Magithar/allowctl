# Implementation plan and status

> Active task checklist: [tasks.md](tasks.md). This document records implementation rationale.

Status reflects the current vertical slice. Tasks are ordered by dependency.

## Foundation

- [x] **001 — Workspace scaffold.** Rust workspace with core, adapters, policy, and CLI crates.
- [x] **002 — Shared model.** Agents, scopes, rules, risk, findings, coverage, plans, checks, reports.
- [x] **003 — Discovery context.** `HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`, `OPENCODE_CONFIG_DIR`, `XDG_CONFIG_HOME`, `ALLOWCTL_HOME`, project ancestors, and each agent's system and managed paths.
- [x] **004 — Safe filesystem.** Hash, atomic write, private dirs/files, symlink checks, audit append.
- [x] **005 — State store.** Scans, snapshots, apply receipts, restore receipts, audit log, scan diff.

## Discovery and risk

- [x] **006 — Claude discovery.** User/local/project/managed settings, `~/.claude.json`, `.mcp.json`, MCP redaction, hooks/plugins as unknown.
- [x] **007 — Claude risk and precedence.** Rule parsing, sensitive paths, deny shadowing, effective mode, findings.
- [x] **008 — Codex discovery.** User config, trusted project configs, approval/sandbox/network/writable roots/MCP/trust/plugins.
- [x] **009 — Codex risk.** Critical sandbox/trust bypasses, shell/write/network/read grants, unknown beta profiles.
- [x] **010 — Gemini discovery and risk.** User/project/system/managed settings, trusted folders, MCP servers, TOML policy rules, rule shadowing, risk classification, residual access.
- [x] **010b — Gemini planning.** User policy file, `policyPaths`, safe tool core, security flags, approval mode, MCP denial, checks, idempotence, restore.
- [x] **011 — Scan CLI and output.** Human table, JSON, persisted scans, diff.

- [x] **OpenCode discovery and planning.** Global, project, and system `opencode.json(c)`, built-in defaults, global deny `policies` plus the 1.x `permission` setting, comments kept.
- [x] **Unsupported agents.** Found by configuration location only and named in `scan`, `status`, and `verify`.

## Mutation and verification

- [x] **012 — Claude planning.** Remove profile-relevant grants, add exact and base denials, reset mode, checks, idempotence.
- [x] **013 — Codex planning.** `toml_edit` mutations, MCP disable, trust revocation, checks, idempotence.
- [x] **014 — Profile semantics.** Distinct `off` and `readonly` behavior.
- [x] **015 — Grant selection.** `revoke --grant` only affects selected grants and verifies only those.
- [x] **016 — Policy apply.** Merge, conflict detection, snapshot, hash gate, atomic writes, rollback, receipt, audit.
- [x] **017 — Verification.** Saved checks + rescan, controllable vs residual access, exit codes.
- [x] **018 — Restore.** Snapshot integrity, conflict detection, `--force`, rollback. Repeating it undoes earlier changes in turn.
- [x] **019 — CLI safety.** TTY confirmation, `--yes`, dry-run, global JSON, error exit codes.
- [x] **020 — Snapshot hardening.** Path-component validation, manifest id match, hash verification before restore.

## Usability and agent integration

- [x] **Guided first run.** `allowctl` alone shows what agents can do and offers `readonly`; plain English by default, `--details` for everything.
- [x] **`allowctl serve`.** Local MCP server with `scan`, `preview`, `restrict`, and `verify`; no restore.
- [x] **`allowctl setup`.** Registers the server in Claude Code, Codex, and OpenCode.

## Quality gates

- [x] **021 — Adapter unit tests.** Rule parsing, risk, deny shadowing, Codex/Gemini idempotence, MCP disable.
- [x] **022 — CLI integration tests.** Scan immutability, dry-run, apply/verify/restore, conflict, grant revoke, readonly, untrusted project, JSON redaction, invalid config, traversal, symlink, idempotence, no installed agent, nested-project precedence, and Gemini off/readonly/trust/revoke.
- [x] **023 — Lint and format.** `cargo fmt`, `cargo clippy --workspace --all-targets`.
- [x] **024 — Documentation.** README, reference, architecture, threat model, this plan.

## P1 backlog

- [x] **MCP inventory and management.** `allowctl mcp`, Claude `mcp__*` and per-server deny coverage, MCP-aware shadowing, and `disabledMcpjsonServers` for project `.mcp.json` servers.
- [ ] Claude `~/.claude.json` mutation behind explicit opt-in.
- [ ] Managed-policy conflict analysis and override reporting.
- [ ] Additional profile: preserve network, deny credential reads.
- [ ] Interactive grant picker.
- [ ] Signed state manifests or optional secret encryption.
- [x] **npm wrapper, packaged binaries, and shell completions.** `allowctl completions`, npm root wrapper, six optional platform packages, version sync, and packaging script.
- [x] **Agent Skill integration.** `skills/allowctl/` provides read-only-by-default audit and lockdown workflows, explicit mutation approval, and command/safety references. `scripts/validate-skills.mjs` validates skill structure.

## Acceptance gates

### Gate A — safe dry run

- Scan leaves configs byte-identical.
- Dry run with `--details` or `--json` prints every proposed file and change; the plain output summarizes them.
- Dry run creates no snapshot and writes no config.

### Gate B — safe apply

- Non-TTY mutation without `--yes` is refused.
- Snapshot exists before writes and is `0600`.
- Unrelated config keys and comments survive.
- A concurrent edit aborts before any write.
- A write failure rolls back.

### Gate C — honest verification

- Checks are evaluated from files, not from the plan.
- A rescan catches re-added or out-of-scope grants.
- Residual access is labeled and `verify` exits `2`.
- `off`/`readonly` report `INCOMPLETE` instead of `PASS` when residual access exists.

### Gate D — exact restore

- Restore returns exact bytes and modes.
- Conflicting edits block restore.
- `--force` overwrites deliberately.
- Restored state fails verification against the last applied policy.
