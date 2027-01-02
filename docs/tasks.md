# Allowctl task tracker

Roadmap for a free, open-source launch. This file is the only place that tracks task status.

Last reconciled: 2027-01-02

## Strategy

Ship allowctl v0.1 as a free, local CLI. Get developers using it, collect feedback, and let real usage decide what comes next. Distribution, usability, and documentation come before new capabilities.

Scope rules for every release:

- Everything runs locally. No login, account, API key, or network access.
- No billing, licensing enforcement, cloud accounts, or usage telemetry.
- Basic permission control and security correctness stay free.
- Security requirements are unchanged: accurate verification, no false PASS, explicit coverage limits, safe restore, and a clear line between editing agent configuration and independent enforcement.

| Release | Goal | Status |
| --- | --- | --- |
| Baseline | P0 security core (tasks 001–026, 031, 032) | Done |
| v0.1 | Public developer preview: installable, documented, safe | 19/20 |
| v0.2 | Broader free integrations | 3/9 |
| v1.0 | Stable free release | 0/5 |
| Backlog | Advanced and potential Pro work | Deferred until demand |

## Baseline — completed

P0 discovery, lockdown, and recovery for Claude Code and Codex, verified in `docs/p0-audit.md`: foundation (001–005), discovery and risk (006–011), change, verify, and restore (012–020), tests and documentation (021–024). Added since then, on PR #2 except where noted:

- **025** — Gemini CLI adapter (discovery, lockdown, verify, restore). Fixture-tested; shipped as preview.
- **026** — MCP inventory (`allowctl mcp`), Claude MCP deny coverage, `disabledMcpjsonServers` enforcement.
- **031** — npm wrapper, six platform packages, shell completions.
- **032** — Agent Skill (`skills/allowctl/`) with read-only-by-default workflows.
- **OpenCode adapter** (PR #11) — scan, `off`, `readonly`, `revoke`, `verify`, `undo`, and `setup`, checked against the real 2.4.5 program.
- **Codex live check** (PR #13) — real 0.172.0 program with a scripted model; closed three false `PASS` results.

## v0.1 — Public developer preview

P0 · Claude Code, Codex, and OpenCode supported, Gemini CLI preview. Working install paths, `scan`/`off`/`readonly`/`revoke`/`verify`/`restore`, documented coverage limits, and a tested rollback flow.

### Stabilize

- [x] **A01 — Commit final baseline changes.** Including `serde_json` `preserve_order`, so rewritten settings keep their key order.
- [x] **A02 — Finalize PR #2.** CI green.
- [x] **A03 — Review and merge PR #2.** Merged with the release pipeline (#3).
- [x] **A04 — Compatibility matrix.** `docs/reference.md` "Test evidence" and "Platforms" sections; the README names the supported agents.
- [x] **A05 — Document open INCOMPLETE and security limits.** `docs/reference.md` limitations, `docs/threat-model.md`, `docs/p0-audit.md`.
- [x] **A06 — Check history and release files for secrets.** Only fake test values were found.
- [x] **A07 — Edit each configuration file once, whatever path names it.** Found by B06: with HOME reached through a symbolic link (macOS `/var` → `/private/var`) and the working directory at HOME, the user and project Claude settings were one file, planned as two edits, and the second replaced the first. `verify` reported FAIL, so there was no false PASS. Config sources are now deduplicated by file identity in all adapters, and planning and apply refuse two edits to one file.

- [x] **A08 — Fix the pre-release review findings.** (1) An allowed `PowerShell` rule survived `off` and `readonly` with a `PASS`. (2) Invalid settings such as `"allow": "Bash"`, which Claude Code can reject along with the deny rules, passed; they are now refused. (3) `restore` reported a false conflict after a repeated `off`, and could not unwind `readonly` followed by `off`. (4) Command settings such as `statusLine`, and unrecognized tools, passed; they are now `INCOMPLETE`. (5) A closed pipe crashed the CLI. (6) `chrono`, unmaintained, was replaced by `jiff`; CI now runs `cargo audit`. Each code fix has a regression test.
- [ ] **A09 — Live check of the fixed build in CI.** The weekly workflow had only ever skipped, and named a package that does not exist (`allowctl-cli`), so it could not have built. The name is fixed. Needs the `CLAUDE_CODE_OAUTH_TOKEN` secret, which is not set as of 2026-12-24, and one passing run; until then the job with real Claude sessions is skipped, and only the scripted check runs. With real sessions, Claude Code was last checked at 2.1.335, by hand; the scripted check has run on 2.1.358 (`docs/reference.md` "Test evidence"; the detailed record in `docs/p0-audit.md` stops at 2.1.296).

### Distribute

- [x] **B01 — CLI help, exit codes, examples.**
- [x] **B02 — macOS arm64 and x64 release builds.** Built by the first release test run.
- [x] **B03 — Linux x64 and arm64 builds compatible with older glibc.** Linux targets are now static musl binaries, checked by the release workflow. The arm64 build passed scan → off → verify → restore on Ubuntu 20.04, Debian 11, and Alpine 3.20. The release test run confirmed both builds static, and both passed the B06 checks.
- [x] **B05 — npm wrapper over platform binaries.** No install scripts, enforced in CI. LICENSE included in tarballs.
- [x] **B06 — Verify first-time installs in clean environments.** Release test run [40196039664](https://github.com/Magithar/allowctl/actions/runs/40196039664) (2026-10-25, `publish` unchecked), all checksums verified. Each install ran `--version`, `scan`, `off --dry-run` (no write), `off` without `--yes` (exit 2), `off --yes`, `verify` (PASS), `restore` (byte-identical), and `completions` in an isolated home:
  - Archives, x64 and arm64, on Ubuntu 20.04, Debian 11, and Alpine 3.20: pass.
  - `npm install -g` from the tarballs on Node 18 (Debian 11, arm64) and Node 22 (Alpine, x64): pass. Project install with `npx`: pass; without the platform package the wrapper exits 1 with instructions.
  - macOS archives, arm64 and x86_64 under Rosetta: pass after A07.
  - Not covered: Windows (built, not run), installing from the npm registry (B09), and Gatekeeper on browser downloads (D02).
- [x] **B07 — GitHub Release with binaries and checksums.** `release.yml` builds per-target archives (binary, LICENSE, README, CHANGELOG) with `SHA256SUMS`, attests archives and npm tarballs, and creates a draft GitHub Release. All of it ran for v0.2.1, whose macOS arm64 archive passes `gh attestation verify`.
- [x] **B08 — Tags, versioning, and CHANGELOG.** `CHANGELOG.md` added; CI and the release workflow fail if it has no section for the workspace version; release jobs check that the tag matches the version. Tagging `v0.1.0` is part of shipping.
- [x] **B09 — Publish to npm and test `npx allowctl`.** 0.1.1 is on npm since 2026-12-25. It needed the `@allowctl` npm org and the `npm-publish` environment. Versions up to 0.3.0 were published by hand; the release workflow is ready to publish once npm trusts it (`docs/npm-package.md`). Create the environment, with a required reviewer, before the first publish: GitHub makes a missing one by itself, with no approval step. On a free plan, required reviewers need the repository to be public first.
- [x] **B11 — Live Claude Code check on the release candidate.** 2026-10-25, allowctl `453a5d2`, Claude Code 2.1.296: after `readonly`, Write and Bash could not run, including with both bypass flags. `scripts/claude-runtime-check.sh` now saves its token so reruns need no sign-in. Verdict INCOMPLETE from the server policy cache (E05). The check now also tests `off` with the same three sessions and that `restore` returns settings byte for byte; `.github/workflows/claude-runtime-check.yml` runs it weekly and on demand once the `CLAUDE_CODE_OAUTH_TOKEN` secret is set. Live run on `2be0a01`: `off` also held in all three sessions, and restore was byte-identical.
- [x] **D01 — Make the repository public and add SECURITY.md.** The repository is public. `SECURITY.md` added. Checked again on 2026-12-25: no secrets or personal paths in the history, the pull requests, or their comments. Making the repository public is an owner decision on timing; private vulnerability reporting must be enabled in the repository settings once it is public.
- [x] **D02 — Document macOS Gatekeeper for archive downloads.** The macOS binaries are not Developer ID signed, so a browser download is blocked; npm, `curl`, and `gh` downloads are not. `docs/install.md` documents the checksum check and `xattr -d com.apple.quarantine`. Signing and notarization remain a later option.

Not required for v0.1:

- **B04 — Windows test suite in CI.** Done. Left out there: `setup` with Claude Code, whose stand-in is a shell script, and checks of Unix file modes and symbolic links. Still needed before Windows is more than experimental: a check with the real agents.
- **B10 — crates.io publish.** The `allowctl` name is free; requires publishing four crates in dependency order.

## v0.2 — Broader free compatibility

P1 · Prioritize issues reported by early users over this list.

- [x] **027 — Interactive grant picker.** `allowctl revoke` without `--grant`.
- [ ] **029 — Managed-policy conflict analysis and override reporting.**
- [ ] **033 — Slash commands and integrations for Claude Code, Codex, and Gemini CLI.** `allowctl serve` added: a local MCP server with `scan`, `preview`, `restrict`, and `verify`, and no restore. `allowctl setup` connects Claude Code, Codex, and OpenCode in one step. Checked with the real clients on 2026-12-24:
  - Claude Code 2.1.335: connects and lists the tools. In the desktop app, `restrict` stopped at an approval prompt offering only "Allow once", and Deny changed nothing.
  - Codex 0.172.0: `restrict` raised an approval request; accepting applied the lock and declining changed nothing.
  - OpenCode 2.4.5: `restrict` raised a permission request and changed nothing without an answer. In the desktop app, approving it applied the lock and a file write was then refused.

  Still needed: the same check in `bypassPermissions` mode, Gemini CLI, and slash commands.
- [ ] **E01 — Verify Gemini CLI against a real install and promote it from preview.** 0.64.0 checked on 2026-12-29 with a scripted model: after `readonly` and after `off`, it could not write a file or run a command, and `undo` gave the settings back exactly. Still needed before promoting it: MCP tools, subagents, and extensions.
- [ ] **E02 — Reviewed MCP control operations** beyond inventory and blanket denial.
- [x] **E03 — Clearer diagnostics for INCOMPLETE and FAIL.** `FAIL` says what the agent can do again and which command fixes it; `INCOMPLETE` names each residual item.
- [ ] **E04 — Usability fixes from first feedback.**
- [x] **E06 — Name unsupported agents instead of ignoring them.** `scan`, `status`, and `verify` list agents found by their default configuration location (Cursor, Copilot CLI, Grok Build, Windsurf, Amp, Goose, Crush, Kiro, Qwen Code, Cline CLI, Continue, Factory Droid, Augment, Aider) and say their permissions were not checked. Existence check only; their files are never opened. Full adapters for these agents are future work, starting with Cursor.
- [ ] **E05 — Report the Claude server-managed policy cache as residual only when it holds policy.** Today any `~/.claude/remote-settings.json` makes the result INCOMPLETE; a signed-in session can create it with no policy in it (`docs/p0-audit.md`). Candidate for v0.1 if early users hit it.

## v1.0 — Stable free release

- [ ] **F01 — Resolve significant compatibility issues reported by users.**
- [ ] **F02 — Live regression checks against current agent versions.** Claude Code and Gemini CLI: checked weekly with a scripted model (`scripts/agent-check.py`), which needs no secret. Real Claude sessions still need the token secret. Codex: checked by hand with a scripted model on 0.172.0. Still needed: a scheduled Codex check.
- [ ] **F03 — Automated, repeatable release pipeline.** Builds, attestations, npm publish, changelog.
- [ ] **F04 — Stable command semantics, JSON schema, and exit codes.**
- [ ] **F05 — Complete documentation of security guarantees and limits.**

## Deferred backlog

Not scheduled. Revisit after 30–60 days of public availability, based on what users ask for.

Advanced free features:

- **028** — Claude `~/.claude.json` mutation behind explicit opt-in.
- **030** — Additional profile: preserve network, deny credential reads.
- **034** — Signed state manifests or optional secret encryption.
- **036–045** — Task-scoped and expiring grants, and an enforcement gateway.
- **046–053** — Watch mode, drift detection, alerts, trend reporting, long-running service.

Potential Pro, research only (no implementation, no release date):

- Multi-machine auditing, scheduled enforcement, team governance, centralized reporting, dashboards.
- Pursue only if users repeatedly ask for them. Basic permission control and security correctness are never paywalled.

## Acceptance gates

What must hold for every release. `docs/p0-audit.md` tested the first one against these.

**Gate A — safe dry run**

- Scan leaves configs byte-identical.
- Dry run with `--details` or `--json` prints every proposed file and change; the plain output says what each one does.
- Dry run creates no snapshot and writes no config.

**Gate B — safe apply**

- Non-TTY mutation without `--yes` is refused.
- Snapshot exists before writes and is `0600`.
- Unrelated config keys and comments survive.
- A concurrent edit aborts before any write.
- A write failure rolls back.

**Gate C — honest verification**

- Checks are evaluated from files, not from the plan.
- A rescan catches re-added or out-of-scope grants.
- Residual access is labeled and `verify` exits `2`.
- `off`/`readonly` report `INCOMPLETE` instead of `PASS` when residual access exists.

**Gate D — exact restore**

- Restore returns exact bytes and modes when nothing was edited since.
- Newer edits are kept. If they can't be told apart from allowctl's own, restore refuses.
- `--force` overwrites deliberately.
- Restored state fails verification against the last applied policy.

## Open decisions

- OpenCode 1.x has not been run against allowctl; its behavior is taken from its source (1.19.6).
- Independent human authorization for `restore` and future `grant` is not solved; same-user signals are not trusted.
- Gemini CLI is superseded upstream by Antigravity CLI; decide whether to keep Gemini support in maintenance mode.
- Codex 0.172.0 was checked with scripted-model sessions (`codex exec` and `codex app-server`), not on a schedule and not in the desktop app's own window.

## Maintenance

Update this file in the same change that completes a task. Mark the checkbox, update the release counts, and keep evidence in the commit message or linked documentation.
