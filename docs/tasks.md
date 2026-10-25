# Allowctl task tracker

Active checklist for the 53-task product plan. This file is the source of truth for task status; `docs/implementation-plan.md` records the implementation rationale.

Last reconciled: 2026-10-21

**Progress: 28/53 done · 25 pending**

| Phase | Scope | Status |
| --- | --- | --- |
| 1 | Foundation and permission discovery (P0) | 12/12 |
| 2 | Permission lockdown and recovery (P0) | 12/12 |
| 3 | Integrations and publishing (P1) | 4/11 |
| 4 | Task-based dynamic permissions (P1) | 0/10 |
| 5 | Continuous security (P2) | 0/8 |

Phase 3–5 task titles are derived from the phase goals and the existing P1 backlog, because the source plan supplied counts but not individual titles. Adjust titles without changing the counts.

## Phase 1 — Foundation and permission discovery

P0 · Complete

- [x] **001 — Initialize Rust workspace and CLI.**
- [x] **002 — Define agent, permission, grant, source, and finding models.**
- [x] **003 — Define versioned adapter interface.**
- [x] **004 — Implement OS-specific configuration discovery.**
- [x] **005 — Implement Claude Code settings and permissions reader.**
- [x] **006 — Implement Codex settings and permissions reader.**
- [x] **007 — Resolve permission precedence and overrides.**
- [x] **008 — Discover configured MCP servers and tool permissions.**
- [x] **009 — Build permission risk classification with evidence.**
- [x] **010 — Implement `allowctl scan` and `allowctl status`.**
- [x] **011 — Implement JSON and human-readable output.**
- [x] **012 — Add parser, fixture, and discovery regression tests.**

## Phase 2 — Permission lockdown and recovery

P0 · Complete

- [x] **013 — Define lockdown and read-only policy profiles.**
- [x] **014 — Implement `allowctl off --dry-run`.**
- [x] **015 — Snapshot existing configuration before changes.**
- [x] **016 — Implement validated and atomic configuration edits.**
- [x] **017 — Implement Claude Code supported restriction adapter.**
- [x] **018 — Implement Codex supported restriction adapter.**
- [x] **019 — Implement `allowctl off --all`.**
- [x] **020 — Implement `allowctl readonly`.**
- [x] **021 — Implement selected-grant revocation.**
- [x] **022 — Implement `allowctl verify` and report incomplete coverage.**
- [x] **023 — Implement snapshot restoration and conflict detection.**
- [x] **024 — Test rollback, corruption, bypass, and repeated lockdown.**

## Phase 3 — Integrations and publishing

P1 · 4/11 complete

- [x] **025 — Gemini CLI adapter (discovery, lockdown, verify, restore).** Added in `75fcb28`.
- [x] **026 — MCP inventory and management**, including first-class `.mcp.json` handling. Added `allowctl mcp`, Claude MCP deny coverage, and `disabledMcpjsonServers` enforcement.
- [ ] **027 — Interactive grant picker.**
- [ ] **028 — Claude `~/.claude.json` mutation behind explicit opt-in.**
- [ ] **029 — Managed-policy conflict analysis and override reporting.**
- [ ] **030 — Additional profile: preserve network, deny credential reads.**
- [x] **031 — npm wrapper, packaged binaries, and shell completions.** Added `allowctl completions`, the `allowctl` npm wrapper with six platform packages, and `scripts/package-npm.sh`.
- [x] **032 — Agent Skill for allowctl.** Added `skills/allowctl/` with read-only-by-default workflows, mutation approval rules, command and safety references, and `scripts/validate-skills.mjs`.
- [ ] **033 — Slash commands and integrations for Claude Code, Codex, and Gemini CLI.**
- [ ] **034 — Signed state manifests or optional secret encryption.**
- [ ] **035 — Release automation plus integration and security test harness.** In progress: `.github/workflows/ci.yml` (fmt, clippy, tests on Linux and macOS, MSRV, Windows build, npm wrapper on Node 18 and 22, skill validation) and `.github/workflows/release.yml` (manual six-target build, npm tarballs with SHA256SUMS, approval-gated publish). Not yet run; no release has been published.

## Phase 4 — Task-based dynamic permissions

P1 · 0/10 complete

- [ ] **036 — Define temporary-grant and task-scope model.**
- [ ] **037 — Parse TTLs and calculate expiry.**
- [ ] **038 — Persist grant state and audit records.**
- [ ] **039 — Add adapter support for temporary grants.**
- [ ] **040 — Reconcile expiry and revocation.**
- [ ] **041 — Implement task-scoped permission lifecycle.**
- [ ] **042 — Add gateway crate and trusted execution boundary.**
- [ ] **043 — Enforce allow, deny, expired, and revoked decisions in the gateway.**
- [ ] **044 — Add gateway audit, telemetry, and failure handling.**
- [ ] **045 — Add dynamic-permission integration and adversarial tests.**

## Phase 5 — Continuous security

P2 · 0/8 complete

- [ ] **046 — Add watch mode and scheduled scanning.**
- [ ] **047 — Capture baselines and detect configuration drift.**
- [ ] **048 — Add automated containment actions.**
- [ ] **049 — Add alerts and notification integrations.**
- [ ] **050 — Add risk-trend reporting and metrics.**
- [ ] **051 — Generate policy recommendations from observed grants.**
- [ ] **052 — Harden the long-running service and recovery path.**
- [ ] **053 — Add continuous-security regression suite and release gate.**

## Recommended order

Per `docs/p0-audit.md`, continue P1 in this order:

1. **035** — release automation.

## Open decisions

- Independent human authorization for `restore` and future `grant` is not solved; same-user signals are not trusted.
- Gemini CLI is superseded upstream by Antigravity CLI; decide whether to keep Gemini support in maintenance mode.
- Codex enforcement is verified through configuration resolution, not a model-driven `codex exec` session.

## Maintenance

Update this file in the same change that completes a task. Mark the checkbox, update the phase and total counts, and keep evidence in the commit message or linked documentation.
