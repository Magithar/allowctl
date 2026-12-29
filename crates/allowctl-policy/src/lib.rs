mod merge;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use allowctl_adapters::risk::{
    is_delegation_tool, is_mcp_tool, is_network_tool, is_shell_tool, is_write_tool,
};
use allowctl_adapters::{adapter_for, adapters};
use allowctl_core::discovery::DiscoveryContext;
use allowctl_core::fsutil;
use allowctl_core::id::{new_id, now_rfc3339};
use allowctl_core::models::{
    AgentId, AgentScan, Check, EditPlan, Effect, PermissionRule, PolicyViolation, Profile,
    RiskLevel, ScanReport, Selection, UnknownAccess, SCHEMA_VERSION,
};
use allowctl_core::state::{
    audit_event, AppliedFile, AppliedReceipt, RestoreReceipt, Snapshot, SnapshotFile, Store,
};
use allowctl_core::{Error, Result};

#[derive(Debug, Clone)]
pub struct PreparedPlan {
    pub operation_id: String,
    /// The permissions it takes away, unless it applies a whole profile.
    pub selected: Vec<PermissionRule>,
    /// The change in a few display-safe words, for `undo` to name it by.
    pub what: Option<String>,
    pub edit: EditPlan,
}

#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    pub operation_id: String,
    pub snapshot: Option<Snapshot>,
    pub receipt: Option<AppliedReceipt>,
    pub already_compliant: bool,
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub description: String,
    pub passed: bool,
    pub detail: String,
    /// The agents whose settings it is about, where known.
    pub agents: Vec<AgentId>,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub operation_id: String,
    /// Every change that was checked, newest first.
    pub operations: Vec<String>,
    pub profile: Profile,
    pub snapshot_id: String,
    /// Set when only selected grants were checked, not a whole profile.
    pub grant_ids: Option<Vec<String>>,
    pub checks: Vec<CheckResult>,
    pub violations: Vec<PolicyViolation>,
    pub scan: ScanReport,
    pub failures: usize,
    /// Every change was undone, so nothing is meant to be in place.
    pub undone: bool,
}

impl VerifyReport {
    pub fn passed(&self) -> bool {
        self.failures == 0
    }

    pub fn residual_count(&self) -> usize {
        self.violations
            .iter()
            .filter(|violation| !violation.controllable)
            .count()
    }

    pub fn control_failures(&self) -> usize {
        let failed_checks = self.checks.iter().filter(|check| !check.passed).count();
        let controllable = self
            .violations
            .iter()
            .filter(|violation| violation.controllable)
            .count();
        failed_checks + controllable
    }

    pub fn controllable_violations(&self) -> usize {
        self.violations
            .iter()
            .filter(|violation| violation.controllable)
            .count()
    }
}

#[derive(Debug, Clone)]
pub struct RestoreOutcome {
    pub receipt: RestoreReceipt,
    pub snapshot: Snapshot,
    /// Files that were edited since, with those edits kept.
    pub merged: Vec<PathBuf>,
    /// Settings changed both by allowctl and since, left at the newer value.
    pub kept: Vec<String>,
    /// The next earlier snapshot a plain `restore` would undo, if any.
    pub remaining: Option<Snapshot>,
    /// Later changes that `--force` overwrote at least part of, in words.
    pub overwritten: Vec<String>,
    /// What this undid and what `remaining` would, in words.
    pub undone_name: String,
    pub remaining_name: Option<String>,
}

pub fn scan(ctx: &DiscoveryContext, agent: Option<AgentId>) -> Result<ScanReport> {
    let selected: Vec<Box<dyn allowctl_adapters::AgentAdapter>> = match agent {
        Some(agent) => vec![adapter_for(agent)],
        None => adapters(),
    };

    let mut scans = Vec::new();
    for adapter in selected {
        scans.push(adapter.scan(ctx)?);
    }
    scans.sort_by_key(|scan| scan.agent);
    let mut report = ScanReport::new(ctx.cwd.clone(), scans);
    // A scan of one named agent says nothing about other agents.
    if agent.is_none() {
        report.unsupported_agents = allowctl_core::others::detect_unsupported_agents(&ctx.home);
    }
    Ok(report)
}

pub fn build_plan(
    ctx: &DiscoveryContext,
    report: &ScanReport,
    profile: Profile,
    selection: &Selection,
) -> Result<PreparedPlan> {
    if let Selection::AskFirst(ids) = selection {
        can_ask_first(report, ids)?;
    }
    if let Selection::Forget(ids) = selection {
        can_forget(report, ids)?;
    }
    let only = match selection {
        Selection::AskFirst(_) => Some(AgentId::ClaudeCode),
        Selection::Forget(_) => Some(AgentId::Codex),
        Selection::All | Selection::Grants(_) => None,
    };
    let mut merged = EditPlan::new(AgentId::ClaudeCode, profile);
    merged.agents.clear();
    let mut installed = 0usize;

    for scan in report
        .agents
        .iter()
        .filter(|agent| agent.installed)
        // Asking and forgetting are each about one agent; the rest is left alone.
        .filter(|agent| only.is_none_or(|only| agent.agent == only))
    {
        installed += 1;
        let adapter = adapter_for(scan.agent);
        let plan = adapter.plan(ctx, scan, profile, selection)?;
        let label = scan.agent.display_name();

        if plan.has_changes() {
            merged.agents.push(scan.agent);
        }
        merged.actions.extend(plan.actions);
        merged.checks.extend(plan.checks);
        for warning in plan.warnings {
            merged.warnings.push(format!("[{label}] {warning}"));
        }
        for skipped in plan.skipped {
            merged.skipped.push(skipped);
        }
        if !plan.already_compliant {
            merged.already_compliant = false;
        }
    }

    ensure_distinct_targets(&merged.actions)?;

    if installed == 0 {
        merged.already_compliant = false;
        merged
            .warnings
            .push("no installed supported agents were detected".to_string());
    }
    if let Selection::Grants(ids) = selection {
        let mut known = 0usize;
        for id in ids {
            if report.grants().any(|rule| &rule.id == id) {
                known += 1;
            } else {
                merged
                    .warnings
                    .push(format!("grant {id} was not found in the current scan"));
            }
        }
        if known == 0 {
            return Err(Error::not_found(
                "none of the selected grant ids exist in the current scan; run allowctl scan --json to list ids",
            ));
        }
        merged.grant_ids = Some(ids.clone());
    } else if let Selection::AskFirst(ids) = selection {
        merged.grant_ids = Some(ids.clone());
        merged.label = Some("ask first");
    } else if let Selection::Forget(ids) = selection {
        // A linked config.toml, say: never report that as done.
        if merged.actions.is_empty() {
            return Err(Error::policy(
                "Codex's config.toml can't be changed by allowctl; nothing was changed",
            ));
        }
        merged.grant_ids = Some(ids.clone());
        merged.label = Some("tidy");
    } else {
        merged.target_agents = Some(report.agents.iter().map(|scan| scan.agent).collect());
    }

    Ok(PreparedPlan {
        operation_id: new_id("op"),
        what: None,
        selected: match selection {
            Selection::All => Vec::new(),
            _ => report
                .grants()
                .filter(|rule| selection.includes(rule))
                .cloned()
                .collect(),
        },
        edit: merged,
    })
}

/// Every grant must be one that asking can replace, or nothing is changed: a
/// part of what was asked for would read as all of it.
fn can_ask_first(report: &ScanReport, ids: &[String]) -> Result<()> {
    for id in ids {
        let Some(rule) = report.grants().find(|rule| &rule.id == id) else {
            return Err(Error::not_found(format!(
                "grant {id} is not in the current scan, so nothing was changed; run allowctl scan --json to list ids"
            )));
        };
        if rule.agent != AgentId::ClaudeCode || rule.pool != "allow" {
            return Err(Error::policy(format!(
                "{} [{id}] can't be set to ask first: --ask works on Claude Code's allow rules; nothing was changed",
                rule.display
            )));
        }
        if !rule.controllable {
            return Err(Error::policy(format!(
                "{} [{id}] is in a file allowctl does not modify; nothing was changed",
                rule.display
            )));
        }
    }
    let claude = report
        .agents
        .iter()
        .find(|scan| scan.agent == AgentId::ClaudeCode);
    match claude.and_then(|scan| why_claude_would_not_ask(scan, ids)) {
        Some(reason) => Err(Error::policy(format!("{reason}; nothing was changed"))),
        None => Ok(()),
    }
}

/// Commands that `acceptEdits` runs on files in the project without asking.
const ACCEPT_EDITS_COMMANDS: &[&str] = &["mkdir", "touch", "rm", "rmdir", "mv", "cp", "sed"];

/// Whether `acceptEdits` allows what this rule does, with or without the rule.
pub fn accept_edits_allows(rule: &PermissionRule) -> bool {
    is_write_tool(&rule.tool)
        || (is_shell_tool(&rule.tool)
            && rule.specifier.as_deref().is_some_and(|command| {
                let name = command.split([' ', ':']).next().unwrap_or_default();
                ACCEPT_EDITS_COMMANDS.contains(&name)
            }))
}

/// Why Claude Code would still not ask about these allow rules once they are
/// gone: its mode or sandbox answers for the user, or another rule allows the same.
pub fn why_claude_would_not_ask(scan: &AgentScan, ids: &[String]) -> Option<String> {
    scan.grants()
        .filter(|rule| rule.pool == "allow" && ids.contains(&rule.id))
        .find_map(|rule| why_not_about(scan, rule, ids))
}

/// Those of `ids` that Claude Code asks about once their rules, and only theirs,
/// are gone. `why_claude_would_not_ask` has nothing against the result.
pub fn claude_would_ask(scan: &AgentScan, ids: &[String]) -> Vec<String> {
    let mut ids = ids.to_vec();
    loop {
        // A rule that stays can cover another one, so look again after each round.
        let kept: Vec<String> = scan
            .grants()
            .filter(|rule| rule.agent == AgentId::ClaudeCode && rule.pool == "allow")
            .filter(|rule| rule.controllable && ids.contains(&rule.id))
            .filter(|rule| why_not_about(scan, rule, &ids).is_none())
            .map(|rule| rule.id.clone())
            .collect();
        if kept.len() == ids.len() {
            return ids;
        }
        ids = kept;
    }
}

fn why_not_about(scan: &AgentScan, rule: &PermissionRule, ids: &[String]) -> Option<String> {
    match scan.settings.get("defaultMode").map(String::as_str) {
        None | Some("default" | "plan") => {}
        Some("acceptEdits") => {
            if accept_edits_allows(rule) {
                return Some(format!(
                    "Claude Code would still not ask about {} [{}]: its permission mode, acceptEdits, allows file changes without asking",
                    rule.display, rule.id
                ));
            }
        }
        Some("dontAsk") => {
            return Some(
                "Claude Code would block these instead of asking: its permission mode is dontAsk"
                    .to_string(),
            )
        }
        Some(mode) => {
            return Some(format!(
                "Claude Code would still not ask: its permission mode is {}, which answers for you. Change permissions.defaultMode first",
                allowctl_core::redact::text(mode)
            ))
        }
    }
    let setting = |key: &str| scan.settings.get(key).map(String::as_str);
    if setting("sandbox.enabled") == Some("true")
        && setting("sandbox.autoAllowBashIfSandboxed") == Some("true")
        && is_shell_tool(&rule.tool)
    {
        return Some(format!(
            "Claude Code would still not ask about {} [{}]: its sandbox runs commands without asking, because sandbox.autoAllowBashIfSandboxed is true",
            rule.display, rule.id
        ));
    }
    let other = scan.grants().find(|other| {
        other.pool == "allow"
            && other.effect == Effect::Allow
            && !ids.contains(&other.id)
            && allowctl_adapters::claude::rule_covers(other, rule)
    })?;
    Some(format!(
        "Claude Code would still not ask about {} [{}], because {} [{}] in {} allows it too. Add --grant {} to ask about both",
        rule.display,
        rule.id,
        other.display,
        other.id,
        other.source_path.display(),
        other.id
    ))
}

/// Every id must be a folder Codex trusts, or nothing is changed.
fn can_forget(report: &ScanReport, ids: &[String]) -> Result<()> {
    let trusted: std::collections::HashSet<&str> = report
        .grants()
        .filter(|rule| {
            rule.agent == AgentId::Codex && rule.pool == "trust_level" && rule.controllable
        })
        .map(|rule| rule.id.as_str())
        .collect();
    if ids.is_empty() || !ids.iter().all(|id| trusted.contains(id.as_str())) {
        return Err(Error::not_found(
            "a folder to forget is not one Codex trusts, so nothing was changed",
        ));
    }
    Ok(())
}

/// Whether the plan would drop a deny rule from allowctl's Gemini policy file.
/// That file is rewritten for each profile, so `readonly` after `off` gives
/// network tools back. The other edits only add denials.
pub fn drops_denials(ctx: &DiscoveryContext, prepared: &PreparedPlan) -> bool {
    let policy = ctx.gemini_policy_file();
    let denials = |content: &str| -> Option<Vec<toml::Value>> {
        let value: toml::Value = toml::from_str(content).ok()?;
        let rules = value.get("rule").and_then(toml::Value::as_array);
        Some(
            rules
                .into_iter()
                .flatten()
                .filter(|rule| rule.get("decision").and_then(toml::Value::as_str) == Some("deny"))
                .cloned()
                .collect(),
        )
    };
    prepared
        .edit
        .actions
        .iter()
        .filter(|action| action.path == policy)
        .any(|action| {
            let Some(before) = action.before.as_deref() else {
                return false;
            };
            match (denials(before), denials(&action.after)) {
                (Some(before), Some(after)) => before.iter().any(|rule| !after.contains(rule)),
                _ => true,
            }
        })
}

pub fn apply(
    _ctx: &DiscoveryContext,
    store: &Store,
    prepared: &PreparedPlan,
) -> Result<ApplyOutcome> {
    let _lock = store.lock()?;
    let edit = &prepared.edit;
    let operation_id = prepared.operation_id.clone();

    if edit.actions.is_empty() {
        let receipt = AppliedReceipt {
            schema_version: SCHEMA_VERSION,
            operation_id: operation_id.clone(),
            profile: edit.profile,
            created_at: now_rfc3339(),
            snapshot_id: String::new(),
            agents: edit.agents.clone(),
            files: Vec::new(),
            checks: edit.checks.clone(),
            warnings: edit.warnings.clone(),
            grant_ids: edit.grant_ids.clone(),
            target_agents: edit.target_agents.clone(),
            what: prepared.what.clone(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
        };
        store.save_receipt(&receipt)?;
        store.audit(&audit_event(
            "apply-noop",
            Some(operation_id.clone()),
            Some(edit.profile),
            None,
            edit.agents.clone(),
            Vec::new(),
            true,
            if edit.already_compliant {
                "configuration already satisfies the requested profile; nothing was changed"
            } else {
                "no writable configuration was available; nothing was changed"
            },
        ))?;
        return Ok(ApplyOutcome {
            operation_id,
            snapshot: None,
            receipt: Some(receipt),
            already_compliant: edit.already_compliant,
        });
    }

    for action in &edit.actions {
        validate_action_path(&action.path)?;
    }
    ensure_distinct_targets(&edit.actions)?;

    let paths: Vec<PathBuf> = edit
        .actions
        .iter()
        .map(|action| action.path.clone())
        .collect();
    let planned: Vec<(PathBuf, String)> = edit
        .actions
        .iter()
        .map(|action| (action.path.clone(), action.after.clone()))
        .collect();
    let snapshot = store.create_snapshot(&operation_id, edit.profile, &edit.agents, &planned)?;

    for action in &edit.actions {
        let current = fsutil::read_optional_string(&action.path)?;
        let current_hash = current
            .as_ref()
            .map(|content| fsutil::sha256_hex(content.as_bytes()));
        if current_hash != action.expected_hash {
            let message = format!(
                "{} changed after the scan; no files were written",
                action.path.display()
            );
            // Nothing was written, so there is nothing to restore.
            store.discard_snapshot(&snapshot)?;
            store.audit(&audit_event(
                "apply",
                Some(operation_id.clone()),
                Some(edit.profile),
                None,
                edit.agents.clone(),
                paths.clone(),
                false,
                message.clone(),
            ))?;
            return Err(Error::conflict(&action.path, message));
        }
        if action.before.as_deref() != current.as_deref() {
            let message = format!(
                "{} no longer matches the planned input; no files were written",
                action.path.display()
            );
            // Nothing was written, so there is nothing to restore.
            store.discard_snapshot(&snapshot)?;
            store.audit(&audit_event(
                "apply",
                Some(operation_id.clone()),
                Some(edit.profile),
                None,
                edit.agents.clone(),
                paths.clone(),
                false,
                message.clone(),
            ))?;
            return Err(Error::conflict(&action.path, message));
        }
    }

    let mut attempted = Vec::new();
    for action in &edit.actions {
        attempted.push(action.path.clone());
        let result = fsutil::atomic_write(&action.path, action.after.as_bytes(), None);
        if let Err(error) = result {
            let rollback = rollback_actions(&edit.actions, &attempted);
            let message = match rollback {
                Ok(()) => format!(
                    "write failed: {error}; previous configuration was restored from snapshot {}",
                    snapshot.id
                ),
                Err(rollback_error) => format!(
                    "write failed: {error}; rollback also failed: {rollback_error}; restore snapshot {}",
                    snapshot.id
                ),
            };
            store.audit(&audit_event(
                "apply",
                Some(operation_id.clone()),
                Some(edit.profile),
                Some(snapshot.id.clone()),
                edit.agents.clone(),
                paths.clone(),
                false,
                message.clone(),
            ))?;
            return Err(Error::io(&action.path, std::io::Error::other(message)));
        }
    }

    let mut files = Vec::new();
    for action in &edit.actions {
        files.push(AppliedFile {
            path: action.path.clone(),
            existed_before: action.before.is_some(),
            before_hash: action
                .before
                .as_ref()
                .map(|content| fsutil::sha256_hex(content.as_bytes())),
            after_hash: fsutil::sha256_hex(action.after.as_bytes()),
        });
    }

    let receipt = AppliedReceipt {
        schema_version: SCHEMA_VERSION,
        operation_id: operation_id.clone(),
        profile: edit.profile,
        created_at: now_rfc3339(),
        snapshot_id: snapshot.id.clone(),
        agents: edit.agents.clone(),
        files,
        checks: edit.checks.clone(),
        warnings: edit.warnings.clone(),
        grant_ids: edit.grant_ids.clone(),
        target_agents: edit.target_agents.clone(),
        what: prepared.what.clone(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
    };

    if let Err(error) = store.save_receipt(&receipt) {
        let rollback = rollback_actions(&edit.actions, &paths);
        store.audit(&audit_event(
            "apply",
            Some(operation_id.clone()),
            Some(edit.profile),
            Some(snapshot.id.clone()),
            edit.agents.clone(),
            paths.clone(),
            false,
            format!(
                "could not write applied receipt: {error}; rollback: {}",
                if rollback.is_ok() {
                    "succeeded"
                } else {
                    "failed"
                }
            ),
        ))?;
        return Err(error);
    }

    store
        .audit(&audit_event(
            "apply",
            Some(operation_id.clone()),
            Some(edit.profile),
            Some(snapshot.id.clone()),
            edit.agents.clone(),
            paths,
            true,
            format!("applied {} configuration edit(s)", edit.actions.len()),
        ))
        .map_err(|error| applied_but("the audit log could not be written", &snapshot.id, &error))?;

    Ok(ApplyOutcome {
        operation_id,
        snapshot: Some(snapshot),
        receipt: Some(receipt),
        already_compliant: false,
    })
}

/// An error raised after configuration was already changed. It must say so, or a
/// caller would believe nothing happened.
pub fn applied_but(problem: &str, snapshot_id: &str, error: &Error) -> Error {
    Error::state(format!(
        "the restrictions were applied, but {problem}: {error}. Undo with: allowctl undo --snapshot {snapshot_id}"
    ))
}

/// Verify every change still in force: the newest profile for each agent, and
/// every selected grant that was taken away. With all of them undone, the last
/// one is checked, and so reported as missing. `agent` narrows the check and must
/// be one that a change targeted.
pub fn verify(
    ctx: &DiscoveryContext,
    store: &Store,
    agent: Option<AgentId>,
) -> Result<VerifyReport> {
    let _lock = store.lock()?;
    let mut changes = store.changes_in_force()?;
    if changes.is_empty() {
        changes.extend(store.latest_receipt()?);
        return verify_changes(ctx, store, &changes, agent).map(|report| VerifyReport {
            undone: true,
            ..report
        });
    }
    verify_changes(ctx, store, &changes, agent)
}

/// Verify one change that was just applied, whatever became of earlier ones.
pub fn verify_applied(
    ctx: &DiscoveryContext,
    store: &Store,
    receipt: &AppliedReceipt,
) -> Result<VerifyReport> {
    let _lock = store.lock()?;
    verify_changes(ctx, store, std::slice::from_ref(receipt), None)
}

/// `changes` are newest first.
fn verify_changes(
    ctx: &DiscoveryContext,
    store: &Store,
    changes: &[AppliedReceipt],
    agent: Option<AgentId>,
) -> Result<VerifyReport> {
    if changes.is_empty() {
        return Err(Error::not_found(
            "nothing to check yet: allowctl has not changed any settings. To make your agents read-only: allowctl readonly",
        ));
    }
    let full = scan(ctx, None)?;
    store.save_scan(&full)?;
    let report = assess(ctx, full, changes, agent)?;
    let main = changes
        .iter()
        .find(|change| change.operation_id == report.operation_id)
        .unwrap_or(&changes[0]);
    let failed_checks = report.checks.iter().filter(|check| !check.passed).count();
    store.audit(&audit_event(
        "verify",
        Some(main.operation_id.clone()),
        Some(main.profile),
        Some(main.snapshot_id.clone()),
        main.agents.clone(),
        main.files.iter().map(|file| file.path.clone()).collect(),
        report.failures == 0,
        format!(
            "{} failed check(s), {} policy violation(s) across {} change(s)",
            failed_checks,
            report.violations.len(),
            report.operations.len()
        ),
    ))?;
    Ok(report)
}

/// Whether `changes`, newest first, hold in `report`. Writes nothing.
fn assess(
    ctx: &DiscoveryContext,
    mut report: ScanReport,
    changes: &[AppliedReceipt],
    agent: Option<AgentId>,
) -> Result<VerifyReport> {
    // The agents each change answers for. A later profile replaces an earlier
    // one, so `readonly` after `off` is not held to what `off` asked for.
    let mut profiled: BTreeSet<AgentId> = BTreeSet::new();
    let mut scopes: Vec<(&AppliedReceipt, BTreeSet<AgentId>, bool)> = Vec::new();
    for change in changes {
        let targets = targets(change);
        let policy_replaced = profiled.contains(&AgentId::GeminiCli);
        let scope: BTreeSet<AgentId> = if change.grant_ids.is_none() {
            let left = targets.difference(&profiled).copied().collect();
            profiled.extend(targets);
            left
        } else {
            targets
        };
        let scope: BTreeSet<AgentId> = scope
            .into_iter()
            .filter(|target| agent.is_none_or(|agent| agent == *target))
            .collect();
        if !scope.is_empty() {
            scopes.push((change, scope, policy_replaced));
        }
    }
    // The change to report as the verified one: a profile says the most.
    let Some(main) = scopes
        .iter()
        .find(|(change, ..)| change.grant_ids.is_none())
        .or(scopes.first())
        .map(|(change, ..)| *change)
    else {
        return Err(Error::policy(format!(
            "the last applied operation did not target {}",
            agent.map_or("any agent", |agent| agent.display_name())
        )));
    };
    report.agents.retain(|scan| {
        scopes
            .iter()
            .any(|(_, scope, _)| scope.contains(&scan.agent))
    });

    let mut checks = Vec::new();
    let mut violations: Vec<PolicyViolation> = Vec::new();
    for (change, scope, policy_replaced) in &scopes {
        for check in &change.checks {
            // A profile rewrites this file, dropping rules it makes needless.
            if *policy_replaced
                && change.grant_ids.is_some()
                && check.path() == ctx.gemini_policy_file()
            {
                continue;
            }
            let owners: Vec<AgentId> = report
                .agents
                .iter()
                .filter(|scan| {
                    scan.sources
                        .iter()
                        .any(|source| source.path == check.path())
                })
                .map(|scan| scan.agent)
                .collect();
            // A file no agent reads any more belongs to a change as a whole.
            let in_scope = if owners.is_empty() {
                agent.is_none()
            } else {
                owners.iter().any(|owner| scope.contains(owner))
            };
            if in_scope {
                checks.push(CheckResult {
                    agents: owners,
                    ..evaluate_check(check)
                });
            }
        }
        if change.grant_ids.is_none() {
            let mut governed = report.clone();
            governed.agents.retain(|scan| scope.contains(&scan.agent));
            violations.extend(policy_violations(&governed, change.profile));
        }
    }
    let mut selected: Vec<String> = scopes
        .iter()
        .filter_map(|(change, ..)| change.grant_ids.as_ref())
        .flatten()
        .cloned()
        .collect();
    // One a profile already reported is not listed twice.
    selected.retain(|id| {
        !violations
            .iter()
            .any(|violation| violation.description.contains(&format!("[{id}]")))
    });
    violations.extend(grant_violations(&report, &selected));
    let failed_checks = checks.iter().filter(|check| !check.passed).count();
    let failures = failed_checks + violations.len();

    Ok(VerifyReport {
        operation_id: main.operation_id.clone(),
        operations: scopes
            .iter()
            .map(|(change, ..)| change.operation_id.clone())
            .collect(),
        profile: main.profile,
        snapshot_id: main.snapshot_id.clone(),
        grant_ids: main.grant_ids.clone(),
        checks,
        violations,
        scan: report,
        failures,
        undone: false,
    })
}

/// The agents a change was about. Older receipts, and ones that found nothing to
/// change, may not say; then it is all of them.
fn targets(change: &AppliedReceipt) -> BTreeSet<AgentId> {
    let named = match (&change.target_agents, &change.grant_ids) {
        (Some(agents), _) => agents.clone(),
        (None, Some(_)) => change.agents.clone(),
        (None, None) => Vec::new(),
    };
    if named.is_empty() {
        adapters().iter().map(|adapter| adapter.agent()).collect()
    } else {
        named.into_iter().collect()
    }
}

/// The change `undo` would take back: the one named, or else the latest one still
/// in force. An error if there is none.
pub fn undo_target(store: &Store, snapshot_id: Option<&str>) -> Result<Snapshot> {
    let in_force = store.unrestored_snapshots()?;
    match snapshot_id {
        Some(id) => {
            let snapshot = store.load_snapshot(id)?;
            if !in_force.iter().any(|known| known.id == snapshot.id) {
                return Err(Error::not_found("that change was already undone"));
            }
            Ok(snapshot)
        }
        None => in_force.into_iter().next().ok_or_else(|| {
            if matches!(store.latest_snapshot(), Ok(Some(_))) {
                Error::not_found("nothing left to undo: every change was already undone")
            } else {
                Error::not_found("nothing to undo: allowctl has not changed any settings")
            }
        }),
    }
}

/// Takes back one change. Later ones stay in force: if they would not hold
/// without it, nothing is changed. With `force` its files go back exactly as they
/// were, whatever happened to them since.
pub fn restore(
    ctx: &DiscoveryContext,
    store: &Store,
    snapshot_id: Option<&str>,
    force: bool,
) -> Result<RestoreOutcome> {
    let _lock = store.lock()?;
    let snapshot = undo_target(store, snapshot_id)?;
    let later: Vec<Snapshot> = store
        .unrestored_snapshots()?
        .into_iter()
        .filter(|other| other.id > snapshot.id)
        .filter(|other| {
            other
                .files
                .iter()
                .any(|file| snapshot.files.iter().any(|own| own.path == file.path))
        })
        .collect();
    let later_names = later
        .iter()
        .map(|other| store.change_name(other))
        .collect::<Result<Vec<_>>>()?;
    let blocked = |path: &Path| {
        Error::conflict(
            path,
            format!(
                "nothing was changed. A later change ({}) is still in place, and undoing this one would loosen it. Undo that one first: allowctl undo",
                later_names.first().map_or("unknown", String::as_str)
            ),
        )
    };
    // How the later changes hold before this, to compare with after.
    let later_receipts: Vec<AppliedReceipt> = store
        .changes_in_force()?
        .into_iter()
        .filter(|change| later.iter().any(|other| other.id == change.snapshot_id))
        .collect();
    let failing_before = if later.is_empty() || force {
        BTreeSet::new()
    } else if later_receipts.len() < later.len() {
        // One that stopped before its receipt: nothing says what it needs.
        return Err(blocked(&snapshot.files[0].path));
    } else {
        failing(&assess(ctx, scan(ctx, None)?, &later_receipts, None)?)
    };

    let own_writes = own_writes(store, &snapshot)?;
    let known_writes = known_writes(store)?;
    let mut conflicts = Vec::new();
    let mut merges: BTreeMap<PathBuf, merge::Merged> = BTreeMap::new();
    let mut edited = Vec::new();
    for file in &snapshot.files {
        let current = fsutil::read_optional_string(&file.path)?;
        let current_hash = current
            .as_ref()
            .map(|content| fsutil::sha256_hex(content.as_bytes()));
        if current_hash == file.sha256 {
            continue;
        }
        if fsutil::is_symlink(&file.path) {
            return Err(Error::unsafe_path(
                &file.path,
                "refusing to restore through a symbolic link",
            ));
        }
        let untouched = current_hash
            .as_ref()
            .is_some_and(|hash| own_writes.contains(&(file.path.clone(), hash.clone())));
        if force || untouched {
            continue;
        }
        let under_later = later
            .iter()
            .any(|other| other.files.iter().any(|item| item.path == file.path));
        match keep_edits(store, &snapshot, file, current.as_deref())? {
            Some(merged) => {
                if current_hash.is_some_and(|hash| !known_writes.contains(&hash)) {
                    edited.push(file.path.clone());
                }
                merges.insert(file.path.clone(), merged);
            }
            None if under_later => return Err(blocked(&file.path)),
            None => conflicts.push(file.path.clone()),
        }
    }

    if let Some(gone) = conflicts.iter().find(|path| !path.exists()) {
        return Err(Error::conflict(
            gone,
            "nothing was changed. This file was deleted since. To bring back the copy from before the change: allowctl undo --force",
        ));
    }
    if !conflicts.is_empty() {
        return Err(Error::conflict(
            &conflicts[0],
            format!(
                "nothing was changed. {} was edited since, and allowctl can't tell those edits from its own. To put the old copy back and lose them: allowctl undo --force",
                conflicts
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(" and ")
            ),
        ));
    }

    // Integrity-check every stored file before writing any of them, so a damaged
    // snapshot cannot leave configuration half restored.
    let mut contents = Vec::new();
    for file in &snapshot.files {
        contents.push(if let Some(merged) = merges.get(&file.path) {
            merged.text.clone().map(String::into_bytes)
        } else if file.existed {
            Some(store.snapshot_file_bytes(&snapshot, file)?)
        } else {
            None
        });
    }

    let mut pre_restore = Vec::new();
    for file in &snapshot.files {
        let current = fsutil::read_optional_string(&file.path)?;
        pre_restore.push((file.path.clone(), current));
    }

    let mut attempted = Vec::new();
    for (file, bytes) in snapshot.files.iter().zip(&contents) {
        if fsutil::is_symlink(&file.path) {
            let rollback = rollback_restore(&pre_restore, &attempted);
            return Err(Error::unsafe_path(
                &file.path,
                format!(
                    "refusing to restore through a symbolic link; rollback {}",
                    if rollback.is_ok() {
                        "succeeded"
                    } else {
                        "failed"
                    }
                ),
            ));
        }
        attempted.push(file.path.clone());
        let result = match bytes {
            Some(bytes) => fsutil::atomic_write(&file.path, bytes, file.mode),
            None => fsutil::remove_regular_file(&file.path),
        };
        if let Err(error) = result {
            let rollback = rollback_restore(&pre_restore, &attempted);
            return Err(Error::io(
                &file.path,
                std::io::Error::other(format!(
                    "restore failed: {error}; rollback {}",
                    if rollback.is_ok() {
                        "succeeded"
                    } else {
                        "failed"
                    }
                )),
            ));
        }
    }

    if !later_receipts.is_empty() && !force {
        let holds = scan(ctx, None)
            .and_then(|report| assess(ctx, report, &later_receipts, None))
            .map(|report| failing(&report).is_subset(&failing_before));
        if !matches!(holds, Ok(true)) {
            rollback_restore(&pre_restore, &attempted)?;
            holds?;
            return Err(blocked(&snapshot.files[0].path));
        }
    }

    let mut files = Vec::new();
    for (file, bytes) in snapshot.files.iter().zip(&contents) {
        let before = pre_restore
            .iter()
            .find(|(path, _)| path == &file.path)
            .and_then(|(_, content)| content.clone());
        files.push(AppliedFile {
            path: file.path.clone(),
            existed_before: before.is_some(),
            before_hash: before
                .as_ref()
                .map(|content| fsutil::sha256_hex(content.as_bytes())),
            after_hash: bytes
                .as_ref()
                .map_or_else(|| "removed".to_string(), |bytes| fsutil::sha256_hex(bytes)),
        });
    }

    let restore = RestoreReceipt {
        schema_version: SCHEMA_VERSION,
        id: new_id("restore"),
        created_at: now_rfc3339(),
        source_operation_id: snapshot.operation_id.clone(),
        snapshot_id: snapshot.id.clone(),
        files,
        forced: force,
        only: !force || later.is_empty(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
    };
    store.save_restore(&restore)?;

    store.audit(&audit_event(
        "restore",
        Some(snapshot.operation_id.clone()),
        Some(snapshot.profile),
        Some(snapshot.id.clone()),
        snapshot.agents.clone(),
        snapshot
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect(),
        true,
        format!(
            "restored snapshot {}{}",
            snapshot.id,
            if force { " (forced)" } else { "" }
        ),
    ))?;

    let remaining = store.latest_unrestored_snapshot()?;
    store.forget_undone()?;
    Ok(RestoreOutcome {
        overwritten: if force { later_names } else { Vec::new() },
        undone_name: store.change_name(&snapshot)?,
        remaining_name: remaining
            .as_ref()
            .map(|earlier| store.change_name(earlier))
            .transpose()?,
        receipt: restore,
        snapshot,
        kept: merges
            .values()
            .flat_map(|merged| &merged.kept)
            .map(|name| allowctl_core::redact::path(name))
            .collect(),
        merged: edited,
        remaining,
    })
}

/// What does not hold, in words, to compare one report with another.
fn failing(report: &VerifyReport) -> BTreeSet<String> {
    report
        .checks
        .iter()
        .filter(|check| !check.passed)
        .map(|check| check.description.clone())
        .chain(
            report
                .violations
                .iter()
                .map(|violation| violation.description.clone()),
        )
        .collect()
}

/// `file` without what `snapshot`'s change did to it, and with everything that
/// happened to it since. `None` if they can't be told apart.
fn keep_edits(
    store: &Store,
    snapshot: &Snapshot,
    file: &SnapshotFile,
    current: Option<&str>,
) -> Result<Option<merge::Merged>> {
    let before = if file.existed {
        match String::from_utf8(store.snapshot_file_bytes(snapshot, file)?) {
            Ok(text) => Some(text),
            Err(_) => return Ok(None),
        }
    } else {
        None
    };
    let (Some(after), Some(current)) = (store.snapshot_after(snapshot, file)?, current) else {
        return Ok(None);
    };
    Ok(merge::take_back(
        &file.path,
        before.as_deref(),
        &after,
        current,
    ))
}

/// What the operation that took `snapshot` wrote to each file, as hashes. One
/// that stopped before it saved a receipt is known by what its snapshot says it
/// was about to write.
fn own_writes(store: &Store, snapshot: &Snapshot) -> Result<BTreeSet<(PathBuf, String)>> {
    let applied = store
        .receipts()?
        .into_iter()
        .filter(|receipt| receipt.snapshot_id == snapshot.id)
        .flat_map(|receipt| receipt.files)
        .map(|file| (file.path, file.after_hash));
    let planned = snapshot
        .files
        .iter()
        .filter_map(|file| Some((file.path.clone(), file.planned_hash.clone()?)));
    Ok(applied.chain(planned).collect())
}

/// Every content allowctl ever wrote, as hashes. Anything else is an edit.
fn known_writes(store: &Store) -> Result<BTreeSet<String>> {
    let applied = store.receipts()?.into_iter().flat_map(|item| item.files);
    let restored = store.restores()?.into_iter().flat_map(|item| item.files);
    let planned = store.snapshots()?.into_iter().flat_map(|item| item.files);
    Ok(applied
        .chain(restored)
        .map(|file| file.after_hash)
        .chain(planned.filter_map(|file| file.planned_hash))
        .collect())
}

pub fn evaluate_check(check: &Check) -> CheckResult {
    let description = check.describe();
    match evaluate_check_inner(check) {
        Ok(detail) => CheckResult {
            description,
            passed: true,
            detail,
            agents: Vec::new(),
        },
        Err(detail) => CheckResult {
            description,
            passed: false,
            detail,
            agents: Vec::new(),
        },
    }
}

fn evaluate_check_inner(check: &Check) -> std::result::Result<String, String> {
    match check {
        Check::JsonValueEquals {
            path,
            pointer,
            expected,
        } => {
            let value = read_json(path)?;
            match value.pointer(pointer) {
                Some(actual) if actual == expected => Ok(format!("found {actual}")),
                Some(actual) => Err(format!(
                    "expected {expected}, found {}",
                    allowctl_core::redact::text(
                        &actual
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| actual.to_string())
                    )
                )),
                None => Err(format!("missing JSON pointer {pointer}")),
            }
        }
        Check::JsonArrayExcludes {
            path,
            pointer,
            needle,
        } => {
            let value = read_json(path)?;
            let Some(actual) = value.pointer(pointer) else {
                return Ok("rule array is absent".to_string());
            };
            let array = actual
                .as_array()
                .ok_or_else(|| format!("{pointer} is not an array"))?;
            if array
                .iter()
                .any(|item| item.as_str().is_some_and(|item| needle.matches(item)))
            {
                Err(format!("{} is still present", needle.label))
            } else {
                Ok(format!("{} is absent", needle.label))
            }
        }
        Check::JsonArrayContains {
            path,
            pointer,
            needle,
        } => {
            let value = read_json(path)?;
            let Some(actual) = value.pointer(pointer) else {
                return Err(format!("missing JSON pointer {pointer}"));
            };
            let array = actual
                .as_array()
                .ok_or_else(|| format!("{pointer} is not an array"))?;
            if array
                .iter()
                .any(|item| item.as_str().is_some_and(|item| needle.matches(item)))
            {
                Ok(format!("{} is present", needle.label))
            } else {
                Err(format!("{} is missing", needle.label))
            }
        }
        Check::TomlValueEquals {
            path,
            key,
            expected,
        } => {
            let value = read_toml(path)?;
            let segments: Vec<&str> = key.split('.').collect();
            let actual =
                toml_path(&value, &segments).ok_or_else(|| format!("missing TOML key {key}"))?;
            compare_toml(actual, expected)
        }
        Check::TomlPathEquals {
            path,
            segments,
            expected,
        } => {
            let value = read_toml(path)?;
            let actual = toml_path(&value, segments)
                .ok_or_else(|| format!("missing TOML key {}", segments.join(".")))?;
            compare_toml(actual, expected)
        }
        Check::TomlArrayExcludes {
            path,
            segments,
            needle,
        } => {
            let value = read_toml(path)?;
            let Some(actual) = toml_path(&value, segments) else {
                return Ok("array is absent".to_string());
            };
            let array = actual
                .as_array()
                .ok_or_else(|| format!("{} is not an array", segments.join(".")))?;
            if array
                .iter()
                .any(|item| item.as_str().is_some_and(|item| needle.matches(item)))
            {
                Err(format!("{} is still present", needle.label))
            } else {
                Ok(format!("{} is absent", needle.label))
            }
        }
        Check::CodexFoldersNotTrusted { path, folders } => {
            let value = read_toml(path)?;
            let trusted: Vec<&String> = value
                .get("projects")
                .and_then(toml::Value::as_table)
                .into_iter()
                .flatten()
                .filter(|(_, entry)| {
                    entry.get("trust_level").and_then(toml::Value::as_str) == Some("trusted")
                })
                .map(|(name, _)| name)
                .collect();
            let back = folders
                .iter()
                .filter(|folder| trusted.iter().any(|name| folder.matches(name)))
                .count();
            if back == 0 {
                Ok("none is trusted".to_string())
            } else {
                Err(format!("{back} trusted again"))
            }
        }
        Check::OpencodePolicyDenies {
            path,
            action,
            resource,
        } => {
            let text = fsutil::read_to_string(path).map_err(|error| error.to_string())?;
            if allowctl_adapters::opencode::policy_denies(&text, action, resource)? {
                Ok("the deny is in effect".to_string())
            } else {
                Err("the deny is missing, or a later entry lifts it".to_string())
            }
        }
        Check::TomlRuleContains {
            path,
            array_key,
            decision,
            tool,
            mcp_name,
            command_prefix,
            priority,
        } => {
            let value = read_toml(path)?;
            let rules = value
                .get(array_key)
                .and_then(toml::Value::as_array)
                .ok_or_else(|| format!("missing TOML array {array_key}"))?;
            let found = rules.iter().any(|rule| {
                let Some(table) = rule.as_table() else {
                    return false;
                };
                if [
                    "argsPattern",
                    "modes",
                    "interactive",
                    "toolAnnotations",
                    "subagent",
                    "commandRegex",
                ]
                .iter()
                .any(|key| table.contains_key(*key))
                {
                    return false;
                }
                if table.get("decision").and_then(toml::Value::as_str) != Some(decision) {
                    return false;
                }
                if let Some(tool) = tool {
                    let matches_tool = match table.get("toolName") {
                        Some(toml::Value::String(value)) => tool.matches(value),
                        Some(toml::Value::Array(values)) => values
                            .iter()
                            .any(|value| value.as_str().is_some_and(|value| tool.matches(value))),
                        _ => false,
                    };
                    if !matches_tool {
                        return false;
                    }
                }
                if let Some(mcp) = mcp_name {
                    if !table
                        .get("mcpName")
                        .and_then(toml::Value::as_str)
                        .is_some_and(|value| mcp.matches(value))
                    {
                        return false;
                    }
                }
                if let Some(prefix) = command_prefix {
                    if !table
                        .get("commandPrefix")
                        .and_then(toml::Value::as_str)
                        .is_some_and(|value| prefix.matches(value))
                    {
                        return false;
                    }
                }
                if let Some(priority) = priority {
                    if table.get("priority").and_then(toml::Value::as_integer) != Some(*priority) {
                        return false;
                    }
                }
                true
            });
            if found {
                Ok("matching rule is present".to_string())
            } else {
                Err("matching rule is missing".to_string())
            }
        }
    }
}

fn opencode_violations(scan: &AgentScan, profile: Profile, violations: &mut Vec<PolicyViolation>) {
    for rule in scan.grants() {
        let dangerous = rule.pool == "mcp_server"
            || is_shell_tool(&rule.tool)
            || is_write_tool(&rule.tool)
            || is_delegation_tool(&rule.tool)
            || (profile == Profile::Off && is_network_tool(&rule.tool));
        // A tool allowctl does not know, such as one from a plugin or an MCP server.
        let unknown = rule.risk.level == RiskLevel::Unknown && rule.effect == Effect::Allow;
        if dangerous || unknown {
            violations.push(
                PolicyViolation::new(
                    AgentId::OpenCode,
                    rule.risk.level.max(RiskLevel::High),
                    format!(
                        "{} permission remains: {} [{}] ({})",
                        rule.effect, rule.display, rule.id, rule.scope
                    ),
                    Some(rule.source_path.clone()),
                )
                .controllable(rule.controllable && !unknown),
            );
        }
    }
}

fn read_json(path: &Path) -> std::result::Result<serde_json::Value, String> {
    let content = fsutil::read_to_string(path).map_err(|error| error.to_string())?;
    serde_json::from_str(&content).map_err(|error| error.to_string())
}

fn read_toml(path: &Path) -> std::result::Result<toml::Value, String> {
    let content = fsutil::read_to_string(path).map_err(|error| error.to_string())?;
    toml::from_str(&content).map_err(|error| error.to_string())
}

fn toml_path<'a>(value: &'a toml::Value, segments: &[impl AsRef<str>]) -> Option<&'a toml::Value> {
    let mut current = value;
    for segment in segments {
        current = current.get(segment.as_ref())?;
    }
    Some(current)
}

fn compare_toml(value: &toml::Value, expected: &str) -> std::result::Result<String, String> {
    let actual = match value {
        toml::Value::String(value) => value.clone(),
        toml::Value::Boolean(value) => value.to_string(),
        toml::Value::Integer(value) => value.to_string(),
        toml::Value::Float(value) => value.to_string(),
        other => other.to_string(),
    };
    if actual == expected {
        Ok(format!("found {actual}"))
    } else {
        Err(format!(
            "expected {expected}, found {}",
            allowctl_core::redact::text(&actual)
        ))
    }
}

pub fn policy_violations(report: &ScanReport, profile: Profile) -> Vec<PolicyViolation> {
    let mut violations = Vec::new();
    for scan in report.agents.iter().filter(|agent| agent.installed) {
        match scan.agent {
            AgentId::ClaudeCode => claude_violations(scan, profile, &mut violations),
            AgentId::Codex => codex_violations(scan, profile, &mut violations),
            AgentId::GeminiCli => gemini_violations(scan, profile, &mut violations),
            AgentId::OpenCode => opencode_violations(scan, profile, &mut violations),
        }
        // Hooks, plugins, and unmodeled permission profiles act outside the files
        // allowctl edits, so a profile cannot be reported as fully in effect.
        for unknown in scan
            .coverage
            .unknown_access
            .iter()
            .filter(|unknown| unknown.bypasses_policy)
        {
            violations.push(
                PolicyViolation::new(
                    scan.agent,
                    unknown.severity,
                    format!("{} can act outside the applied policy", unknown.description),
                    unknown.source.clone(),
                )
                .controllable(false),
            );
        }
    }
    violations.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.agent.cmp(&b.agent))
            .then_with(|| a.description.cmp(&b.description))
    });
    violations
}

fn grant_violations(report: &ScanReport, grant_ids: &[String]) -> Vec<PolicyViolation> {
    let mut violations = Vec::new();
    for rule in report
        .grants()
        .filter(|rule| grant_ids.iter().any(|id| id == &rule.id))
    {
        violations.push(
            PolicyViolation::new(
                rule.agent,
                rule.risk.level.max(RiskLevel::High),
                format!(
                    "selected grant remains enabled: {} [{}] ({})",
                    rule.display, rule.id, rule.scope
                ),
                Some(rule.source_path.clone()),
            )
            .controllable(rule.controllable),
        );
    }
    violations
}

fn claude_violations(scan: &AgentScan, profile: Profile, violations: &mut Vec<PolicyViolation>) {
    if let Some(mode) = scan.settings.get("defaultMode") {
        if !matches!(mode.as_str(), "default" | "plan" | "dontAsk") {
            violations.push(
                PolicyViolation::new(
                    AgentId::ClaudeCode,
                    if mode == "bypassPermissions" {
                        RiskLevel::Critical
                    } else {
                        RiskLevel::High
                    },
                    format!("permission mode remains '{mode}'"),
                    scan.setting_sources.get("defaultMode").cloned(),
                )
                .controllable(setting_is_controllable(scan, "defaultMode")),
            );
        }
    }

    for rule in scan.permissions.iter() {
        if !rule.effective || !matches!(rule.effect, Effect::Allow | Effect::Ask) {
            continue;
        }
        let dangerous = if rule.pool == "mcp_server" {
            rule.risk.level.is_at_least(RiskLevel::High)
        } else if rule.pool == "additional_directories" {
            profile == Profile::Off
        } else {
            rule.risk.level == RiskLevel::Critical
                || is_shell_tool(&rule.tool)
                || is_write_tool(&rule.tool)
                || is_delegation_tool(&rule.tool)
                || rule.pool == "mcp"
                || is_mcp_tool(&rule.tool)
                || (profile == Profile::Off && is_network_tool(&rule.tool))
        };
        if !dangerous {
            // A tool allowctl does not know may run commands or write files, so
            // allowing it cannot count as restricted.
            if rule.risk.level == RiskLevel::Unknown && rule.effect == Effect::Allow {
                violations.push(
                    PolicyViolation::new(
                        AgentId::ClaudeCode,
                        RiskLevel::High,
                        format!(
                            "allow rule for a tool allowctl does not recognize: {} [{}] ({})",
                            rule.display, rule.id, rule.scope
                        ),
                        Some(rule.source_path.clone()),
                    )
                    .controllable(false),
                );
            }
            continue;
        }
        violations.push(
            PolicyViolation::new(
                AgentId::ClaudeCode,
                rule.risk.level.max(RiskLevel::High),
                format!(
                    "{} permission remains: {} [{}] ({})",
                    rule.effect, rule.display, rule.id, rule.scope
                ),
                Some(rule.source_path.clone()),
            )
            .controllable(rule.controllable),
        );
    }
}

fn setting_is_controllable(scan: &AgentScan, key: &str) -> bool {
    scan.setting_sources
        .get(key)
        .and_then(|path| scan.sources.iter().find(|source| &source.path == path))
        .map(|source| source.mutable)
        .unwrap_or(true)
}

fn codex_violations(scan: &AgentScan, profile: Profile, violations: &mut Vec<PolicyViolation>) {
    let approval = scan.settings.get("approval_policy").map(String::as_str);
    if approval != Some("on-request") {
        violations.push(
            PolicyViolation::new(
                AgentId::Codex,
                RiskLevel::High,
                format!(
                    "approval_policy is {} instead of on-request",
                    approval.unwrap_or("unset")
                ),
                scan.setting_sources.get("approval_policy").cloned(),
            )
            .controllable(setting_is_controllable(scan, "approval_policy")),
        );
    }
    if let Some(reviewer) = scan
        .settings
        .get("approvals_reviewer")
        .filter(|reviewer| *reviewer != "user")
    {
        violations.push(
            PolicyViolation::new(
                AgentId::Codex,
                RiskLevel::High,
                format!(
                    "approvals_reviewer is {} instead of user",
                    allowctl_core::redact::text(reviewer)
                ),
                scan.setting_sources.get("approvals_reviewer").cloned(),
            )
            .controllable(setting_is_controllable(scan, "approvals_reviewer")),
        );
    }
    let sandbox = scan.settings.get("sandbox_mode").map(String::as_str);
    if sandbox != Some("read-only") {
        violations.push(
            PolicyViolation::new(
                AgentId::Codex,
                RiskLevel::High,
                match scan.settings.get("default_permissions") {
                    Some(name) => format!(
                        "default_permissions = {} overrides sandbox_mode; effective sandbox is {} instead of read-only",
                        allowctl_core::redact::text(name),
                        allowctl_core::redact::text(sandbox.unwrap_or("unset"))
                    ),
                    None => format!(
                        "sandbox_mode is {} instead of read-only",
                        sandbox.unwrap_or("unset")
                    ),
                },
                scan.setting_sources.get("sandbox_mode").cloned(),
            )
            .controllable(setting_is_controllable(scan, "sandbox_mode")),
        );
    }
    let network = scan.settings.get("network_access").map(String::as_str);
    if network != Some("false") {
        violations.push(
            PolicyViolation::new(
                AgentId::Codex,
                RiskLevel::High,
                format!(
                    "sandbox_workspace_write.network_access is {} instead of false",
                    network.unwrap_or("unset")
                ),
                scan.setting_sources.get("network_access").cloned(),
            )
            .controllable(setting_is_controllable(scan, "network_access")),
        );
    }

    if profile == Profile::Off {
        if let Some(mode) = scan
            .settings
            .get("web_search")
            .filter(|mode| matches!(mode.as_str(), "live" | "indexed"))
        {
            violations.push(
                PolicyViolation::new(
                    AgentId::Codex,
                    RiskLevel::High,
                    format!("web_search is {mode}; external search is not restricted by allowctl"),
                    scan.setting_sources.get("web_search").cloned(),
                )
                .controllable(false),
            );
        }
    }

    // Profiles are inactive by default but restore their access with --profile.
    for rule in scan
        .permissions
        .iter()
        .filter(|rule| rule.pool == "profile_override")
    {
        violations.push(
            PolicyViolation::new(
                AgentId::Codex,
                rule.risk.level.max(RiskLevel::High),
                format!(
                    "{} applies when launched with --profile [{}]",
                    rule.display, rule.id
                ),
                Some(rule.source_path.clone()),
            )
            .controllable(false),
        );
    }

    for rule in scan.permissions.iter() {
        if !rule.effective || !rule.is_grant() {
            continue;
        }
        let (dangerous, controllable) = match rule.pool.as_str() {
            "mcp_server" | "writable_root" => (true, rule.controllable),
            "trust_level" => (profile == Profile::Off, rule.controllable),
            // Profiles do not manage plugins or execution-policy rules, but both
            // can add tools or pre-approve commands, so they remain residual.
            "plugin" | "exec_policy_rules" => (true, false),
            _ => (false, false),
        };
        if dangerous {
            violations.push(
                PolicyViolation::new(
                    AgentId::Codex,
                    rule.risk.level.max(RiskLevel::High),
                    format!("{} remains enabled [{}]", rule.display, rule.id),
                    Some(rule.source_path.clone()),
                )
                .controllable(controllable),
            );
        }
    }
}

fn gemini_violations(scan: &AgentScan, profile: Profile, violations: &mut Vec<PolicyViolation>) {
    if let Some(mode) = scan.settings.get("defaultApprovalMode") {
        let severity = match mode.as_str() {
            "yolo" => Some(RiskLevel::Critical),
            "auto_edit" => Some(RiskLevel::High),
            "default" | "plan" => None,
            _ => Some(RiskLevel::Medium),
        };
        if let Some(severity) = severity {
            violations.push(
                PolicyViolation::new(
                    AgentId::GeminiCli,
                    severity,
                    format!("defaultApprovalMode remains '{mode}'"),
                    scan.setting_sources.get("defaultApprovalMode").cloned(),
                )
                .controllable(setting_is_controllable(scan, "defaultApprovalMode")),
            );
        }
    }
    if scan.settings.get("folderTrust").map(String::as_str) == Some("false") {
        violations.push(
            PolicyViolation::new(
                AgentId::GeminiCli,
                RiskLevel::High,
                "folder trust is disabled; Gemini can load project settings and MCP servers without a prompt",
                scan.setting_sources.get("folderTrust").cloned(),
            )
            .controllable(setting_is_controllable(scan, "folderTrust")),
        );
    }
    if scan
        .settings
        .get("enablePermanentToolApproval")
        .map(String::as_str)
        == Some("true")
    {
        violations.push(
            PolicyViolation::new(
                AgentId::GeminiCli,
                RiskLevel::High,
                "permanent tool approval remains enabled",
                scan.setting_sources
                    .get("enablePermanentToolApproval")
                    .cloned(),
            )
            .controllable(setting_is_controllable(scan, "enablePermanentToolApproval")),
        );
    }
    if scan
        .settings
        .get("autoAddToPolicyByDefault")
        .map(String::as_str)
        == Some("true")
    {
        violations.push(
            PolicyViolation::new(
                AgentId::GeminiCli,
                RiskLevel::Medium,
                "approvals can still be added to policy automatically",
                scan.setting_sources
                    .get("autoAddToPolicyByDefault")
                    .cloned(),
            )
            .controllable(setting_is_controllable(scan, "autoAddToPolicyByDefault")),
        );
    }

    for rule in scan.permissions.iter() {
        if !rule.effective || !rule.is_grant() {
            continue;
        }
        let dangerous = if rule.pool == "mcp_server" {
            true
        } else {
            rule.risk.level == RiskLevel::Critical
                || is_shell_tool(&rule.tool)
                || is_write_tool(&rule.tool)
                || is_delegation_tool(&rule.tool)
                || rule.pool == "mcp"
                || is_mcp_tool(&rule.tool)
                || (profile == Profile::Off && is_network_tool(&rule.tool))
        };
        if !dangerous {
            continue;
        }
        violations.push(
            PolicyViolation::new(
                AgentId::GeminiCli,
                rule.risk.level.max(RiskLevel::High),
                format!(
                    "{} permission remains: {} [{}] ({})",
                    rule.effect, rule.display, rule.id, rule.scope
                ),
                Some(rule.source_path.clone()),
            )
            .controllable(rule.controllable),
        );
    }
}

/// Each edit is computed from a file's original bytes, so a second edit to the
/// same file would silently replace the first. Paths are compared by file
/// identity because one file can be reached by two spellings, for example
/// `/var` and `/private/var` on macOS.
fn ensure_distinct_targets(actions: &[allowctl_core::models::FileAction]) -> Result<()> {
    for (index, action) in actions.iter().enumerate() {
        if let Some(earlier) = actions[..index]
            .iter()
            .find(|earlier| fsutil::same_file(&earlier.path, &action.path))
        {
            return Err(Error::policy(format!(
                "refusing to apply two edits to one file: {} and {}",
                earlier.path.display(),
                action.path.display()
            )));
        }
    }
    Ok(())
}

fn validate_action_path(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::unsafe_path(
            path,
            "configuration path must be absolute",
        ));
    }
    if path
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(Error::unsafe_path(
            path,
            "configuration path must not contain '..'",
        ));
    }
    fsutil::ensure_mutable_target(path)
}

fn rollback_actions(
    actions: &[allowctl_core::models::FileAction],
    attempted: &[PathBuf],
) -> Result<()> {
    let mut first_error = None;
    for path in attempted {
        let Some(action) = actions.iter().find(|action| &action.path == path) else {
            continue;
        };
        let result = match &action.before {
            Some(before) => fsutil::atomic_write(path, before.as_bytes(), None),
            None => fsutil::remove_regular_file(path),
        };
        if let Err(error) = result {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn rollback_restore(
    pre_restore: &[(PathBuf, Option<String>)],
    attempted: &[PathBuf],
) -> Result<()> {
    let mut first_error = None;
    for path in attempted {
        let Some((_, before)) = pre_restore.iter().find(|(candidate, _)| candidate == path) else {
            continue;
        };
        let result = match before {
            Some(before) => fsutil::atomic_write(path, before.as_bytes(), None),
            None => fsutil::remove_regular_file(path),
        };
        if let Err(error) = result {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

pub fn unknown_access_for(report: &ScanReport) -> Vec<UnknownAccess> {
    report
        .agents
        .iter()
        .flat_map(|agent| agent.coverage.unknown_access.clone())
        .collect()
}
