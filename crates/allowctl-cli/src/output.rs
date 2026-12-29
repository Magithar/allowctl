use allowctl_core::models::{
    AgentScan, Effect, PermissionRule, RiskLevel, ScanDiff, ScanReport, SourceFormat,
};
use allowctl_core::redact;
use allowctl_core::Error;
use allowctl_core::Result;
use allowctl_policy::{PreparedPlan, RestoreOutcome, VerifyReport};
use serde::Serialize;

const MAX_GRANTS: usize = 10;
const MAX_FINDINGS: usize = 5;
const MAX_UNKNOWN: usize = 6;
const MAX_SKIPPED: usize = 10;

pub fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| Error::state(format!("cannot serialize output: {error}")))?;
    println!("{text}");
    Ok(())
}

pub fn print_scan_human(report: &ScanReport) {
    println!(
        "allowctl scan {}  {}",
        short_id(&report.id),
        report.created_at
    );
    println!("Project: {}", safe(&report.cwd.display().to_string()));

    let installed: Vec<&AgentScan> = report.installed_agents().collect();
    if installed.is_empty() {
        println!("\nNo supported agent configuration was found.");
        print_unsupported(report);
        return;
    }

    for scan in installed {
        println!("\n{}", scan.agent.display_name());
        let existing: Vec<String> = scan
            .sources
            .iter()
            .filter(|source| source.exists)
            .map(|source| safe(&source.label()))
            .collect();
        if !existing.is_empty() {
            println!("  config: {}", existing.join(", "));
        }
        if !scan.settings.is_empty() {
            let settings = scan
                .settings
                .iter()
                .map(|(key, value)| format!("{key}={}", safe(value)))
                .collect::<Vec<_>>()
                .join(", ");
            println!("  settings: {settings}");
        }

        let grants: Vec<&PermissionRule> = scan.grants().collect();
        let counts = risk_counts(grants.iter().copied());
        println!("  grants: {} ({})", grants.len(), format_counts(&counts));

        let mut sorted = grants.clone();
        sorted.sort_by(|a, b| {
            b.risk
                .level
                .rank()
                .cmp(&a.risk.level.rank())
                .then_with(|| a.display.cmp(&b.display))
        });
        for rule in sorted.iter().take(MAX_GRANTS) {
            println!(
                "    {:<8} {:<5} {} [{}] {} ({})",
                rule.risk.level.label(),
                rule.effect.as_str(),
                safe(&rule.display),
                rule.risk.category.label(),
                safe(&rule.source_path.display().to_string()),
                rule.scope
            );
            if !rule.effective {
                println!(
                    "             shadowed by deny rule {}",
                    safe(rule.shadowed_by.as_deref().unwrap_or("unknown"))
                );
            }
        }
        if sorted.len() > MAX_GRANTS {
            println!(
                "    ... {} more grant(s); use --json for the full list",
                sorted.len() - MAX_GRANTS
            );
        }

        let mut findings: Vec<_> = scan.findings.iter().collect();
        findings.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| a.title.cmp(&b.title))
        });
        for finding in findings.iter().take(MAX_FINDINGS) {
            // Some titles already open with the severity.
            let label = finding.severity.label();
            let title = finding.title.strip_prefix(label).unwrap_or(&finding.title);
            println!("    finding {label:<8} {}", safe(title.trim_start()));
        }
        if findings.len() > MAX_FINDINGS {
            println!("    ... {} more finding(s)", findings.len() - MAX_FINDINGS);
        }

        println!(
            "  coverage: discovery {}, enforcement {}",
            scan.coverage.discovery, scan.coverage.enforcement
        );
        for unknown in scan.coverage.unknown_access.iter().take(MAX_UNKNOWN) {
            println!(
                "    unknown  {:<8} {}",
                unknown.severity.label(),
                safe(&unknown.description)
            );
        }
        if scan.coverage.unknown_access.len() > MAX_UNKNOWN {
            println!(
                "    ... {} more unknown access path(s)",
                scan.coverage.unknown_access.len() - MAX_UNKNOWN
            );
        }
        for warning in &scan.warnings {
            println!("  warning: {}", safe(warning));
        }
    }

    print_unsupported(report);

    let counts = risk_counts(report.grants());
    println!(
        "\nSummary: {} installed agent(s), {} grant(s) — {}",
        report.installed_agents().count(),
        report.grants().count(),
        format_counts(&counts)
    );
    if !report.unsupported_agents.is_empty() {
        println!(
            "         {} unsupported agent(s) found; their permissions were not checked",
            report.unsupported_agents.len()
        );
    }
    println!("Next: allowctl revoke, allowctl readonly --dry-run");
}

pub fn print_mcp_human(report: &ScanReport) {
    let entries = mcp_entries(report);
    if entries.is_empty() {
        println!("No MCP servers were found.");
        return;
    }

    println!("MCP servers");
    for (rule, status) in &entries {
        let name = rule.specifier.as_deref().unwrap_or(&rule.display);
        println!(
            "  {:<16} {:<24} {:<8} {:<8} {} [{}]",
            rule.agent.as_str(),
            safe(&redact::text(name)),
            status,
            rule.risk.level.label(),
            safe(&rule.source_path.display().to_string()),
            rule.scope
        );
        println!(
            "    {}  grant {}",
            safe(&rule.risk.reasons.join("; ")),
            rule.id
        );
    }

    let enabled = entries
        .iter()
        .filter(|(_, status)| *status == "enabled")
        .count();
    let disabled = entries
        .iter()
        .filter(|(_, status)| *status == "disabled")
        .count();
    let blocked = entries
        .iter()
        .filter(|(_, status)| *status == "blocked")
        .count();
    println!(
        "\nSummary: {} server(s) — {} enabled, {} disabled, {} blocked",
        entries.len(),
        enabled,
        disabled,
        blocked
    );
}

pub fn mcp_json(report: &ScanReport) -> serde_json::Value {
    let entries = mcp_entries(report);
    let servers = entries
        .iter()
        .map(|(rule, status)| {
            let name = rule.specifier.as_deref().unwrap_or(&rule.display);
            serde_json::json!({
                "agent": rule.agent.as_str(),
                "name": redact::text(name),
                "status": status,
                "risk": rule.risk.level.label().to_ascii_lowercase(),
                "trusted": rule.mcp_server.is_some_and(|state| state.trusted),
                "scope": rule.scope.as_str(),
                "source": rule.source_path,
                "grant_id": rule.id,
                "blocked_by": rule.shadowed_by,
                "detail": rule.risk.reasons.join("; "),
            })
        })
        .collect::<Vec<_>>();
    let count = |status: &str| {
        entries
            .iter()
            .filter(|(_, entry_status)| *entry_status == status)
            .count()
    };
    serde_json::json!({
        "cwd": report.cwd,
        "servers": servers,
        "summary": {
            "total": entries.len(),
            "enabled": count("enabled"),
            "disabled": count("disabled"),
            "blocked": count("blocked"),
        },
    })
}

fn mcp_entries(report: &ScanReport) -> Vec<(&PermissionRule, &'static str)> {
    let mut entries: Vec<(&PermissionRule, &'static str)> = report
        .agents
        .iter()
        .filter(|scan| scan.installed)
        .flat_map(|scan| scan.permissions.iter())
        .filter(|rule| {
            rule.pool == "mcp_server" && matches!(rule.effect, Effect::Allow | Effect::Ask)
        })
        .map(|rule| {
            let enabled = rule.mcp_server.is_none_or(|state| state.enabled);
            let status = if !enabled {
                "disabled"
            } else if !rule.effective {
                "blocked"
            } else {
                "enabled"
            };
            (rule, status)
        })
        .collect();
    entries.sort_by(|(left, _), (right, _)| {
        left.agent
            .as_str()
            .cmp(right.agent.as_str())
            .then_with(|| left.display.cmp(&right.display))
    });
    entries
}

pub fn print_status_human(report: &ScanReport) {
    println!("Allowctl status");
    println!("Project: {}", safe(&report.cwd.display().to_string()));
    println!();
    println!(
        "{:<20} {:<10} {:>7} {:<10} {:<10} {:<10}",
        "AGENT", "INSTALLED", "GRANTS", "MAX RISK", "DISCOVERY", "ENFORCE"
    );
    for scan in &report.agents {
        println!(
            "{:<20} {:<10} {:>7} {:<10} {:<10} {:<10}",
            scan.agent.display_name(),
            if scan.installed { "yes" } else { "no" },
            scan.grants().count(),
            scan.max_risk().label(),
            scan.coverage.discovery.to_string(),
            scan.coverage.enforcement.to_string()
        );
    }
    for agent in &report.unsupported_agents {
        println!(
            "{:<20} {:<10} {:>7} {:<10} {:<10} {:<10}",
            safe(&agent.name),
            "yes",
            "-",
            "unknown",
            "none",
            "none"
        );
    }

    let mut grants: Vec<&PermissionRule> = report.grants().collect();
    grants.sort_by(|a, b| {
        b.risk
            .level
            .rank()
            .cmp(&a.risk.level.rank())
            .then_with(|| a.display.cmp(&b.display))
    });
    if !grants.is_empty() {
        println!("\nHighest-risk grants:");
        for rule in grants.iter().take(5) {
            println!(
                "  {:<8} {} [{}] {}",
                rule.risk.level.label(),
                safe(&rule.display),
                rule.risk.category.label(),
                safe(&rule.source_path.display().to_string())
            );
        }
    }

    let unknowns: usize = report
        .agents
        .iter()
        .map(|scan| scan.coverage.unknown_access.len())
        .sum();
    if unknowns > 0 {
        println!(
            "\n{unknowns} access path(s) are outside allowctl's control (credentials, sessions, hooks, plugins, or MCP tools)."
        );
    }
    if !report.unsupported_agents.is_empty() {
        println!(
            "\n{} agent(s) are not supported by allowctl, so their permissions were not checked: {}.",
            report.unsupported_agents.len(),
            unsupported_names(report)
        );
    }
    println!("\nRecommended next step: allowctl readonly --dry-run");
}

pub fn print_plan_human(prepared: &PreparedPlan, dry_run: bool) {
    println!(
        "Policy: {}{} ({})",
        prepared
            .edit
            .label
            .unwrap_or(prepared.edit.profile.as_str()),
        if prepared.edit.grant_ids.is_some() {
            " (selected grants)"
        } else {
            ""
        },
        if dry_run { "dry run" } else { "plan" }
    );
    println!("Operation: {}", prepared.operation_id);
    println!();

    if prepared.edit.actions.is_empty() {
        println!("No configuration changes are proposed.");
    } else {
        println!("Proposed edits:");
        for action in &prepared.edit.actions {
            println!(
                "  {} ({}, {})",
                safe(&action.path.display().to_string()),
                action.scope,
                format_name(action.format)
            );
            for summary in &action.summary {
                println!("    - {}", safe(summary));
            }
        }
    }

    if !prepared.edit.checks.is_empty() {
        println!("\nVerification checks: {}", prepared.edit.checks.len());
    }
    if !prepared.edit.warnings.is_empty() {
        println!("\nWarnings:");
        for warning in &prepared.edit.warnings {
            println!("  - {}", safe(warning));
        }
    }
    if !prepared.edit.skipped.is_empty() {
        println!("\nOutside allowctl's control:");
        for skipped in prepared.edit.skipped.iter().take(MAX_SKIPPED) {
            println!(
                "  - {}{}",
                safe(&skipped.description),
                skipped
                    .source
                    .as_ref()
                    .map(|path| format!(" ({}):", safe(&path.display().to_string())))
                    .unwrap_or_else(|| ":".to_string())
            );
            println!("    {}", safe(&skipped.reason));
        }
        if prepared.edit.skipped.len() > MAX_SKIPPED {
            println!(
                "  ... {} more path(s); use --json for the full list",
                prepared.edit.skipped.len() - MAX_SKIPPED
            );
        }
    }

    if dry_run && !prepared.edit.actions.is_empty() {
        println!("\nDry run only: no files were changed and no snapshot was created.");
    }
}

pub fn print_verify_human(report: &VerifyReport) {
    println!(
        "Verification — {}{} (operation {})",
        report.profile,
        if report.grant_ids.is_some() {
            " (selected grants)"
        } else {
            ""
        },
        short_id(&report.operation_id)
    );
    if report.operations.len() > 1 {
        println!(
            "Changes in force that were checked: {}",
            report.operations.len()
        );
    }

    let failed_checks: Vec<_> = report.checks.iter().filter(|check| !check.passed).collect();
    println!(
        "Checks: {} passed, {} failed ({} total)",
        report.checks.len() - failed_checks.len(),
        failed_checks.len(),
        report.checks.len()
    );
    for check in &failed_checks {
        println!(
            "  FAIL {}: {}",
            safe(&check.description),
            safe(&check.detail)
        );
    }

    let controllable = report.controllable_violations();
    let residual = report.residual_count();
    if report.violations.is_empty() {
        if report.grant_ids.is_some() {
            println!("Selected grants: none remain. Other access was not checked.");
        } else {
            println!("Remaining access: none detected in modeled configuration.");
        }
    } else {
        println!(
            "Remaining access: {} controllable, {} outside allowctl's control",
            controllable, residual
        );
        for violation in &report.violations {
            println!(
                "  {:<8} [{}] {}{}",
                violation.severity.label(),
                violation.agent.display_name(),
                safe(&violation.description),
                if violation.controllable {
                    String::new()
                } else {
                    "  (outside allowctl's control)".to_string()
                }
            );
            if let Some(source) = &violation.source {
                println!("           {}", safe(&source.display().to_string()));
            }
        }
    }

    println!("\nCoverage:");
    for scan in report.scan.agents.iter().filter(|scan| scan.installed) {
        println!(
            "  {}: discovery {}, enforcement {}, {} unknown access path(s)",
            scan.agent.display_name(),
            scan.coverage.discovery,
            scan.coverage.enforcement,
            scan.coverage.unknown_access.len()
        );
    }

    if !report.scan.unsupported_agents.is_empty() {
        println!(
            "  Not checked (unsupported): {}",
            unsupported_names(&report.scan)
        );
    }

    if report.passed() {
        if report.scan.unsupported_agents.is_empty() {
            println!("\nPASS: applied restrictions are in effect.");
        } else {
            println!(
                "\nPASS: applied restrictions are in effect for the supported agents above. \
                 This says nothing about {}.",
                unsupported_names(&report.scan)
            );
        }
    } else if report.control_failures() == 0 {
        println!(
            "\nINCOMPLETE: applied edits verify, but {residual} access path(s) remain outside allowctl's control."
        );
    } else {
        println!(
            "\nFAIL: {} failed check(s) and {} controllable violation(s); {residual} residual path(s).",
            failed_checks.len(),
            controllable
        );
    }
}

pub fn print_restore_human(outcome: &RestoreOutcome) {
    println!("Restored snapshot {}", outcome.snapshot.id);
    println!(
        "Source operation: {} ({})",
        short_id(&outcome.snapshot.operation_id),
        outcome.undone_name
    );
    println!("Files restored: {}", outcome.receipt.files.len());
    if outcome.receipt.forced {
        println!("Warning: restore was forced; conflicting changes were overwritten.");
    }
    for path in &outcome.merged {
        println!("Kept newer edits in: {}", safe(&path.display().to_string()));
    }
    for name in &outcome.kept {
        println!("Left at its newer value: {}", safe(name));
    }
    for name in &outcome.overwritten {
        println!("Also overwrote a later change: {}", safe(name));
    }
    println!("That change is no longer in effect; the apply receipt is kept for audit.");
    if let Some(earlier) = &outcome.remaining_name {
        println!(
            "Another change ({}) has not been undone. Run allowctl undo again to undo it.",
            earlier
        );
    }
}

pub fn print_diff_human(diff: &ScanDiff) {
    println!(
        "Scan diff {} -> {}",
        short_id(&diff.from),
        short_id(&diff.to)
    );
    if !diff.not_compared.is_empty() {
        let names: Vec<&str> = diff
            .not_compared
            .iter()
            .map(|agent| agent.display_name())
            .collect();
        println!(
            "Not compared, because only one of the two scans covered them: {}.",
            names.join(", ")
        );
    }
    if diff.compared.is_empty() {
        println!("Nothing to compare. Run `allowctl scan --all` before and after a change.");
        return;
    }
    if diff.added.is_empty() && diff.removed.is_empty() && diff.changed_risk.is_empty() {
        println!("No permission changes.");
        return;
    }
    for rule in &diff.added {
        println!(
            "  + {:<8} {} [{}] {}",
            rule.risk.level.label(),
            safe(&rule.display),
            rule.risk.category.label(),
            safe(&rule.source_path.display().to_string())
        );
    }
    for rule in &diff.removed {
        println!(
            "  - {:<8} {} [{}] {}",
            rule.risk.level.label(),
            safe(&rule.display),
            rule.risk.category.label(),
            safe(&rule.source_path.display().to_string())
        );
    }
    for change in &diff.changed_risk {
        println!(
            "  ~ {} {} -> {}",
            safe(&change.display),
            change.before.label(),
            change.after.label()
        );
    }
}

pub fn plan_json(prepared: &PreparedPlan, dry_run: bool) -> serde_json::Value {
    serde_json::json!({
        "operation_id": prepared.operation_id,
        "profile": prepared.edit.profile.as_str(),
        "grant_ids": &prepared.edit.grant_ids,
        "dry_run": dry_run,
        "already_compliant": prepared.edit.already_compliant,
        "agents": prepared.edit.agents.iter().map(|agent| agent.as_str()).collect::<Vec<_>>(),
        "files": prepared.edit.actions.iter().map(|action| serde_json::json!({
            "path": action.path,
            "scope": action.scope.as_str(),
            "format": format_name(action.format),
            "changes": &action.summary,
            "before_hash": action.expected_hash,
            "after_hash": allowctl_core::fsutil::sha256_hex(action.after.as_bytes()),
        })).collect::<Vec<_>>(),
        "checks": prepared.edit.checks.iter().map(|check| check.describe()).collect::<Vec<_>>(),
        "warnings": &prepared.edit.warnings,
        "skipped": prepared.edit.skipped.iter().map(|skipped| serde_json::json!({
            "description": skipped.description,
            "source": skipped.source,
            "reason": skipped.reason,
        })).collect::<Vec<_>>(),
    })
}

pub fn verify_json(report: &VerifyReport) -> serde_json::Value {
    serde_json::json!({
        "operation_id": report.operation_id,
        "operations": &report.operations,
        "profile": report.profile.as_str(),
        "grant_ids": &report.grant_ids,
        "snapshot_id": report.snapshot_id,
        "passed": report.passed(),
        "control_failures": report.control_failures(),
        "residual": report.residual_count(),
        "checks": report.checks.iter().map(|check| serde_json::json!({
            "description": check.description,
            "passed": check.passed,
            "detail": check.detail,
        })).collect::<Vec<_>>(),
        "violations": report.violations.iter().map(|violation| serde_json::json!({
            "agent": violation.agent.as_str(),
            "severity": violation.severity.label(),
            "description": violation.description,
            "source": violation.source,
            "controllable": violation.controllable,
        })).collect::<Vec<_>>(),
        "coverage": report.scan.agents.iter().filter(|scan| scan.installed).map(|scan| serde_json::json!({
            "agent": scan.agent.as_str(),
            "discovery": scan.coverage.discovery.label(),
            "enforcement": scan.coverage.enforcement.label(),
            "unknown_access": scan.coverage.unknown_access.len(),
        })).collect::<Vec<_>>(),
        "unsupported_agents": &report.scan.unsupported_agents,
    })
}

pub fn restore_json(outcome: &RestoreOutcome) -> serde_json::Value {
    serde_json::json!({
        "restore_id": outcome.receipt.id,
        "snapshot_id": outcome.snapshot.id,
        "source_operation_id": outcome.snapshot.operation_id,
        "profile": outcome.snapshot.profile.as_str(),
        "forced": outcome.receipt.forced,
        "newer_edits_kept_in": &outcome.merged,
        "settings_left_at_newer_value": &outcome.kept,
        "later_changes_overwritten": &outcome.overwritten,
        "remaining_snapshot_id": outcome.remaining.as_ref().map(|snapshot| &snapshot.id),
        "files": outcome.receipt.files.iter().map(|file| serde_json::json!({
            "path": file.path,
            "before_hash": file.before_hash,
            "after_hash": file.after_hash,
        })).collect::<Vec<_>>(),
    })
}

fn risk_counts<'a>(rules: impl Iterator<Item = &'a PermissionRule>) -> [usize; 5] {
    let mut counts = [0usize; 5];
    for rule in rules {
        let index = match rule.risk.level {
            RiskLevel::Critical => 0,
            RiskLevel::High => 1,
            RiskLevel::Medium => 2,
            RiskLevel::Low => 3,
            RiskLevel::Unknown => 4,
        };
        counts[index] += 1;
    }
    counts
}

fn format_counts(counts: &[usize; 5]) -> String {
    let labels = ["critical", "high", "medium", "low", "unknown"];
    let mut parts = Vec::new();
    for (index, count) in counts.iter().enumerate() {
        if *count > 0 {
            parts.push(format!("{} {}", count, labels[index]));
        }
    }
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join(", ")
    }
}

fn format_name(format: SourceFormat) -> &'static str {
    match format {
        SourceFormat::Json => "json",
        SourceFormat::Toml => "toml",
    }
}

fn print_unsupported(report: &ScanReport) {
    if report.unsupported_agents.is_empty() {
        return;
    }
    println!("\nOther agents found (not supported: their permissions were not checked)");
    for agent in &report.unsupported_agents {
        println!(
            "  {:<20} {}",
            safe(&agent.name),
            safe(&agent.evidence.display().to_string())
        );
    }
}

pub fn unsupported_names(report: &ScanReport) -> String {
    report
        .unsupported_agents
        .iter()
        .map(|agent| safe(&agent.name))
        .collect::<Vec<_>>()
        .join(", ")
}

fn short_id(id: &str) -> &str {
    id.get(id.len().saturating_sub(12)..).unwrap_or(id)
}

pub fn safe(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() && character != '\t' {
                '?'
            } else {
                character
            }
        })
        .collect()
}
