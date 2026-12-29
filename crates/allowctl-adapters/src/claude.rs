use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use allowctl_core::discovery::{
    git_root, managed_preference_profiles, push_unique_source, DiscoveryContext,
};
use allowctl_core::fsutil;
use allowctl_core::models::Needle;
use allowctl_core::models::{
    AgentId, AgentScan, Check, ConfigSource, Coverage, CoverageState, EditPlan, Effect, FileAction,
    Finding, McpServerState, PermissionRule, Profile, RiskAssessment, RiskCategory, RiskLevel,
    Scope, Selection, SkippedAccess, SourceFormat, UnknownAccess, ADAPTER_INTERFACE_VERSION,
};
use allowctl_core::redact;
use allowctl_core::{Error, Result};
use serde_json::{json, Map, Value};

use crate::risk::{
    classify_rule, is_delegation_tool, is_network_tool, is_shell_tool, is_write_tool, parse_rule,
};
use crate::{AdapterCapabilities, AgentAdapter};

pub struct ClaudeAdapter;

impl AgentAdapter for ClaudeAdapter {
    fn agent(&self) -> AgentId {
        AgentId::ClaudeCode
    }

    fn display_name(&self) -> &'static str {
        "Claude Code"
    }

    fn interface_version(&self) -> u32 {
        ADAPTER_INTERFACE_VERSION
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            discovery: CoverageState::Full,
            enforcement: CoverageState::Partial,
            can_mutate: true,
            notes: vec![
                "mutates settings permission arrays; does not revoke OAuth credentials, sessions, hooks, or plugins"
                    .to_string(),
            ],
        }
    }

    fn scan(&self, ctx: &DiscoveryContext) -> Result<AgentScan> {
        scan_claude(ctx)
    }

    fn plan(
        &self,
        ctx: &DiscoveryContext,
        scan: &AgentScan,
        profile: Profile,
        selection: &Selection,
    ) -> Result<EditPlan> {
        plan_claude(ctx, scan, profile, selection)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceKind {
    Settings,
    ClaudeJson,
    McpJson,
}

#[derive(Debug, Clone)]
struct SourceSpec {
    path: PathBuf,
    scope: Scope,
    mutable: bool,
    reason: Option<&'static str>,
    kind: SourceKind,
}

fn source_specs(ctx: &DiscoveryContext) -> Vec<SourceSpec> {
    let mut specs = Vec::new();
    let mut seen = HashSet::new();

    // Managed tier: the server-managed cache, then the system file and its
    // drop-ins. Claude Code applies the first source that carries a policy key,
    // so reading all of them can only over-report, never miss access.
    for managed in managed_settings_paths(ctx) {
        if seen.insert(fsutil::file_identity(&managed)) {
            specs.push(SourceSpec {
                path: managed,
                scope: Scope::Managed,
                mutable: false,
                reason: Some("organization-managed policy is read-only"),
                kind: SourceKind::Settings,
            });
        }
    }

    let user = ctx.claude_user_settings();
    if seen.insert(fsutil::file_identity(&user)) {
        specs.push(SourceSpec {
            path: user,
            scope: Scope::User,
            mutable: true,
            reason: None,
            kind: SourceKind::Settings,
        });
    }

    // Claude Code reads the shared project file only from the session's working
    // directory, and the local file from the git root (plus a legacy copy in the
    // working directory). Parent directories are not settings layers, and
    // `~/.claude/settings.local.json` is only a project-local file when the
    // session starts in the home directory.
    let real_user_settings = ctx.home.join(".claude").join("settings.json");
    let project = ctx.cwd.join(".claude").join("settings.json");
    if project.exists()
        && !fsutil::same_file(&project, &ctx.claude_user_settings())
        && !fsutil::same_file(&project, &real_user_settings)
        && seen.insert(fsutil::file_identity(&project))
    {
        specs.push(SourceSpec {
            path: project,
            scope: Scope::Project,
            mutable: true,
            reason: None,
            kind: SourceKind::Settings,
        });
    }
    for project_local in project_local_settings(ctx) {
        if project_local.exists() && seen.insert(fsutil::file_identity(&project_local)) {
            specs.push(SourceSpec {
                path: project_local,
                scope: Scope::ProjectLocal,
                mutable: true,
                reason: None,
                kind: SourceKind::Settings,
            });
        }
    }

    let mut state_files = vec![ctx.claude_json.clone()];
    state_files.push(ctx.claude_dir.join(".claude.json"));
    for state_file in state_files {
        if !state_file.exists() || !seen.insert(fsutil::file_identity(&state_file)) {
            continue;
        }
        specs.push(SourceSpec {
            path: state_file,
            scope: Scope::User,
            mutable: false,
            reason: Some(
                "Claude Code state file; allowctl scans but does not rewrite this file in the MVP",
            ),
            kind: SourceKind::ClaudeJson,
        });
    }

    if let Some(dir) = &ctx.claude_managed_dir {
        let managed_mcp = dir.join("managed-mcp.json");
        if managed_mcp.exists() && seen.insert(fsutil::file_identity(&managed_mcp)) {
            specs.push(SourceSpec {
                path: managed_mcp,
                scope: Scope::Managed,
                mutable: false,
                reason: Some("organization-managed MCP servers are read-only"),
                kind: SourceKind::McpJson,
            });
        }
    }

    for ancestor in ctx.project_ancestors().into_iter().rev() {
        let mcp = ancestor.join(".mcp.json");
        if mcp.exists() && seen.insert(fsutil::file_identity(&mcp)) {
            specs.push(SourceSpec {
                path: mcp,
                scope: Scope::Project,
                mutable: false,
                reason: Some("MCP server definitions are read-only; policy blocks their tools"),
                kind: SourceKind::McpJson,
            });
        }
    }

    specs
}

fn managed_settings_paths(ctx: &DiscoveryContext) -> Vec<PathBuf> {
    let mut paths = vec![ctx.claude_dir.join("remote-settings.json")];
    if let Some(dir) = &ctx.claude_managed_dir {
        paths.push(dir.join("managed-settings.json"));
        if let Ok(entries) = std::fs::read_dir(dir.join("managed-settings.d")) {
            let mut drop_ins: Vec<PathBuf> = entries
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
                .collect();
            drop_ins.sort();
            paths.extend(drop_ins);
        }
    }
    paths.into_iter().filter(|path| path.exists()).collect()
}

/// Project-local settings files in increasing precedence: the legacy file in the
/// working directory, then the file at the git root, whose keys win.
fn project_local_settings(ctx: &DiscoveryContext) -> Vec<PathBuf> {
    let mut paths = vec![ctx.cwd.join(".claude").join("settings.local.json")];
    if let Some(root) = git_root(&ctx.cwd) {
        if root != ctx.cwd && root != ctx.home {
            paths.push(root.join(".claude").join("settings.local.json"));
        }
    }
    paths
}

fn scan_claude(ctx: &DiscoveryContext) -> Result<AgentScan> {
    let specs = source_specs(ctx);
    let mut sources: Vec<ConfigSource> = Vec::new();
    let mut parsed: Vec<(ConfigSource, Value, SourceKind)> = Vec::new();
    let mut warnings = Vec::new();
    let mut had_errors = false;

    for spec in specs {
        let mut source = ctx.source(
            AgentId::ClaudeCode,
            spec.path.clone(),
            spec.scope,
            SourceFormat::Json,
            spec.mutable,
            spec.reason,
        );

        if source.exists && source.readable {
            match fsutil::read_to_string(&source.path).and_then(|content| {
                serde_json::from_str::<Value>(&content)
                    .map_err(|error| Error::json(&source.path, error))
            }) {
                Ok(value) => parsed.push((source.clone(), value, spec.kind)),
                Err(error) => {
                    source.readable = false;
                    source.error = Some(error.to_string());
                    warnings.push(format!(
                        "could not parse {}: {}",
                        source.path.display(),
                        error
                    ));
                    had_errors = true;
                }
            }
        } else if let Some(error) = &source.error {
            warnings.push(format!("could not read {}: {error}", source.path.display()));
            had_errors = true;
        }

        push_unique_source(&mut sources, source);
    }

    parsed.sort_by_key(|(source, _, _)| source.precedence);
    let disabled_mcp_json_servers = collect_disabled_mcp_json_servers(&parsed);

    let mut permissions = Vec::new();
    let mut findings = Vec::new();
    let mut unknown_access = Vec::new();
    let mut settings = BTreeMap::new();
    let mut setting_sources = BTreeMap::new();
    let mut default_mode: Option<(String, PathBuf, bool)> = None;
    let mut hook_count = 0usize;
    let mut plugin_count = 0usize;
    let mut uncontrolled_state_grants = false;

    for (source, value, kind) in &parsed {
        match kind {
            SourceKind::Settings => {
                collect_settings(
                    source,
                    value,
                    &mut permissions,
                    &mut settings,
                    &mut default_mode,
                    &mut hook_count,
                    &mut plugin_count,
                    &mut unknown_access,
                    &mut warnings,
                );
            }
            SourceKind::ClaudeJson => {
                collect_claude_json(
                    ctx,
                    source,
                    value,
                    &mut permissions,
                    &mut findings,
                    &mut unknown_access,
                    &mut uncontrolled_state_grants,
                    &mut warnings,
                );
            }
            SourceKind::McpJson => {
                collect_mcp_json(
                    source,
                    value,
                    &mut permissions,
                    &mut findings,
                    &mut unknown_access,
                    &disabled_mcp_json_servers,
                );
            }
        }
    }

    mark_shadowed(&mut permissions);

    for rule in permissions
        .iter()
        .filter(|rule| rule.is_grant() && rule.risk.level.is_at_least(RiskLevel::High))
    {
        if rule.pool == "mcp_server" {
            continue;
        }
        findings.push(Finding::new(
            AgentId::ClaudeCode,
            rule.risk.level,
            rule.risk.category,
            format!(
                "{} {} permission is enabled",
                rule.risk.level.label(),
                rule.risk.category.label()
            ),
            format!(
                "{} rule {} from {} ({}). {}",
                rule.effect,
                rule.display,
                rule.source_path.display(),
                rule.scope,
                rule.risk.reasons.join("; ")
            ),
            vec![rule.id.clone()],
            Some(rule.source_path.clone()),
            rule.controllable,
        ));
    }

    if let Some((mode, path, mutable)) = &default_mode {
        let severity = match mode.as_str() {
            "bypassPermissions" => Some(RiskLevel::Critical),
            "acceptEdits" | "auto" => Some(RiskLevel::High),
            "default" | "plan" | "dontAsk" => None,
            _ => Some(RiskLevel::Medium),
        };
        if let Some(severity) = severity {
            findings.push(Finding::new(
                AgentId::ClaudeCode,
                severity,
                RiskCategory::TrustBypass,
                format!("Claude Code permission mode is set to '{mode}'"),
                format!(
                    "permissions.defaultMode is '{mode}' in {}; permission prompts may be bypassed",
                    path.display()
                ),
                Vec::new(),
                Some(path.clone()),
                *mutable,
            ));
        }
        settings.insert("defaultMode".to_string(), mode.clone());
        setting_sources.insert("defaultMode".to_string(), path.clone());
    }

    let server_cache = ctx.claude_dir.join("remote-settings.json");
    if server_cache.exists() {
        unknown_access.push(
            UnknownAccess::new(
                "Server-managed Claude Code policy",
                Some(server_cache),
                "the cached organization policy is refreshed from the server at startup; allowctl reads the cache but cannot establish the policy in force",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
    }
    for profile in managed_preference_profiles(ctx, "com.anthropic.claudecode") {
        unknown_access.push(
            UnknownAccess::new(
                "MDM-delivered Claude Code managed policy",
                Some(profile),
                "allowctl cannot read configuration profiles, so effective permissions cannot be established",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
    }
    if let Some(dir) = &ctx.claude_managed_dir {
        let drop_ins = dir.join("managed-settings.d");
        if drop_ins.exists() && std::fs::read_dir(&drop_ins).is_err() {
            unknown_access.push(
                UnknownAccess::new(
                    "Unreadable Claude Code managed-settings.d directory",
                    Some(drop_ins),
                    "managed drop-in policy exists but cannot be read",
                    RiskLevel::High,
                )
                .bypassing_policy(),
            );
        }
    }

    let installed = ctx.claude_dir.exists()
        || ctx.claude_json.exists()
        || sources.iter().any(|source| source.exists);

    if installed {
        unknown_access.push(UnknownAccess::new(
            "OAuth credentials, existing sessions, and upstream account permissions",
            None,
            "allowctl does not revoke credentials or sessions and cannot verify upstream access",
            RiskLevel::High,
        ));
        unknown_access.push(UnknownAccess::new(
            "Runtime flags and one-off approvals",
            None,
            "permission flags passed at launch or remembered in a running session are not visible in configuration",
            RiskLevel::Medium,
        ));
    }
    if hook_count > 0 {
        unknown_access.push(
            UnknownAccess::new(
                format!("{hook_count} configured hook command(s)"),
                None,
                "hooks can execute arbitrary commands and are not modified by allowctl",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
        settings.insert("hooks".to_string(), hook_count.to_string());
    }
    if plugin_count > 0 {
        unknown_access.push(
            UnknownAccess::new(
                format!("{plugin_count} enabled plugin(s)"),
                None,
                "plugins can add tools, hooks, and commands outside the permissions arrays",
                RiskLevel::Medium,
            )
            .bypassing_policy(),
        );
        settings.insert("plugins".to_string(), plugin_count.to_string());
    }
    if uncontrolled_state_grants {
        unknown_access.push(UnknownAccess::new(
            "Project-level allowedTools stored in ~/.claude.json",
            Some(ctx.claude_json.clone()),
            "these grants are discovered but are not rewritten by allowctl",
            RiskLevel::High,
        ));
    }

    let discovery = if sources.iter().any(|source| source.exists) {
        if had_errors {
            CoverageState::Partial
        } else {
            CoverageState::Full
        }
    } else {
        CoverageState::None
    };
    let enforcement = if unknown_access.is_empty() && !had_errors {
        CoverageState::Full
    } else {
        CoverageState::Partial
    };

    // Setting values come straight from configuration files.
    for value in settings.values_mut() {
        *value = redact::text(value);
    }

    Ok(AgentScan {
        agent: AgentId::ClaudeCode,
        installed,
        sources,
        permissions,
        findings,
        coverage: Coverage {
            discovery,
            enforcement,
            unknown_access,
        },
        settings,
        setting_sources,
        adapter_version: ADAPTER_INTERFACE_VERSION,
        warnings,
    })
}

fn collect_disabled_mcp_json_servers(
    parsed: &[(ConfigSource, Value, SourceKind)],
) -> BTreeSet<String> {
    parsed
        .iter()
        .filter(|(_, _, kind)| *kind == SourceKind::Settings)
        .filter_map(|(_, value, _)| value.get("disabledMcpjsonServers"))
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn collect_settings(
    source: &ConfigSource,
    value: &Value,
    permissions: &mut Vec<PermissionRule>,
    settings: &mut BTreeMap<String, String>,
    default_mode: &mut Option<(String, PathBuf, bool)>,
    hook_count: &mut usize,
    plugin_count: &mut usize,
    unknown_access: &mut Vec<UnknownAccess>,
    warnings: &mut Vec<String>,
) {
    let Some(object) = value.as_object() else {
        warnings.push(format!(
            "{} is not a JSON object; settings were ignored",
            source.path.display()
        ));
        return;
    };

    // Claude Code keeps enforcing the valid part of a managed file, but can skip
    // a user or project file that fails its schema, deny rules included.
    if source.scope != Scope::Managed {
        if let Some(problem) = settings_shape_problem(value) {
            unknown_access.push(
                UnknownAccess::new(
                    format!("Invalid Claude Code settings: {problem}"),
                    Some(source.path.clone()),
                    "Claude Code can ignore a settings file with invalid values, including its deny rules",
                    RiskLevel::High,
                )
                .bypassing_policy(),
            );
        }
    }
    for key in COMMAND_SETTINGS {
        if object.get(*key).is_some_and(|value| !value.is_null()) {
            unknown_access.push(
                UnknownAccess::new(
                    format!("{key} command"),
                    Some(source.path.clone()),
                    "Claude Code runs this command outside the permission system; allowctl does not edit it",
                    RiskLevel::High,
                )
                .bypassing_policy(),
            );
        }
    }
    if let Some(hooks) = object.get("hooks") {
        let count = count_hooks(hooks);
        if count > 0 {
            *hook_count += count;
        }
    }
    if source.scope == Scope::Managed
        && object
            .get("allowManagedPermissionRulesOnly")
            .and_then(Value::as_bool)
            == Some(true)
    {
        unknown_access.push(
            UnknownAccess::new(
                "Managed policy sets allowManagedPermissionRulesOnly",
                Some(source.path.clone()),
                "only managed permission rules apply, so deny rules written by allowctl are ignored",
                RiskLevel::Critical,
            )
            .bypassing_policy(),
        );
    }
    if object
        .get("enableAllProjectMcpServers")
        .and_then(Value::as_bool)
        == Some(true)
    {
        unknown_access.push(
            UnknownAccess::new(
                "enableAllProjectMcpServers is enabled",
                Some(source.path.clone()),
                "every project .mcp.json server is approved automatically; allowctl does not edit this key",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
    }
    if let Some(servers) = object
        .get("enabledMcpjsonServers")
        .and_then(Value::as_array)
    {
        if !servers.is_empty() {
            unknown_access.push(
                UnknownAccess::new(
                    format!("{} pre-approved project MCP server(s)", servers.len()),
                    Some(source.path.clone()),
                    "enabledMcpjsonServers approves .mcp.json servers without a prompt; allowctl does not edit this key",
                    RiskLevel::High,
                )
                .bypassing_policy(),
            );
        }
    }
    record_sandbox(value, settings);
    if let Some(plugins) = object.get("enabledPlugins").and_then(Value::as_object) {
        *plugin_count += plugins
            .values()
            .filter(|value| value.as_bool().unwrap_or(false))
            .count();
    }

    if let Some(permissions_value) = object.get("permissions") {
        let Some(permission_object) = permissions_value.as_object() else {
            warnings.push(format!(
                "{} permissions is not an object; permission rules were ignored",
                source.path.display()
            ));
            return;
        };

        for (key, effect, pool) in [
            ("allow", Effect::Allow, "allow"),
            ("ask", Effect::Ask, "ask"),
            ("deny", Effect::Deny, "deny"),
        ] {
            match permission_object.get(key) {
                Some(Value::Array(items)) => {
                    for item in items {
                        if let Some(raw) = item.as_str() {
                            if raw.trim().is_empty() {
                                continue;
                            }
                            permissions.push(claude_rule(
                                source,
                                effect,
                                pool,
                                raw,
                                source.mutable,
                            ));
                        } else {
                            warnings.push(format!(
                                "{} permissions.{key} contains a non-string value; it was labeled unknown",
                                source.path.display()
                            ));
                        }
                    }
                }
                Some(_) => warnings.push(format!(
                    "{} permissions.{key} is not an array; it was ignored",
                    source.path.display()
                )),
                None => {}
            }
        }

        if let Some(Value::Array(directories)) = permission_object.get("additionalDirectories") {
            for item in directories {
                if let Some(path) = item.as_str() {
                    let risk = classify_rule(&format!("Read({path})"));
                    permissions.push(PermissionRule::new(
                        AgentId::ClaudeCode,
                        Effect::Allow,
                        "additional_directories",
                        "Read",
                        Some(path.to_string()),
                        path,
                        source.path.clone(),
                        source.scope,
                        source.mutable,
                        risk,
                    ));
                }
            }
        } else if permission_object.contains_key("additionalDirectories") {
            warnings.push(format!(
                "{} permissions.additionalDirectories is not an array; it was ignored",
                source.path.display()
            ));
        }

        if let Some(mode) = permission_object.get("defaultMode").and_then(Value::as_str) {
            *default_mode = Some((mode.to_string(), source.path.clone(), source.mutable));
        }

        if let Some(disable) = permission_object
            .get("disableBypassPermissionsMode")
            .and_then(Value::as_str)
        {
            settings.insert(
                "disableBypassPermissionsMode".to_string(),
                disable.to_string(),
            );
        }

        for (key, _) in permission_object {
            if !matches!(
                key.as_str(),
                "allow"
                    | "ask"
                    | "deny"
                    | "additionalDirectories"
                    | "defaultMode"
                    | "disableBypassPermissionsMode"
            ) {
                unknown_access.push(UnknownAccess::new(
                    format!(
                        "Unmodeled Claude Code permission setting {}",
                        redact::text(key)
                    ),
                    Some(source.path.clone()),
                    "allowctl does not understand this permission setting and cannot enforce it",
                    RiskLevel::Medium,
                ));
            }
        }
    }
}

/// With the sandbox on, Claude Code can be told to run commands without asking.
/// It asks unless told so, as of 2.1.358 (`scripts/agent-check.py`). Sources are read lowest precedence first, so the last value is the one used.
fn record_sandbox(value: &Value, settings: &mut BTreeMap<String, String>) {
    for key in ["enabled", "autoAllowBashIfSandboxed"] {
        if let Some(on) = value
            .pointer(&format!("/sandbox/{key}"))
            .and_then(Value::as_bool)
        {
            settings.insert(format!("sandbox.{key}"), on.to_string());
        }
    }
}

/// Settings whose value is a command Claude Code runs by itself, without a
/// permission check.
const COMMAND_SETTINGS: &[&str] = &[
    "apiKeyHelper",
    "awsAuthRefresh",
    "awsCredentialExport",
    "customHeadersHelper",
    "fileSuggestion",
    "gcpAuthRefresh",
    "otelHeadersHelper",
    "policyHelper",
    "processWrapper",
    "statusLine",
    "subagentStatusLine",
];

/// The first value allowctl relies on whose type Claude Code would reject. The
/// message names only the key, never the value.
fn settings_shape_problem(value: &Value) -> Option<String> {
    for key in ["permissions", "hooks", "env", "enabledPlugins"] {
        if value.get(key).is_some_and(|value| !value.is_object()) {
            return Some(format!("{key} must be an object"));
        }
    }
    for pointer in [
        "/permissions/allow",
        "/permissions/ask",
        "/permissions/deny",
        "/permissions/additionalDirectories",
        "/enabledMcpjsonServers",
        "/disabledMcpjsonServers",
    ] {
        let valid = match value.pointer(pointer) {
            None => true,
            Some(Value::Array(items)) => items.iter().all(Value::is_string),
            Some(_) => false,
        };
        if !valid {
            let key = pointer[1..].replace('/', ".");
            return Some(format!("{key} must be a list of strings"));
        }
    }
    for pointer in [
        "/permissions/defaultMode",
        "/permissions/disableBypassPermissionsMode",
    ] {
        if value
            .pointer(pointer)
            .is_some_and(|value| !value.is_string())
        {
            let key = pointer[1..].replace('/', ".");
            return Some(format!("{key} must be a string"));
        }
    }
    None
}

/// How many hooks are set up. Anything there that doesn't look like a hook still
/// counts as one, so that it is never passed over.
fn count_hooks(value: &Value) -> usize {
    fn handlers(value: &Value) -> usize {
        match value {
            Value::Object(object) if object.contains_key("command") => 1,
            Value::Object(object) if object.get("type").is_some_and(Value::is_string) => 1,
            Value::Object(object) => object.values().map(handlers).sum(),
            Value::Array(items) => items.iter().map(handlers).sum(),
            _ => 0,
        }
    }
    fn says_something(value: &Value) -> bool {
        match value {
            Value::Object(object) => object.values().any(says_something),
            Value::Array(items) => items.iter().any(says_something),
            Value::String(_) => true,
            _ => false,
        }
    }
    handlers(value).max(usize::from(says_something(value)))
}

#[allow(clippy::too_many_arguments)]
fn collect_claude_json(
    ctx: &DiscoveryContext,
    source: &ConfigSource,
    value: &Value,
    permissions: &mut Vec<PermissionRule>,
    findings: &mut Vec<Finding>,
    unknown_access: &mut Vec<UnknownAccess>,
    uncontrolled_state_grants: &mut bool,
    warnings: &mut Vec<String>,
) {
    let Some(object) = value.as_object() else {
        warnings.push(format!(
            "{} is not a JSON object; state grants were ignored",
            source.path.display()
        ));
        return;
    };

    if let Some(Value::Object(servers)) = object.get("mcpServers") {
        collect_mcp_servers(source, servers, permissions, findings, unknown_access, None);
    }

    if let Some(Value::Object(projects)) = object.get("projects") {
        for (project_path, project_value) in projects {
            // Windows writes the same folder with either slash, and in any case.
            if !fsutil::same_file(Path::new(project_path), &ctx.cwd) {
                continue;
            }
            let Some(project) = project_value.as_object() else {
                continue;
            };
            if let Some(Value::Array(tools)) = project.get("allowedTools") {
                for item in tools {
                    if let Some(raw) = item.as_str() {
                        *uncontrolled_state_grants = true;
                        let mut rule =
                            claude_rule(source, Effect::Allow, "allowed_tools", raw, false);
                        rule.raw = raw.to_string();
                        permissions.push(rule);
                    }
                }
            }
            if let Some(Value::Object(servers)) = project.get("mcpServers") {
                collect_mcp_servers(source, servers, permissions, findings, unknown_access, None);
            }
            if project
                .get("hasTrustDialogAccepted")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                findings.push(Finding::new(
                    AgentId::ClaudeCode,
                    RiskLevel::Medium,
                    RiskCategory::TrustBypass,
                    "Claude Code project trust was accepted",
                    format!(
                        "{} records that the trust dialog for this project was accepted",
                        source.path.display()
                    ),
                    Vec::new(),
                    Some(source.path.clone()),
                    false,
                ));
            }
        }
    }
}

fn collect_mcp_json(
    source: &ConfigSource,
    value: &Value,
    permissions: &mut Vec<PermissionRule>,
    findings: &mut Vec<Finding>,
    unknown_access: &mut Vec<UnknownAccess>,
    disabled_servers: &BTreeSet<String>,
) {
    if let Some(Value::Object(servers)) = value
        .as_object()
        .and_then(|object| object.get("mcpServers"))
    {
        collect_mcp_servers(
            source,
            servers,
            permissions,
            findings,
            unknown_access,
            Some(disabled_servers),
        );
    }
}

fn collect_mcp_servers(
    source: &ConfigSource,
    servers: &Map<String, Value>,
    permissions: &mut Vec<PermissionRule>,
    findings: &mut Vec<Finding>,
    unknown_access: &mut Vec<UnknownAccess>,
    disabled_servers: Option<&BTreeSet<String>>,
) {
    for (name, server) in servers {
        let Some(server) = server.as_object() else {
            continue;
        };
        let enabled_by_config = server
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let disabled_by_settings = disabled_servers.is_some_and(|names| names.contains(name));
        let enabled = enabled_by_config && !disabled_by_settings;
        let env_count = server
            .get("env")
            .and_then(Value::as_object)
            .map(Map::len)
            .unwrap_or(0);
        let command = server.get("command").and_then(Value::as_str);
        let url = server.get("url").and_then(Value::as_str);

        let (level, detail) = if disabled_by_settings {
            (
                RiskLevel::Low,
                "server is disabled by disabledMcpjsonServers".to_string(),
            )
        } else if !enabled {
            (RiskLevel::Low, "server is disabled".to_string())
        } else if let Some(command) = command {
            (
                RiskLevel::High,
                format!(
                    "server launches {}{}",
                    short_executable(command),
                    if env_count > 0 {
                        format!(" with {env_count} environment variable(s)")
                    } else {
                        String::new()
                    }
                ),
            )
        } else if let Some(url) = url {
            (
                RiskLevel::High,
                format!(
                    "server connects to {}{}",
                    redact_url(url),
                    if env_count > 0 {
                        format!(" with {env_count} environment variable(s)")
                    } else {
                        String::new()
                    }
                ),
            )
        } else {
            (
                RiskLevel::High,
                "server transport is not recognized, so its capabilities are unknown".to_string(),
            )
        };

        let label = redact::text(name);
        let reason = format!("MCP server '{label}': {detail}");
        let mut rule = PermissionRule::new(
            AgentId::ClaudeCode,
            Effect::Allow,
            "mcp_server",
            "mcp_server",
            Some(name.clone()),
            name,
            source.path.clone(),
            source.scope,
            false,
            RiskAssessment::new(level, RiskCategory::McpServer, reason.clone()),
        );
        rule.mcp_server = Some(McpServerState {
            enabled,
            trusted: false,
        });
        findings.push(Finding::new(
            AgentId::ClaudeCode,
            level,
            RiskCategory::McpServer,
            format!("MCP server '{label}' is configured"),
            format!("{detail}. {}", source.path.display()),
            vec![rule.id.clone()],
            Some(source.path.clone()),
            false,
        ));
        permissions.push(rule);

        if enabled {
            unknown_access.push(UnknownAccess::new(
                format!("MCP server '{label}' tool surface"),
                Some(source.path.clone()),
                "MCP tools are dynamic and are not individually enumerated in configuration",
                RiskLevel::High,
            ));
        }
    }
}

fn short_executable(command: &str) -> String {
    command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(command)
        .to_string()
}

fn redact_url(url: &str) -> String {
    let without_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let host = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let host = host.rsplit('@').next().unwrap_or(host);
    host.to_string()
}

fn claude_rule(
    source: &ConfigSource,
    effect: Effect,
    pool: &str,
    raw: &str,
    controllable: bool,
) -> PermissionRule {
    let parsed = parse_rule(raw);
    PermissionRule::new(
        AgentId::ClaudeCode,
        effect,
        pool,
        parsed.tool,
        parsed.specifier,
        raw,
        source.path.clone(),
        source.scope,
        controllable,
        classify_rule(raw),
    )
}

fn mark_shadowed(permissions: &mut [PermissionRule]) {
    let denials: Vec<(String, Option<String>, String, u16)> = permissions
        .iter()
        .filter(|rule| rule.effect == Effect::Deny)
        .map(|rule| {
            (
                rule.tool.to_ascii_lowercase(),
                rule.specifier.clone(),
                rule.id.clone(),
                rule.precedence,
            )
        })
        .collect();

    let mcp_denials: Vec<(Option<String>, String, u16)> = permissions
        .iter()
        .filter(|rule| rule.effect == Effect::Deny && rule.tool.eq_ignore_ascii_case("mcp"))
        .map(|rule| (rule.specifier.clone(), rule.id.clone(), rule.precedence))
        .collect();

    for rule in permissions.iter_mut() {
        if rule.effect == Effect::Deny {
            continue;
        }
        let matching = if rule.pool == "mcp_server" && rule.scope != Scope::Managed {
            let name = rule.specifier.as_deref().unwrap_or(&rule.display);
            mcp_denials
                .iter()
                .filter(|(spec, _, _)| mcp_specifier_covers_server(spec.as_deref(), name))
                .max_by_key(|(_, _, precedence)| *precedence)
                .map(|(_, id, _)| id)
        } else {
            let tool = rule.tool.to_ascii_lowercase();
            denials
                .iter()
                .filter(|(deny_tool, deny_spec, _, _)| {
                    *deny_tool == tool
                        && specifier_covers(deny_spec.as_deref(), rule.specifier.as_deref())
                })
                .max_by_key(|(_, _, _, precedence)| *precedence)
                .map(|(_, _, id, _)| id)
        };
        if let Some(id) = matching {
            rule.effective = false;
            rule.shadowed_by = Some(id.clone());
        }
    }
}

fn mcp_specifier_covers_server(deny: Option<&str>, server: &str) -> bool {
    let Some(deny) = deny else {
        return false;
    };
    let Some(rest) = deny.strip_prefix("mcp__") else {
        return false;
    };
    if rest == "*" {
        return true;
    }
    let rest = rest.strip_suffix("__*").unwrap_or(rest);
    rest.eq_ignore_ascii_case(&normalize_mcp_server_name(server))
}

fn normalize_mcp_server_name(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '_' || character == '-' {
                character
            } else {
                '_'
            }
        })
        .collect()
}

/// Whether one Claude Code rule allows everything another does.
pub fn rule_covers(broad: &PermissionRule, narrow: &PermissionRule) -> bool {
    let same_tool = broad.tool.eq_ignore_ascii_case(&narrow.tool)
        // An Edit rule is about every tool that changes files.
        || (broad.tool.eq_ignore_ascii_case("edit") && crate::risk::is_write_tool(&narrow.tool));
    same_tool && specifier_covers(broad.specifier.as_deref(), narrow.specifier.as_deref())
}

fn specifier_covers(deny: Option<&str>, allow: Option<&str>) -> bool {
    let Some(deny) = deny else {
        return true;
    };
    let deny = deny.trim();
    if deny == "*" || deny == "**" {
        return true;
    }
    let Some(allow) = allow else {
        return false;
    };
    if deny == allow {
        return true;
    }
    if let Some(prefix) = deny.strip_suffix(":*") {
        return allow.starts_with(prefix);
    }
    if let Some(prefix) = deny.strip_suffix('*') {
        return allow.starts_with(prefix.trim_end_matches(':'));
    }
    if deny.starts_with("mcp__") && !deny[5..].contains("__") {
        return allow == deny || allow.starts_with(&format!("{deny}__"));
    }
    false
}

// Planning

struct WritableSource {
    source: ConfigSource,
    original: Option<String>,
    value: Value,
}

/// Permission modes that keep prompting (or deny) rather than auto-approving.
fn is_restrictive_mode(mode: &str) -> bool {
    matches!(mode, "default" | "plan" | "dontAsk")
}

fn plan_claude(
    ctx: &DiscoveryContext,
    scan: &AgentScan,
    profile: Profile,
    selection: &Selection,
) -> Result<EditPlan> {
    let mut plan = EditPlan::new(AgentId::ClaudeCode, profile);
    // Deny rules merge across every scope and win over allow rules, and the user
    // file is the only one Claude Code loads in every project. Writing the policy
    // anywhere else would leave other projects (and user-level bypass modes) open.
    let policy_path = ctx.claude_user_settings();
    let specs = source_specs(ctx)
        .into_iter()
        .filter(|spec| spec.kind == SourceKind::Settings && spec.mutable)
        .collect::<Vec<_>>();

    let mut writable = Vec::new();
    for spec in specs {
        let is_policy = spec.path == policy_path;
        if fsutil::is_symlink(&spec.path) {
            plan.warnings.push(format!(
                "{} is a symbolic link and will not be modified",
                spec.path.display()
            ));
            continue;
        }
        let (original, value) = if spec.path.exists() {
            let original = fsutil::read_to_string(&spec.path)?;
            let value: Value =
                serde_json::from_str(&original).map_err(|error| Error::json(&spec.path, error))?;
            (Some(original), value)
        } else if is_policy && spec.path.parent().is_some_and(|parent| parent.is_dir()) {
            (None, json!({}))
        } else {
            continue;
        };
        if !value.is_object() {
            return Err(Error::invalid(
                &spec.path,
                "settings root must be a JSON object; refusing to modify",
            ));
        }
        if let Some(problem) = settings_shape_problem(&value) {
            return Err(Error::invalid(
                &spec.path,
                format!(
                    "{problem}. Claude Code can ignore a settings file with invalid values, so restrictions written here might not apply; fix it and run allowctl again"
                ),
            ));
        }
        writable.push(WritableSource {
            source: ctx.source(
                AgentId::ClaudeCode,
                spec.path.clone(),
                spec.scope,
                SourceFormat::Json,
                true,
                None,
            ),
            original,
            value,
        });
    }

    for unknown in &scan.coverage.unknown_access {
        plan.skipped.push(SkippedAccess {
            description: unknown.description.clone(),
            source: unknown.source.clone(),
            reason: unknown.reason.clone(),
        });
    }

    let policy_writable = writable.iter().any(|item| item.source.path == policy_path);
    if !policy_writable {
        plan.warnings.push(format!(
            "{} is missing or cannot be modified; Claude Code deny rules and the permission mode were not applied",
            policy_path.display()
        ));
    }

    let selected: Vec<PermissionRule> = scan
        .permissions
        .iter()
        .filter(|rule| matches!(rule.effect, Effect::Allow | Effect::Ask))
        .filter(|rule| selection.includes(rule))
        .cloned()
        .collect();

    let rules_to_remove: Vec<PermissionRule> = match selection {
        Selection::All => selected
            .iter()
            .filter(|rule| {
                writable
                    .iter()
                    .any(|item| item.source.path == rule.source_path)
            })
            .filter(|rule| should_remove_for_profile(rule, profile))
            .cloned()
            .collect(),
        Selection::Grants(_) | Selection::AskFirst(_) | Selection::Forget(_) => selected
            .iter()
            .filter(|rule| {
                writable
                    .iter()
                    .any(|item| item.source.path == rule.source_path)
            })
            .cloned()
            .collect(),
    };

    for rule in &selected {
        if rule.pool == "mcp_server" {
            continue;
        }
        if !writable
            .iter()
            .any(|item| item.source.path == rule.source_path)
        {
            plan.skipped.push(SkippedAccess {
                description: format!("{} rule {} [{}]", rule.effect, rule.display, rule.id),
                source: Some(rule.source_path.clone()),
                reason: "grant is stored in a source that allowctl does not modify".to_string(),
            });
        }
    }

    let mut deny_rules: BTreeSet<String> = BTreeSet::new();
    let mut disabled_mcp_json_servers: BTreeSet<String> = BTreeSet::new();
    let mut set_default_mode = false;
    let mut set_disable_bypass = false;

    if matches!(selection, Selection::All) {
        set_default_mode = true;
        set_disable_bypass = true;
        for raw in base_denials(profile) {
            deny_rules.insert(raw.to_string());
        }
        for rule in &selected {
            if rule.pool == "mcp_server" && is_project_mcp_json(&rule.source_path) {
                if let Some(name) = rule.specifier.as_deref() {
                    disabled_mcp_json_servers.insert(name.to_string());
                }
            }
        }
        // A base denial such as `Bash` already covers every rule for that tool;
        // copying the exact rule would duplicate any credential it carries.
        let covered = base_denials(profile);
        for rule in &selected {
            let needs_exact = rule.pool == "mcp"
                || rule.tool.eq_ignore_ascii_case("mcp")
                || rule.risk.level == RiskLevel::Critical;
            if needs_exact
                && !covered
                    .iter()
                    .any(|tool| tool.eq_ignore_ascii_case(&rule.tool))
            {
                deny_rules.insert(rule.raw.clone());
            }
        }
    } else if matches!(selection, Selection::Grants(_)) {
        for rule in &selected {
            if rule.pool == "additional_directories" {
                continue;
            }
            if rule.pool == "mcp_server" {
                if let Some(name) = rule.specifier.as_deref() {
                    deny_rules.insert(format!("mcp__{}__*", normalize_mcp_server_name(name)));
                    if is_project_mcp_json(&rule.source_path) {
                        disabled_mcp_json_servers.insert(name.to_string());
                    }
                }
                continue;
            }
            if !rule.raw.is_empty() {
                deny_rules.insert(rule.raw.clone());
            }
        }
    }

    let remove_additional = match selection {
        Selection::All => profile == Profile::Off,
        Selection::Grants(_) | Selection::AskFirst(_) | Selection::Forget(_) => selected
            .iter()
            .any(|rule| rule.pool == "additional_directories"),
    };

    let mut changes: BTreeMap<PathBuf, (Value, Vec<String>)> = BTreeMap::new();
    for item in &writable {
        changes.insert(item.source.path.clone(), (item.value.clone(), Vec::new()));
    }

    for rule in &rules_to_remove {
        if rule.pool == "additional_directories" {
            if remove_additional {
                if let Some((value, summary)) = changes.get_mut(&rule.source_path) {
                    if remove_from_array(value, "/permissions/additionalDirectories", &rule.raw) {
                        summary.push(format!("remove additional directory {}", rule.display));
                    }
                }
            }
            continue;
        }
        if let Some((value, summary)) = changes.get_mut(&rule.source_path) {
            let pointer = match rule.pool.as_str() {
                "allow" => "/permissions/allow",
                "ask" => "/permissions/ask",
                "deny" => "/permissions/deny",
                _ => continue,
            };
            if remove_from_array(value, pointer, &rule.raw) {
                summary.push(format!(
                    "remove {} rule {} [{}]",
                    rule.effect, rule.display, rule.id
                ));
            }
        }
    }

    let mut user_mode = "default".to_string();
    if let Some((policy_value, summary)) = changes.get_mut(&policy_path) {
        // `plan` and `dontAsk` are stricter than `default`; never loosen them.
        if let Some(mode) = policy_value
            .pointer("/permissions/defaultMode")
            .and_then(Value::as_str)
            .filter(|mode| is_restrictive_mode(mode))
        {
            user_mode = mode.to_string();
        }
        for deny in &deny_rules {
            if ensure_array_contains(policy_value, "/permissions/deny", deny)? {
                summary.push(format!("add deny rule {}", rule_label(deny)));
            }
        }
        if set_default_mode
            && set_object_string(policy_value, "/permissions/defaultMode", &user_mode)?
        {
            summary.push("set permissions.defaultMode to default".to_string());
        }
        if set_disable_bypass
            && set_object_string(
                policy_value,
                "/permissions/disableBypassPermissionsMode",
                "disable",
            )?
        {
            summary.push("set permissions.disableBypassPermissionsMode to disable".to_string());
        }
        for server in &disabled_mcp_json_servers {
            if ensure_array_contains(policy_value, "/disabledMcpjsonServers", server)? {
                summary.push(format!(
                    "disable project MCP server {}",
                    redact::text(server)
                ));
            }
        }
    }

    // A project file that sets an auto-approving mode overrides the user file in
    // that project, so it is reset as well.
    let mut mode_paths = Vec::new();
    if set_default_mode {
        mode_paths.push(policy_path.clone());
        for (path, (value, summary)) in changes.iter_mut() {
            if path == &policy_path {
                continue;
            }
            let permissive = value
                .pointer("/permissions/defaultMode")
                .and_then(Value::as_str)
                .is_some_and(|mode| !is_restrictive_mode(mode));
            if permissive && set_object_string(value, "/permissions/defaultMode", "default")? {
                summary.push("set permissions.defaultMode to default".to_string());
                mode_paths.push(path.clone());
            }
        }
    }

    for item in &writable {
        let Some((after_value, summary)) = changes.get(&item.source.path) else {
            continue;
        };
        let after = format_json(after_value)?;
        if item.original.as_deref() != Some(after.as_str()) && !summary.is_empty() {
            plan.actions.push(FileAction {
                path: item.source.path.clone(),
                scope: item.source.scope,
                format: SourceFormat::Json,
                before: item.original.clone(),
                after: after.clone(),
                expected_hash: item
                    .original
                    .as_ref()
                    .map(|original| fsutil::sha256_hex(original.as_bytes())),
                summary: summary.clone(),
            });
        }
    }

    for rule in &rules_to_remove {
        let pointer = match rule.pool.as_str() {
            "additional_directories" => "/permissions/additionalDirectories",
            "allow" => "/permissions/allow",
            "ask" => "/permissions/ask",
            _ => continue,
        };
        if rule.pool == "additional_directories" && !remove_additional {
            continue;
        }
        plan.checks.push(Check::JsonArrayExcludes {
            path: rule.source_path.clone(),
            pointer: pointer.to_string(),
            needle: Needle::new(&rule.raw, rule.display.clone()),
        });
    }

    // Checks always target the user file, so an unwritable policy file fails
    // verification instead of passing on the absence of edits.
    for deny in &deny_rules {
        plan.checks.push(Check::JsonArrayContains {
            path: policy_path.clone(),
            pointer: "/permissions/deny".to_string(),
            needle: Needle::new(deny, rule_label(deny)),
        });
    }
    for server in &disabled_mcp_json_servers {
        plan.checks.push(Check::JsonArrayContains {
            path: policy_path.clone(),
            pointer: "/disabledMcpjsonServers".to_string(),
            needle: Needle::new(server, format!("MCP server {}", redact::text(server))),
        });
    }
    for path in &mode_paths {
        plan.checks.push(Check::JsonValueEquals {
            path: path.clone(),
            pointer: "/permissions/defaultMode".to_string(),
            expected: json!(if path == &policy_path {
                user_mode.as_str()
            } else {
                "default"
            }),
        });
    }
    if set_disable_bypass {
        plan.checks.push(Check::JsonValueEquals {
            path: policy_path.clone(),
            pointer: "/permissions/disableBypassPermissionsMode".to_string(),
            expected: json!("disable"),
        });
    }

    plan.already_compliant = plan.actions.is_empty() && policy_writable;
    Ok(plan)
}

fn rule_label(raw: &str) -> String {
    let parsed = parse_rule(raw);
    redact::rule_display(&parsed.tool, parsed.specifier.as_deref())
}

fn is_project_mcp_json(path: &Path) -> bool {
    path.file_name().and_then(|name| name.to_str()) == Some(".mcp.json")
}

fn should_remove_for_profile(rule: &PermissionRule, profile: Profile) -> bool {
    if rule.risk.level == RiskLevel::Critical {
        return true;
    }
    if rule.pool == "additional_directories" {
        return profile == Profile::Off;
    }
    if rule.pool == "mcp" || rule.pool == "mcp_server" || rule.tool.eq_ignore_ascii_case("mcp") {
        return true;
    }
    if is_shell_tool(&rule.tool) || is_write_tool(&rule.tool) || is_delegation_tool(&rule.tool) {
        return true;
    }
    if profile == Profile::Off && is_network_tool(&rule.tool) {
        return true;
    }
    false
}

fn base_denials(profile: Profile) -> &'static [&'static str] {
    match profile {
        Profile::Off => &[
            "Bash",
            "PowerShell",
            "BashOutput",
            "KillShell",
            "Write",
            "Edit",
            "MultiEdit",
            "NotebookEdit",
            "WebFetch",
            "WebSearch",
            "Monitor",
            "Task",
            "Agent",
            "Workflow",
            "Skill",
            "mcp__*",
        ],
        Profile::ReadOnly => &[
            "Bash",
            "PowerShell",
            "BashOutput",
            "KillShell",
            "Write",
            "Edit",
            "MultiEdit",
            "NotebookEdit",
            "Task",
            "Agent",
            "Workflow",
            "mcp__*",
        ],
    }
}

fn remove_from_array(value: &mut Value, pointer: &str, needle: &str) -> bool {
    let Some(array) = value.pointer_mut(pointer).and_then(Value::as_array_mut) else {
        return false;
    };
    let before = array.len();
    array.retain(|item| item.as_str() != Some(needle));
    before != array.len()
}

fn ensure_array_contains(value: &mut Value, pointer: &str, needle: &str) -> Result<bool> {
    let parts: Vec<&str> = pointer.trim_start_matches('/').split('/').collect();
    let mut current = value;
    for part in &parts[..parts.len().saturating_sub(1)] {
        if !current.is_object() {
            return Err(Error::policy(format!(
                "cannot create {pointer}: parent is not an object"
            )));
        }
        if current.get(*part).is_none() {
            current[*part] = json!({});
        }
        current = current.get_mut(*part).ok_or_else(|| {
            Error::policy(format!("cannot create {pointer}: missing parent '{part}'"))
        })?;
    }
    let last = parts
        .last()
        .ok_or_else(|| Error::policy("empty JSON pointer"))?;
    if !current.is_object() {
        return Err(Error::policy(format!(
            "cannot create {pointer}: parent is not an object"
        )));
    }
    if current.get(*last).is_none() {
        current[*last] = json!([]);
    }
    let array = current
        .get_mut(*last)
        .and_then(Value::as_array_mut)
        .ok_or_else(|| Error::policy(format!("{pointer} is not an array")))?;
    if array.iter().any(|item| item.as_str() == Some(needle)) {
        Ok(false)
    } else {
        array.push(json!(needle));
        Ok(true)
    }
}

fn set_object_string(value: &mut Value, pointer: &str, expected: &str) -> Result<bool> {
    let parts: Vec<&str> = pointer.trim_start_matches('/').split('/').collect();
    let mut current = value;
    for part in &parts[..parts.len().saturating_sub(1)] {
        if !current.is_object() {
            return Err(Error::policy(format!(
                "cannot set {pointer}: parent is not an object"
            )));
        }
        if current.get(*part).is_none() {
            current[*part] = json!({});
        }
        current = current.get_mut(*part).ok_or_else(|| {
            Error::policy(format!("cannot set {pointer}: missing parent '{part}'"))
        })?;
    }
    let last = parts
        .last()
        .ok_or_else(|| Error::policy("empty JSON pointer"))?;
    if !current.is_object() {
        return Err(Error::policy(format!(
            "cannot set {pointer}: parent is not an object"
        )));
    }
    if current.get(*last).and_then(Value::as_str) == Some(expected) {
        return Ok(false);
    }
    current[*last] = json!(expected);
    Ok(true)
}

fn format_json(value: &Value) -> Result<String> {
    let mut output = serde_json::to_string_pretty(value)
        .map_err(|error| Error::policy(format!("cannot serialize settings: {error}")))?;
    output.push('\n');
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_specifier_matching() {
        assert!(specifier_covers(None, Some("ls")));
        assert!(specifier_covers(Some("*"), Some("anything")));
        assert!(specifier_covers(Some("ls:*"), Some("ls:*")));
        assert!(specifier_covers(
            Some("domain:*"),
            Some("domain:example.com")
        ));
        assert!(!specifier_covers(Some("rm:*"), Some("ls:*")));
        assert!(specifier_covers(
            Some("mcp__*"),
            Some("mcp__github__search")
        ));
        assert!(specifier_covers(
            Some("mcp__github__*"),
            Some("mcp__github__search")
        ));
        assert!(specifier_covers(
            Some("mcp__github"),
            Some("mcp__github__search")
        ));
        assert!(!specifier_covers(
            Some("mcp__github"),
            Some("mcp__github2__search")
        ));
    }

    #[test]
    fn deny_specifier_matching_covers_mcp_servers() {
        assert!(mcp_specifier_covers_server(Some("mcp__*"), "github"));
        assert!(mcp_specifier_covers_server(
            Some("mcp__github__*"),
            "github"
        ));
        assert!(mcp_specifier_covers_server(Some("mcp__github"), "github"));
        assert!(mcp_specifier_covers_server(
            Some("mcp__my_github__*"),
            "my github"
        ));
        assert!(!mcp_specifier_covers_server(
            Some("mcp__github__*"),
            "github2"
        ));
        assert!(!mcp_specifier_covers_server(
            Some("mcp__github__search"),
            "github"
        ));
    }

    #[test]
    fn url_redaction_removes_credentials_and_paths() {
        assert_eq!(
            redact_url("https://user:pass@example.com/mcp?token=secret"),
            "example.com"
        );
    }

    #[test]
    fn json_array_helpers_are_safe() {
        let mut value = json!({"permissions": {"allow": ["Bash"]}});
        assert!(remove_from_array(&mut value, "/permissions/allow", "Bash"));
        assert!(!remove_from_array(&mut value, "/permissions/allow", "Bash"));
        assert!(ensure_array_contains(&mut value, "/permissions/deny", "Bash").unwrap());
        assert!(!ensure_array_contains(&mut value, "/permissions/deny", "Bash").unwrap());
    }
}
