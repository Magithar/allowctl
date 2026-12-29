use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use allowctl_core::discovery::{
    git_root, linked_worktrees, main_worktree, managed_preference_profiles, push_unique_source,
    DiscoveryContext,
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
use toml::Value;
use toml_edit::{value, DocumentMut, Item, Table, Value as TomlItemValue};

use crate::risk::{classify_approval_policy, classify_sandbox_mode, classify_trust_level};
use crate::{AdapterCapabilities, AgentAdapter};

pub struct CodexAdapter;

impl AgentAdapter for CodexAdapter {
    fn agent(&self) -> AgentId {
        AgentId::Codex
    }

    fn display_name(&self) -> &'static str {
        "OpenAI Codex"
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
                "mutates approval and sandbox policy, project trust, MCP enabled flags, and writable roots"
                    .to_string(),
                "does not revoke OAuth credentials, sessions, plugins, or admin requirements".to_string(),
            ],
        }
    }

    fn scan(&self, ctx: &DiscoveryContext) -> Result<AgentScan> {
        scan_codex(ctx)
    }

    fn plan(
        &self,
        ctx: &DiscoveryContext,
        scan: &AgentScan,
        profile: Profile,
        selection: &Selection,
    ) -> Result<EditPlan> {
        plan_codex(ctx, scan, profile, selection)
    }
}

/// Describes a trusted project whose settings allowctl did not load.
const OTHER_PROJECT: &str = "Codex settings in trusted project";

fn scan_codex(ctx: &DiscoveryContext) -> Result<AgentScan> {
    let user_path = ctx.codex_user_config();
    let mut warnings = Vec::new();
    let mut sources = Vec::new();
    let mut parsed: Vec<(ConfigSource, Value)> = Vec::new();
    let mut had_errors = false;

    let mut user_source = ctx.source(
        AgentId::Codex,
        user_path.clone(),
        Scope::User,
        SourceFormat::Toml,
        true,
        None,
    );
    let mut user_value = None;

    if user_source.exists && user_source.readable {
        match fsutil::read_to_string(&user_path)
            .and_then(|content| parse_toml(&user_path, &content))
        {
            Ok(value) => {
                user_value = Some(value.clone());
                parsed.push((user_source.clone(), value));
            }
            Err(error) => {
                user_source.readable = false;
                user_source.error = Some(error.to_string());
                warnings.push(format!("could not parse {}: {error}", user_path.display()));
                had_errors = true;
            }
        }
    } else if let Some(error) = &user_source.error {
        warnings.push(format!("could not read {}: {error}", user_path.display()));
        had_errors = true;
    }
    push_unique_source(&mut sources, user_source.clone());

    let trusted = user_value
        .as_ref()
        .map(trusted_projects)
        .unwrap_or_default();

    let layers = project_layers(ctx, &trusted);
    for path in &layers.ignored {
        warnings.push(format!(
            "{} exists but its project is not trusted; Codex ignores it and allowctl did not load it",
            path.display()
        ));
    }
    for project_path in layers.loaded {
        if fsutil::same_file(&project_path, &user_path) {
            continue;
        }
        let mut source = ctx.source(
            AgentId::Codex,
            project_path.clone(),
            Scope::Project,
            SourceFormat::Toml,
            true,
            None,
        );
        if source.readable {
            match fsutil::read_to_string(&project_path)
                .and_then(|content| parse_toml(&project_path, &content))
            {
                Ok(project_value) => {
                    parsed.push((source.clone(), project_value));
                    warnings.push(format!(
                        "loaded trusted project configuration {}; Codex merges this layer over user configuration",
                        project_path.display()
                    ));
                }
                Err(error) => {
                    source.readable = false;
                    source.error = Some(error.to_string());
                    warnings.push(format!(
                        "could not parse {}: {error}",
                        project_path.display()
                    ));
                    had_errors = true;
                }
            }
        }
        push_unique_source(&mut sources, source);
    }

    // System config sits below the user file; legacy managed config overrides
    // everything. Both are read-only to allowctl.
    let mut layer_unknowns = Vec::new();
    if let Some(dir) = &ctx.codex_system_dir {
        for (file, scope) in [
            ("config.toml", Scope::System),
            ("managed_config.toml", Scope::Managed),
        ] {
            let path = dir.join(file);
            if !path.exists() {
                continue;
            }
            let mut source = ctx.source(
                AgentId::Codex,
                path.clone(),
                scope,
                SourceFormat::Toml,
                false,
                Some("system and managed Codex configuration is read-only"),
            );
            match fsutil::read_to_string(&path).and_then(|content| parse_toml(&path, &content)) {
                Ok(value) => parsed.push((source.clone(), value)),
                Err(error) => {
                    source.readable = false;
                    source.error = Some(error.to_string());
                    had_errors = true;
                    layer_unknowns.push(
                        UnknownAccess::new(
                            format!("Unreadable Codex {} configuration", scope),
                            Some(path.clone()),
                            "this layer applies to every session but could not be read",
                            RiskLevel::High,
                        )
                        .bypassing_policy(),
                    );
                }
            }
            push_unique_source(&mut sources, source);
        }
    }
    for profile in managed_preference_profiles(ctx, "com.openai.codex") {
        layer_unknowns.push(
            UnknownAccess::new(
                "MDM-delivered Codex managed configuration or requirements",
                Some(profile),
                "allowctl cannot read configuration profiles, so effective permissions cannot be established",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
    }

    parsed.sort_by_key(|(source, _)| source.precedence);

    let mut permissions = Vec::new();
    let mut findings = Vec::new();
    let mut unknown_access = Vec::new();
    let mut settings = BTreeMap::new();
    let mut mcp_count = 0usize;
    let mut plugin_count = 0usize;
    let mut hook_count = 0usize;
    let mut has_notify = false;
    let mut has_permissions_profiles = false;
    let mut has_profile = false;
    let mut has_shell_env_policy = false;
    let mut has_network = false;
    let mut effective_approval: Option<(String, u16, PathBuf)> = None;
    let mut effective_reviewer: Option<(String, u16, PathBuf)> = None;
    let mut effective_sandbox: Option<(String, u16, PathBuf)> = None;
    let mut effective_network: Option<(bool, u16, PathBuf)> = None;
    let mut effective_permissions: Option<(String, u16, PathBuf)> = None;
    let mut effective_web_search: Option<(String, u16, PathBuf)> = None;
    let mut setting_sources_early: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut rule_dirs = vec![ctx.codex_home.join("rules")];

    for (source, root) in &parsed {
        let Some(table) = root.as_table() else {
            warnings.push(format!(
                "{} is not a TOML table; it was ignored",
                source.path.display()
            ));
            continue;
        };

        if let Some(raw) = table.get("approval_policy").and_then(Value::as_str) {
            permissions.push(codex_rule(
                source,
                "approval_policy",
                "approval_policy",
                raw,
                classify_approval_policy(raw),
            ));
            if effective_approval
                .as_ref()
                .is_none_or(|(_, precedence, _)| source.precedence >= *precedence)
            {
                effective_approval =
                    Some((raw.to_string(), source.precedence, source.path.clone()));
            }
        }

        if let Some(raw) = table.get("approvals_reviewer").and_then(Value::as_str) {
            if raw != "user" {
                permissions.push(codex_rule(
                    source,
                    "approvals_reviewer",
                    "approvals_reviewer",
                    raw,
                    reviewer_risk(),
                ));
            }
            if effective_reviewer
                .as_ref()
                .is_none_or(|(_, precedence, _)| source.precedence >= *precedence)
            {
                effective_reviewer =
                    Some((raw.to_string(), source.precedence, source.path.clone()));
            }
        }

        if let Some(raw) = table.get("sandbox_mode").and_then(Value::as_str) {
            permissions.push(codex_rule(
                source,
                "sandbox_mode",
                "sandbox_mode",
                raw,
                classify_sandbox_mode(raw),
            ));
            if effective_sandbox
                .as_ref()
                .is_none_or(|(_, precedence, _)| source.precedence >= *precedence)
            {
                effective_sandbox = Some((raw.to_string(), source.precedence, source.path.clone()));
            }
        }

        // `default_permissions` selects a permissions profile that replaces
        // `sandbox_mode` and `[sandbox_workspace_write]` when both are present.
        if let Some(raw) = table.get("default_permissions").and_then(Value::as_str) {
            permissions.push(codex_rule(
                source,
                "default_permissions",
                "default_permissions",
                raw,
                classify_sandbox_mode(&permissions_profile_sandbox(raw)),
            ));
            if effective_permissions
                .as_ref()
                .is_none_or(|(_, precedence, _)| source.precedence >= *precedence)
            {
                effective_permissions =
                    Some((raw.to_string(), source.precedence, source.path.clone()));
            }
        }
        if source.scope == Scope::Project {
            if let Some(dir) = source.path.parent() {
                rule_dirs.push(dir.join("rules"));
            }
        }

        if let Some(sandbox) = table
            .get("sandbox_workspace_write")
            .and_then(Value::as_table)
        {
            if let Some(enabled) = sandbox.get("network_access").and_then(Value::as_bool) {
                has_network = true;
                if enabled {
                    permissions.push(PermissionRule::new(
                        AgentId::Codex,
                        Effect::Allow,
                        "network_access",
                        "network_access",
                        None,
                        "sandbox_workspace_write.network_access",
                        source.path.clone(),
                        source.scope,
                        source.mutable,
                        RiskAssessment::new(
                            RiskLevel::High,
                            RiskCategory::NetworkEgress,
                            "workspace-write sandbox permits outbound network access",
                        ),
                    ));
                }
                if effective_network
                    .as_ref()
                    .is_none_or(|(_, precedence, _)| source.precedence >= *precedence)
                {
                    effective_network = Some((enabled, source.precedence, source.path.clone()));
                }
            }
            if let Some(roots) = sandbox.get("writable_roots").and_then(Value::as_array) {
                for root in roots {
                    if let Some(path) = root.as_str() {
                        permissions.push(PermissionRule::new(
                            AgentId::Codex,
                            Effect::Allow,
                            "writable_root",
                            "writable_root",
                            Some(path.to_string()),
                            path,
                            source.path.clone(),
                            source.scope,
                            source.mutable,
                            RiskAssessment::new(
                                RiskLevel::High,
                                RiskCategory::FileWrite,
                                format!("additional writable root: {path}"),
                            ),
                        ));
                    }
                }
            }
        }

        if let Some(projects) = table.get("projects").and_then(Value::as_table) {
            for (project, project_value) in projects {
                let Some(trust) = project_value
                    .as_table()
                    .and_then(|table| table.get("trust_level"))
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                if trust == "trusted" {
                    permissions.push(PermissionRule::new(
                        AgentId::Codex,
                        Effect::Allow,
                        "trust_level",
                        "trust_level",
                        Some(project.clone()),
                        // The id comes from this, so it names the folder:
                        // "trusted" would give every folder the same one.
                        project,
                        source.path.clone(),
                        source.scope,
                        source.mutable,
                        classify_trust_level(trust),
                    ));
                }
            }
        }

        if let Some(servers) = table.get("mcp_servers").and_then(Value::as_table) {
            for (name, server) in servers {
                let Some(server) = server.as_table() else {
                    continue;
                };
                mcp_count += 1;
                let label = redact::text(name);
                let enabled = server
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let env_count = server
                    .get("env")
                    .and_then(Value::as_table)
                    .map(|table| table.len())
                    .unwrap_or(0);
                let transport = server
                    .get("command")
                    .and_then(Value::as_str)
                    .map(short_executable)
                    .or_else(|| server.get("url").and_then(Value::as_str).map(redact_url))
                    .unwrap_or_else(|| "unknown transport".to_string());
                let (level, reason) = if enabled {
                    (
                        RiskLevel::High,
                        format!(
                            "MCP server '{label}' is enabled via {transport}{}",
                            if env_count > 0 {
                                format!(" with {env_count} environment variable(s)")
                            } else {
                                String::new()
                            }
                        ),
                    )
                } else {
                    (RiskLevel::Low, format!("MCP server '{label}' is disabled"))
                };
                let mut rule = PermissionRule::new(
                    AgentId::Codex,
                    Effect::Allow,
                    "mcp_server",
                    "mcp_server",
                    Some(name.clone()),
                    name,
                    source.path.clone(),
                    source.scope,
                    source.mutable,
                    RiskAssessment::new(level, RiskCategory::McpServer, reason.clone()),
                );
                rule.effective = enabled;
                rule.mcp_server = Some(McpServerState {
                    enabled,
                    trusted: false,
                });
                if enabled {
                    findings.push(Finding::new(
                        AgentId::Codex,
                        level,
                        RiskCategory::McpServer,
                        format!("MCP server '{label}' is enabled"),
                        format!("{reason}. {}", source.path.display()),
                        vec![rule.id.clone()],
                        Some(source.path.clone()),
                        source.mutable,
                    ));
                    unknown_access.push(UnknownAccess::new(
                        format!("MCP server '{label}' tool surface"),
                        Some(source.path.clone()),
                        "MCP tools are dynamic and are not individually enumerated in configuration",
                        RiskLevel::High,
                    ));
                }
                permissions.push(rule);
            }
        }

        if let Some(plugins) = table.get("plugins").and_then(Value::as_table) {
            for (name, plugin) in plugins {
                let Some(plugin) = plugin.as_table() else {
                    continue;
                };
                let enabled = plugin
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !enabled {
                    continue;
                }
                plugin_count += 1;
                let label = redact::text(name);
                let mut rule = PermissionRule::new(
                    AgentId::Codex,
                    Effect::Allow,
                    "plugin",
                    "plugin",
                    Some(name.clone()),
                    name,
                    source.path.clone(),
                    source.scope,
                    source.mutable,
                    RiskAssessment::new(
                        RiskLevel::Medium,
                        RiskCategory::Plugin,
                        format!("plugin '{label}' is enabled and can contribute tools"),
                    ),
                );
                rule.effective = true;
                findings.push(Finding::new(
                    AgentId::Codex,
                    RiskLevel::Medium,
                    RiskCategory::Plugin,
                    format!("plugin '{label}' is enabled"),
                    format!(
                        "plugins can add tools and MCP servers outside approval and sandbox settings ({})",
                        source.path.display()
                    ),
                    vec![rule.id.clone()],
                    Some(source.path.clone()),
                    source.mutable,
                ));
                permissions.push(rule);
            }
        }

        if let Some(hooks) = table.get("hooks") {
            let count = count_hooks(hooks);
            if count > 0 {
                hook_count += count;
            }
        }
        if table.get("notify").is_some() {
            has_notify = true;
        }
        if table.get("permissions").is_some() {
            has_permissions_profiles = true;
        }
        if table.get("profile").and_then(Value::as_str).is_some() {
            has_profile = true;
        }
        if table.get("shell_environment_policy").is_some() {
            has_shell_env_policy = true;
        }
        if let Some(mode) = web_search_mode(table) {
            if effective_web_search
                .as_ref()
                .is_none_or(|(_, precedence, _)| source.precedence >= *precedence)
            {
                effective_web_search = Some((mode, source.precedence, source.path.clone()));
            }
        }
    }

    mark_codex_overrides(&mut permissions);

    for rule in permissions
        .iter()
        .filter(|rule| rule.is_grant() && rule.risk.level.is_at_least(RiskLevel::High))
    {
        if matches!(rule.pool.as_str(), "mcp_server" | "plugin") {
            continue;
        }
        findings.push(Finding::new(
            AgentId::Codex,
            rule.risk.level,
            rule.risk.category,
            format!(
                "{} {} setting is permissive",
                rule.risk.level.label(),
                rule.tool
            ),
            format!("{}. {}", rule.display, rule.risk.reasons.join("; ")),
            vec![rule.id.clone()],
            Some(rule.source_path.clone()),
            rule.controllable,
        ));
    }

    if let Some((raw, precedence, path)) = &effective_permissions {
        warnings.push(format!(
            "default_permissions = {} in {} overrides sandbox_mode; allowctl does not edit permission profiles",
            redact::text(raw),
            path.display()
        ));
        effective_sandbox = Some((permissions_profile_sandbox(raw), *precedence, path.clone()));
        settings.insert("default_permissions".to_string(), raw.clone());
    }

    // Codex defaults to the cached index, except under a full-access sandbox.
    let web_search = match &effective_web_search {
        Some((mode, _, path)) => {
            setting_sources_early.insert("web_search".to_string(), path.clone());
            mode.clone()
        }
        None if effective_sandbox
            .as_ref()
            .is_some_and(|(mode, _, _)| mode == "danger-full-access") =>
        {
            "live".to_string()
        }
        None => "cached".to_string(),
    };
    settings.insert("web_search".to_string(), web_search);

    if let Some(dir) = &ctx.codex_system_dir {
        check_requirements(
            &dir.join("requirements.toml"),
            &mut settings,
            &mut effective_sandbox,
            &mut layer_unknowns,
        );
    }

    collect_profiles(ctx, &mut permissions, &mut layer_unknowns);
    other_trusted_projects(ctx, &trusted, &mut layer_unknowns);
    unknown_access.extend(layer_unknowns);

    for dir in &rule_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("rules"))
            .collect();
        files.sort();
        for file in files {
            let raw = file
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_default();
            let mut rule = PermissionRule::new(
                AgentId::Codex,
                Effect::Allow,
                "exec_policy_rules",
                "exec_policy_rules",
                Some(file.display().to_string()),
                raw,
                file.clone(),
                Scope::User,
                false,
                RiskAssessment::new(
                    RiskLevel::High,
                    RiskCategory::ShellExecution,
                    "Codex execution-policy rules can pre-approve commands; allowctl does not parse or edit them",
                ),
            );
            rule.effective = true;
            permissions.push(rule);
        }
    }

    let mut setting_sources = setting_sources_early;
    match &effective_approval {
        Some((value, _, path)) => {
            settings.insert("approval_policy".to_string(), value.clone());
            setting_sources.insert("approval_policy".to_string(), path.clone());
        }
        None => {
            settings.insert("approval_policy".to_string(), "(unset)".to_string());
            if user_source.exists {
                unknown_access.push(UnknownAccess::new(
                    "Codex approval policy is not explicitly configured",
                    Some(user_path.clone()),
                    "the effective default depends on the Codex version and managed requirements",
                    RiskLevel::Medium,
                ));
            }
        }
    }
    if let Some((value, _, path)) = &effective_reviewer {
        settings.insert("approvals_reviewer".to_string(), value.clone());
        setting_sources.insert("approvals_reviewer".to_string(), path.clone());
    }
    match &effective_sandbox {
        Some((value, _, path)) => {
            settings.insert("sandbox_mode".to_string(), value.clone());
            setting_sources.insert("sandbox_mode".to_string(), path.clone());
        }
        None => {
            settings.insert("sandbox_mode".to_string(), "(unset)".to_string());
            if user_source.exists {
                unknown_access.push(UnknownAccess::new(
                    "Codex sandbox mode is not explicitly configured",
                    Some(user_path.clone()),
                    "the effective default depends on the Codex version and managed requirements",
                    RiskLevel::Medium,
                ));
            }
        }
    }
    if has_network {
        settings.insert(
            "network_access".to_string(),
            effective_network
                .as_ref()
                .map(|(enabled, _, _)| enabled.to_string())
                .unwrap_or_else(|| "(unset)".to_string()),
        );
        if let Some((_, _, path)) = &effective_network {
            setting_sources.insert("network_access".to_string(), path.clone());
        }
    }
    if mcp_count > 0 {
        settings.insert("mcp_servers".to_string(), mcp_count.to_string());
    }
    if plugin_count > 0 {
        settings.insert("plugins".to_string(), plugin_count.to_string());
    }
    if hook_count > 0 {
        settings.insert("hooks".to_string(), hook_count.to_string());
    }

    let installed = ctx.codex_home.exists() || user_source.exists;
    if installed {
        unknown_access.push(UnknownAccess::new(
            "OAuth credentials and existing Codex sessions",
            Some(ctx.codex_home.join("auth.json")),
            "allowctl does not read, modify, or revoke credentials or sessions",
            RiskLevel::High,
        ));
        unknown_access.push(UnknownAccess::new(
            "Runtime flags and one-off approvals",
            None,
            "launch flags and session state are not visible in configuration",
            RiskLevel::Medium,
        ));
    }
    if hook_count > 0 {
        unknown_access.push(
            UnknownAccess::new(
                format!("{hook_count} configured Codex hook command(s)"),
                None,
                "hooks can execute arbitrary commands and are not modified by allowctl",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
    }
    if has_notify {
        unknown_access.push(UnknownAccess::new(
            "Codex notify command",
            Some(user_path.clone()),
            "the notify command runs a local executable outside approval and sandbox policy",
            RiskLevel::High,
        ));
    }
    if has_permissions_profiles {
        unknown_access.push(
            UnknownAccess::new(
                "Codex beta permission profiles",
                Some(user_path.clone()),
                "permissions tables are not modeled by allowctl and were not changed",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
    }
    if has_profile {
        unknown_access.push(UnknownAccess::new(
            "Codex profile configuration",
            Some(ctx.codex_home.clone()),
            "profile-specific config files are not scanned by this build",
            RiskLevel::Medium,
        ));
    }
    if has_shell_env_policy {
        unknown_access.push(UnknownAccess::new(
            "Codex shell environment policy",
            Some(user_path.clone()),
            "environment injection rules are not modeled by allowctl",
            RiskLevel::Medium,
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
        agent: AgentId::Codex,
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

/// `web_search` as configured in one layer, including the legacy feature flags.
fn web_search_mode(table: &toml::map::Map<String, Value>) -> Option<String> {
    if let Some(mode) = table.get("web_search").and_then(Value::as_str) {
        return Some(mode.to_string());
    }
    let features = table.get("features").and_then(Value::as_table)?;
    if features.get("web_search_request").and_then(Value::as_bool) == Some(true) {
        Some("live".to_string())
    } else if features.get("web_search_cached").and_then(Value::as_bool) == Some(true) {
        Some("cached".to_string())
    } else {
        None
    }
}

/// Managed requirements constrain which values Codex accepts. When they rule
/// out the values allowctl writes, or pin a permissions profile, the effective
/// policy is not the one in the user file.
fn check_requirements(
    path: &std::path::Path,
    settings: &mut BTreeMap<String, String>,
    effective_sandbox: &mut Option<(String, u16, PathBuf)>,
    unknown_access: &mut Vec<UnknownAccess>,
) {
    if !path.exists() {
        return;
    }
    let value = match fsutil::read_to_string(path)
        .and_then(|content| parse_toml(&path.to_path_buf(), &content))
    {
        Ok(value) => value,
        Err(_) => {
            unknown_access.push(
                UnknownAccess::new(
                    "Unreadable Codex requirements.toml",
                    Some(path.to_path_buf()),
                    "managed requirements exist but could not be read",
                    RiskLevel::High,
                )
                .bypassing_policy(),
            );
            return;
        }
    };
    settings.insert("requirements".to_string(), path.display().to_string());
    let allows = |key: &str, wanted: &str| {
        value
            .get(key)
            .and_then(Value::as_array)
            .is_none_or(|items| items.iter().any(|item| item.as_str() == Some(wanted)))
    };
    if !allows("allowed_approval_policies", "on-request")
        || !allows("allowed_sandbox_modes", "read-only")
    {
        unknown_access.push(
            UnknownAccess::new(
                "Codex requirements.toml rejects the restricted policy",
                Some(path.to_path_buf()),
                "allowed_approval_policies or allowed_sandbox_modes excludes on-request or read-only, so Codex will not run with the values allowctl writes",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
    }
    if let Some(profile) = value.get("default_permissions").and_then(Value::as_str) {
        *effective_sandbox = Some((
            permissions_profile_sandbox(profile),
            Scope::Managed.precedence(),
            path.to_path_buf(),
        ));
        settings.insert("default_permissions".to_string(), profile.to_string());
    }
}

/// `$CODEX_HOME/<name>.config.toml` files apply only when Codex is launched with
/// `--profile <name>`. They are configured, not effective, access: reported as
/// residual so a restricted default cannot hide a permissive profile.
fn collect_profiles(
    ctx: &DiscoveryContext,
    permissions: &mut Vec<PermissionRule>,
    unknown_access: &mut Vec<UnknownAccess>,
) {
    let Ok(entries) = std::fs::read_dir(&ctx.codex_home) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".config.toml"))
                .is_some_and(|name| !name.is_empty())
        })
        .collect();
    files.sort();
    for path in files {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".config.toml"))
            .unwrap_or_default()
            .to_string();
        let label = redact::text(&name);
        let table =
            match fsutil::read_to_string(&path).and_then(|content| parse_toml(&path, &content)) {
                Ok(Value::Table(table)) => table,
                _ => {
                    unknown_access.push(
                        UnknownAccess::new(
                            format!("Unreadable Codex profile '{label}'"),
                            Some(path.clone()),
                            "the profile applies with --profile but could not be read",
                            RiskLevel::High,
                        )
                        .bypassing_policy(),
                    );
                    continue;
                }
            };
        for (setting, risk) in looser_settings(&table) {
            let mut rule = PermissionRule::new(
                AgentId::Codex,
                Effect::Allow,
                "profile_override",
                "profile",
                Some(format!("{label}: {setting}")),
                format!("{name}: {setting}"),
                path.clone(),
                Scope::Profile,
                false,
                risk,
            );
            // Configured but inactive unless Codex is launched with --profile.
            rule.effective = false;
            permissions.push(rule);
        }
    }
}

/// Settings in a layer that would loosen a restricted Codex.
fn looser_settings(table: &toml::map::Map<String, Value>) -> Vec<(String, RiskAssessment)> {
    let mut grants: Vec<(String, RiskAssessment)> = Vec::new();
    if let Some(mode) = table.get("approval_policy").and_then(Value::as_str) {
        if mode != "on-request" {
            grants.push((
                format!("approval_policy {mode}"),
                classify_approval_policy(mode),
            ));
        }
    }
    if let Some(reviewer) = table.get("approvals_reviewer").and_then(Value::as_str) {
        if reviewer != "user" {
            grants.push((format!("approvals_reviewer {reviewer}"), reviewer_risk()));
        }
    }
    if let Some(mode) = table.get("sandbox_mode").and_then(Value::as_str) {
        if mode != "read-only" {
            grants.push((format!("sandbox_mode {mode}"), classify_sandbox_mode(mode)));
        }
    }
    if let Some(profile) = table.get("default_permissions").and_then(Value::as_str) {
        let mode = permissions_profile_sandbox(profile);
        if mode != "read-only" {
            grants.push((
                format!("default_permissions {profile}"),
                classify_sandbox_mode(&mode),
            ));
        }
    }
    if table
        .get("sandbox_workspace_write")
        .and_then(Value::as_table)
        .and_then(|sandbox| sandbox.get("network_access"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        grants.push((
            "network_access true".to_string(),
            RiskAssessment::new(
                RiskLevel::High,
                RiskCategory::NetworkEgress,
                "it enables sandbox network access",
            ),
        ));
    }
    if let Some(mode) =
        web_search_mode(table).filter(|mode| matches!(mode.as_str(), "live" | "indexed"))
    {
        grants.push((
            format!("web_search {mode}"),
            RiskAssessment::new(
                RiskLevel::High,
                RiskCategory::NetworkEgress,
                "it enables external web search",
            ),
        ));
    }
    if let Some(servers) = table.get("mcp_servers").and_then(Value::as_table) {
        for (server, config) in servers {
            let enabled = config
                .as_table()
                .and_then(|config| config.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if enabled {
                grants.push((
                    format!("mcp_server {}", redact::text(server)),
                    RiskAssessment::new(
                        RiskLevel::High,
                        RiskCategory::McpServer,
                        "it enables an MCP server",
                    ),
                ));
            }
        }
    }
    if table.get("hooks").is_some() {
        grants.push((
            "hooks".to_string(),
            RiskAssessment::new(RiskLevel::High, RiskCategory::Other, "it configures hooks"),
        ));
    }
    grants
}

/// Codex can send approval requests to a model instead of the user.
fn reviewer_risk() -> RiskAssessment {
    RiskAssessment::new(
        RiskLevel::High,
        RiskCategory::TrustBypass,
        "a model, not the user, answers Codex approval requests",
    )
}

/// `readonly` keeps projects trusted, and Codex layers a trusted project's own
/// settings over the user's. Those in other folders are neither loaded nor
/// edited here, so name the ones that would loosen the restrictions.
fn other_trusted_projects(
    ctx: &DiscoveryContext,
    trusted: &BTreeMap<String, String>,
    unknown_access: &mut Vec<UnknownAccess>,
) {
    let root = git_root(&ctx.cwd).unwrap_or_else(|| ctx.cwd.clone());
    let projects: BTreeSet<PathBuf> = trusted
        .iter()
        .filter(|(_, level)| *level == "trusted")
        .map(|(project, _)| PathBuf::from(project))
        .flat_map(|project| {
            let mut all = linked_worktrees(&project);
            all.push(project);
            all
        })
        .collect();
    for project in projects {
        let dir = project.join(".codex");
        let path = dir.join("config.toml");
        if !project.is_absolute()
            || fsutil::same_file(&project, &root)
            || fsutil::same_file(&path, &ctx.codex_user_config())
        {
            continue;
        }
        let looser = path.exists()
            && match fsutil::read_to_string(&path).and_then(|content| parse_toml(&path, &content)) {
                // `readonly` allows web search, and `off` stops trusting projects.
                Ok(Value::Table(table)) => looser_settings(&table)
                    .iter()
                    .any(|(setting, _)| !setting.starts_with("web_search")),
                _ => true,
            };
        let has_rules = std::fs::read_dir(dir.join("rules")).is_ok_and(|entries| {
            entries
                .flatten()
                .any(|entry| entry.path().extension().is_some_and(|ext| ext == "rules"))
        });
        if looser || has_rules {
            unknown_access.push(
                UnknownAccess::new(
                    format!("{OTHER_PROJECT} {}", project.display()),
                    Some(path),
                    "Codex applies this project's own settings over yours; run allowctl in that folder too, or use the off profile, which stops trusting projects",
                    RiskLevel::High,
                )
                .bypassing_policy(),
            );
        }
    }
}

/// Sandbox mode implied by a `default_permissions` profile name. Only the
/// built-in read-only profile is treated as read-only.
fn permissions_profile_sandbox(name: &str) -> String {
    match name {
        ":read-only" => "read-only".to_string(),
        ":workspace" => "workspace-write".to_string(),
        ":danger-full-access" => "danger-full-access".to_string(),
        other => format!("permissions profile {other}"),
    }
}

fn parse_toml(path: &PathBuf, content: &str) -> Result<Value> {
    toml::from_str(content).map_err(|error| Error::toml(path, error))
}

struct ProjectLayers {
    /// Trusted `.codex/config.toml` layers, from the project root down to the
    /// working directory; later entries take precedence.
    loaded: Vec<PathBuf>,
    /// Layers that exist but are skipped because the project is not trusted.
    ignored: Vec<PathBuf>,
}

/// Codex resolves the project root (the git checkout root, else the working
/// directory), checks trust for that root only, and then loads every
/// `.codex/config.toml` between the root and the working directory.
fn project_layers(ctx: &DiscoveryContext, trusted: &BTreeMap<String, String>) -> ProjectLayers {
    let root = git_root(&ctx.cwd).unwrap_or_else(|| ctx.cwd.clone());
    let mut paths: Vec<PathBuf> = ctx
        .cwd
        .ancestors()
        .take_while(|dir| dir.starts_with(&root))
        .map(|dir| dir.join(".codex").join("config.toml"))
        .filter(|path| path.exists())
        .collect();
    paths.reverse();
    // Codex trusts a linked worktree when it trusts the main checkout.
    if project_is_trusted(&root, trusted)
        || main_worktree(&root).is_some_and(|main| project_is_trusted(&main, trusted))
    {
        ProjectLayers {
            loaded: paths,
            ignored: Vec::new(),
        }
    } else {
        ProjectLayers {
            loaded: Vec::new(),
            ignored: paths,
        }
    }
}

fn trusted_projects(root: &Value) -> BTreeMap<String, String> {
    let mut trusted = BTreeMap::new();
    let Some(projects) = root.get("projects").and_then(Value::as_table) else {
        return trusted;
    };
    for (path, project) in projects {
        if let Some(level) = project
            .as_table()
            .and_then(|table| table.get("trust_level"))
            .and_then(Value::as_str)
        {
            trusted.insert(path.clone(), level.to_string());
        }
    }
    trusted
}

fn project_is_trusted(path: &std::path::Path, trusted: &BTreeMap<String, String>) -> bool {
    let direct = path.to_string_lossy().to_string();
    if trusted.get(&direct).map(String::as_str) == Some("trusted") {
        return true;
    }
    if let Ok(canonical) = std::fs::canonicalize(path) {
        let canonical_string = canonical.to_string_lossy().to_string();
        if trusted.get(&canonical_string).map(String::as_str) == Some("trusted") {
            return true;
        }
        for (key, level) in trusted {
            if level == "trusted"
                && std::fs::canonicalize(key)
                    .ok()
                    .is_some_and(|key| key == canonical)
            {
                return true;
            }
        }
    }
    false
}

fn codex_rule(
    source: &ConfigSource,
    pool: &str,
    tool: &str,
    raw: &str,
    risk: RiskAssessment,
) -> PermissionRule {
    PermissionRule::new(
        AgentId::Codex,
        Effect::Allow,
        pool,
        tool,
        Some(raw.to_string()),
        raw,
        source.path.clone(),
        source.scope,
        source.mutable,
        risk,
    )
}

fn mark_codex_overrides(permissions: &mut [PermissionRule]) {
    for tool in [
        "approval_policy",
        "approvals_reviewer",
        "sandbox_mode",
        "network_access",
        "trust_level",
        "mcp_server",
        "plugin",
    ] {
        let winner = permissions
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule.tool == tool)
            .max_by_key(|(index, rule)| (rule.precedence, u16::MAX - *index as u16))
            .map(|(_, rule)| (rule.id.clone(), rule.specifier.clone()));
        let Some((winner_id, winner_specifier)) = winner else {
            continue;
        };
        for rule in permissions.iter_mut() {
            if rule.tool != tool || rule.id == winner_id {
                continue;
            }
            if matches!(tool, "trust_level" | "mcp_server" | "plugin")
                && rule.specifier != winner_specifier
            {
                continue;
            }
            rule.effective = false;
            rule.shadowed_by = Some(winner_id.clone());
        }
    }
}

/// How many hooks are set up. Anything there that doesn't look like a hook still
/// counts as one, so that it is never passed over.
fn count_hooks(value: &Value) -> usize {
    fn handlers(value: &Value) -> usize {
        match value {
            Value::Table(table) if table.contains_key("command") => 1,
            Value::Table(table) if table.get("type").is_some_and(Value::is_str) => 1,
            Value::Table(table) => table.values().map(handlers).sum(),
            Value::Array(items) => items.iter().map(handlers).sum(),
            _ => 0,
        }
    }
    handlers(value).max(count_toml_values(value).min(1))
}

fn count_toml_values(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.iter().map(count_toml_values).sum(),
        Value::Table(table) => table.values().map(count_toml_values).sum(),
        Value::String(_) => 1,
        _ => 0,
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
    host.rsplit('@').next().unwrap_or(host).to_string()
}

// Planning

struct WritableSource {
    source: ConfigSource,
    original: String,
    doc: DocumentMut,
}

fn plan_codex(
    ctx: &DiscoveryContext,
    scan: &AgentScan,
    profile: Profile,
    selection: &Selection,
) -> Result<EditPlan> {
    let mut plan = EditPlan::new(AgentId::Codex, profile);
    let user_path = ctx.codex_user_config();

    let mut writable = Vec::new();
    let user_original = fsutil::read_optional_string(&user_path)?;
    let mut trusted = BTreeMap::new();
    if let Some(original) = &user_original {
        let value = parse_toml(&user_path, original)?;
        trusted = trusted_projects(&value);
    }

    let mut specs: Vec<(PathBuf, Scope)> = Vec::new();
    specs.push((user_path.clone(), Scope::User));
    for path in project_layers(ctx, &trusted).loaded {
        if !fsutil::same_file(&path, &user_path) {
            specs.push((path, Scope::Project));
        }
    }

    for (path, scope) in specs {
        if !path.exists() {
            continue;
        }
        if fsutil::is_symlink(&path) {
            plan.warnings.push(format!(
                "{} is a symbolic link and will not be modified",
                path.display()
            ));
            continue;
        }
        let original = fsutil::read_to_string(&path)?;
        let doc = original
            .parse::<DocumentMut>()
            .map_err(|error| Error::toml_message(&path, error.message(), error.span()))?;
        writable.push(WritableSource {
            source: ctx.source(AgentId::Codex, path, scope, SourceFormat::Toml, true, None),
            original,
            doc,
        });
    }

    let stops_trusting = profile == Profile::Off && matches!(selection, Selection::All);
    for unknown in &scan.coverage.unknown_access {
        if stops_trusting && unknown.description.starts_with(OTHER_PROJECT) {
            continue;
        }
        plan.skipped.push(SkippedAccess {
            description: unknown.description.clone(),
            source: unknown.source.clone(),
            reason: unknown.reason.clone(),
        });
    }

    if let Some(name) = scan.settings.get("default_permissions") {
        plan.warnings.push(format!(
            "default_permissions = {} overrides sandbox_mode; the sandbox will not be read-only until it is removed",
            redact::text(name)
        ));
    }

    if writable.is_empty() {
        plan.already_compliant = false;
        plan.warnings.push(
            "no writable Codex configuration was found; no restrictions were applied".to_string(),
        );
        return Ok(plan);
    }

    let selected: Vec<PermissionRule> = scan
        .permissions
        .iter()
        .filter(|rule| rule.is_grant())
        .filter(|rule| selection.includes(rule))
        .cloned()
        .collect();

    let mut checks = Vec::new();

    for item in writable.iter_mut() {
        let mut summary = Vec::new();

        if matches!(selection, Selection::All) {
            // Current Codex rejects `untrusted` and refuses to load the config, so
            // both profiles rely on prompts plus the read-only sandbox.
            let approval = "on-request";
            if set_top_string(&mut item.doc, "approval_policy", approval)? {
                summary.push(format!("set approval_policy = {approval}"));
            }
            // Codex asks the user unless a layer says otherwise.
            if item.doc.contains_key("approvals_reviewer")
                || (item.source.scope == Scope::User
                    && scan.settings.contains_key("approvals_reviewer"))
            {
                if set_top_string(&mut item.doc, "approvals_reviewer", "user")? {
                    summary.push("set approvals_reviewer = user".to_string());
                }
                checks.push(Check::TomlPathEquals {
                    path: item.source.path.clone(),
                    segments: vec!["approvals_reviewer".to_string()],
                    expected: "user".to_string(),
                });
            }
            if set_top_string(&mut item.doc, "sandbox_mode", "read-only")? {
                summary.push("set sandbox_mode = read-only".to_string());
            }
            if set_network_access(&mut item.doc, false)? {
                summary.push("set sandbox_workspace_write.network_access = false".to_string());
            }
            checks.push(Check::TomlPathEquals {
                path: item.source.path.clone(),
                segments: vec!["approval_policy".to_string()],
                expected: approval.to_string(),
            });
            checks.push(Check::TomlPathEquals {
                path: item.source.path.clone(),
                segments: vec!["sandbox_mode".to_string()],
                expected: "read-only".to_string(),
            });
            checks.push(Check::TomlPathEquals {
                path: item.source.path.clone(),
                segments: vec![
                    "sandbox_workspace_write".to_string(),
                    "network_access".to_string(),
                ],
                expected: "false".to_string(),
            });

            if remove_writable_roots(&mut item.doc)? {
                summary.push("remove sandbox_workspace_write.writable_roots".to_string());
            }
            let disabled = disable_mcp_servers(&mut item.doc)?;
            if !disabled.is_empty() {
                summary.push(format!("disable {} MCP server(s)", disabled.len()));
            }
            if profile == Profile::Off {
                let untrusted = untrust_projects(&mut item.doc)?;
                if !untrusted.is_empty() {
                    summary.push(format!(
                        "mark {} trusted project(s) untrusted",
                        untrusted.len()
                    ));
                }
            }
        } else if matches!(selection, Selection::Forget(_)) {
            let mut folders = Vec::new();
            for rule in &selected {
                if rule.pool == "trust_level" && rule.source_path == item.source.path {
                    if let Some(project) = &rule.specifier {
                        if forget_project(&mut item.doc, project) {
                            folders.push(Needle::new(project, redact::text(project)));
                        }
                    }
                }
            }
            if !folders.is_empty() {
                summary.push(format!(
                    "stop trusting {} folder(s) that are gone",
                    folders.len()
                ));
                checks.push(Check::CodexFoldersNotTrusted {
                    path: item.source.path.clone(),
                    folders,
                });
            }
        } else {
            for rule in &selected {
                if rule.source_path != item.source.path {
                    continue;
                }
                let changed = apply_selected(item, rule, &mut checks)?;
                if let Some(changed) = changed {
                    summary.push(changed);
                } else if !matches!(
                    rule.pool.as_str(),
                    "approval_policy"
                        | "approvals_reviewer"
                        | "sandbox_mode"
                        | "network_access"
                        | "writable_root"
                        | "trust_level"
                        | "mcp_server"
                        | "plugin"
                ) {
                    plan.skipped.push(SkippedAccess {
                        description: format!("{} [{}]", rule.display, rule.id),
                        source: Some(rule.source_path.clone()),
                        reason: "this grant is not editable by the Codex adapter".to_string(),
                    });
                }
            }
        }

        let after = item.doc.to_string();
        validate_document(&item.source.path, &after)?;
        if after != item.original {
            plan.actions.push(FileAction {
                path: item.source.path.clone(),
                scope: item.source.scope,
                format: SourceFormat::Toml,
                before: Some(item.original.clone()),
                after: after.clone(),
                expected_hash: Some(fsutil::sha256_hex(item.original.as_bytes())),
                summary,
            });
        }
    }

    for rule in &selected {
        if !writable
            .iter()
            .any(|item| item.source.path == rule.source_path)
        {
            plan.skipped.push(SkippedAccess {
                description: format!("{} [{}]", rule.display, rule.id),
                source: Some(rule.source_path.clone()),
                reason: "grant is stored in a source that allowctl does not modify".to_string(),
            });
        }
    }

    plan.checks = checks;
    plan.already_compliant = plan.actions.is_empty();
    Ok(plan)
}

fn apply_selected(
    item: &mut WritableSource,
    rule: &PermissionRule,
    checks: &mut Vec<Check>,
) -> Result<Option<String>> {
    match rule.pool.as_str() {
        "approval_policy" => {
            set_top_string(&mut item.doc, "approval_policy", "on-request")?;
            checks.push(Check::TomlPathEquals {
                path: item.source.path.clone(),
                segments: vec!["approval_policy".to_string()],
                expected: "on-request".to_string(),
            });
            Ok(Some("set approval_policy = on-request".to_string()))
        }
        "approvals_reviewer" => {
            set_top_string(&mut item.doc, "approvals_reviewer", "user")?;
            checks.push(Check::TomlPathEquals {
                path: item.source.path.clone(),
                segments: vec!["approvals_reviewer".to_string()],
                expected: "user".to_string(),
            });
            Ok(Some("set approvals_reviewer = user".to_string()))
        }
        "sandbox_mode" => {
            set_top_string(&mut item.doc, "sandbox_mode", "read-only")?;
            checks.push(Check::TomlPathEquals {
                path: item.source.path.clone(),
                segments: vec!["sandbox_mode".to_string()],
                expected: "read-only".to_string(),
            });
            Ok(Some("set sandbox_mode = read-only".to_string()))
        }
        "network_access" => {
            set_network_access(&mut item.doc, false)?;
            checks.push(Check::TomlPathEquals {
                path: item.source.path.clone(),
                segments: vec![
                    "sandbox_workspace_write".to_string(),
                    "network_access".to_string(),
                ],
                expected: "false".to_string(),
            });
            Ok(Some(
                "set sandbox_workspace_write.network_access = false".to_string(),
            ))
        }
        "writable_root" => {
            let removed = remove_writable_root(&mut item.doc, &rule.raw)?;
            if removed {
                checks.push(Check::TomlArrayExcludes {
                    path: item.source.path.clone(),
                    segments: vec![
                        "sandbox_workspace_write".to_string(),
                        "writable_roots".to_string(),
                    ],
                    needle: Needle::new(&rule.raw, rule.display.clone()),
                });
                Ok(Some(format!("remove writable root {}", rule.display)))
            } else {
                Ok(None)
            }
        }
        "trust_level" => {
            let Some(project) = &rule.specifier else {
                return Ok(None);
            };
            let changed = set_project_trust(&mut item.doc, project, "untrusted")?;
            checks.push(Check::TomlPathEquals {
                path: item.source.path.clone(),
                segments: vec![
                    "projects".to_string(),
                    project.clone(),
                    "trust_level".to_string(),
                ],
                expected: "untrusted".to_string(),
            });
            Ok(changed.then(|| format!("mark project {} untrusted", redact::text(project))))
        }
        "mcp_server" => {
            let Some(name) = &rule.specifier else {
                return Ok(None);
            };
            let changed = set_mcp_enabled(&mut item.doc, name, false)?;
            checks.push(Check::TomlPathEquals {
                path: item.source.path.clone(),
                segments: vec![
                    "mcp_servers".to_string(),
                    name.clone(),
                    "enabled".to_string(),
                ],
                expected: "false".to_string(),
            });
            Ok(changed.then(|| format!("disable MCP server {}", redact::text(name))))
        }
        "plugin" => {
            let Some(name) = &rule.specifier else {
                return Ok(None);
            };
            let changed = set_plugin_enabled(&mut item.doc, name, false)?;
            checks.push(Check::TomlPathEquals {
                path: item.source.path.clone(),
                segments: vec!["plugins".to_string(), name.clone(), "enabled".to_string()],
                expected: "false".to_string(),
            });
            Ok(changed.then(|| format!("disable plugin {}", redact::text(name))))
        }
        _ => Ok(None),
    }
}

fn validate_document(path: &PathBuf, content: &str) -> Result<()> {
    toml::from_str::<Value>(content)
        .map_err(|error| Error::toml(path, error))
        .map(|_| ())
}

fn set_top_string(doc: &mut DocumentMut, key: &str, expected: &str) -> Result<bool> {
    if item_str(doc.get(key)) == Some(expected) {
        return Ok(false);
    }
    doc[key] = value(expected);
    Ok(true)
}

fn set_network_access(doc: &mut DocumentMut, expected: bool) -> Result<bool> {
    let table = ensure_table(doc, "sandbox_workspace_write")?;
    if item_bool(table.get("network_access")) == Some(expected) {
        return Ok(false);
    }
    table["network_access"] = value(expected);
    Ok(true)
}

fn remove_writable_roots(doc: &mut DocumentMut) -> Result<bool> {
    let Some(table) = doc
        .get_mut("sandbox_workspace_write")
        .and_then(Item::as_table_mut)
    else {
        return Ok(false);
    };
    Ok(table.remove("writable_roots").is_some())
}

fn remove_writable_root(doc: &mut DocumentMut, root: &str) -> Result<bool> {
    let Some(table) = doc
        .get_mut("sandbox_workspace_write")
        .and_then(Item::as_table_mut)
    else {
        return Ok(false);
    };
    let Some(array) = table.get_mut("writable_roots").and_then(Item::as_array_mut) else {
        return Ok(false);
    };
    let mut index = 0;
    let mut changed = false;
    while index < array.len() {
        if array.get(index).and_then(TomlItemValue::as_str) == Some(root) {
            array.remove(index);
            changed = true;
        } else {
            index += 1;
        }
    }
    Ok(changed)
}

fn disable_mcp_servers(doc: &mut DocumentMut) -> Result<Vec<String>> {
    let Some(servers) = doc.get_mut("mcp_servers").and_then(Item::as_table_mut) else {
        return Ok(Vec::new());
    };
    let names: Vec<String> = servers.iter().map(|(name, _)| name.to_string()).collect();
    let mut changed = Vec::new();
    for name in names {
        if let Some(server) = servers.get_mut(&name).and_then(Item::as_table_mut) {
            let enabled = item_bool(server.get("enabled")).unwrap_or(true);
            if enabled {
                server["enabled"] = value(false);
                changed.push(name);
            }
        }
    }
    Ok(changed)
}

fn untrust_projects(doc: &mut DocumentMut) -> Result<Vec<String>> {
    let Some(projects) = doc.get_mut("projects").and_then(Item::as_table_mut) else {
        return Ok(Vec::new());
    };
    let names: Vec<String> = projects.iter().map(|(name, _)| name.to_string()).collect();
    let mut changed = Vec::new();
    for name in names {
        if let Some(project) = projects.get_mut(&name).and_then(Item::as_table_mut) {
            if item_str(project.get("trust_level")) == Some("trusted") {
                project["trust_level"] = value("untrusted");
                changed.push(name);
            }
        }
    }
    Ok(changed)
}

/// Drop a folder's trust. Its whole entry goes, unless it holds something else:
/// another setting, or a comment a person wrote above it.
fn forget_project(doc: &mut DocumentMut, project: &str) -> bool {
    let Some(projects) = doc.get_mut("projects").and_then(Item::as_table_like_mut) else {
        return false;
    };
    let Some(entry) = projects.get_mut(project) else {
        return false;
    };
    let commented = entry.as_table().is_some_and(|table| {
        table
            .decor()
            .prefix()
            .and_then(|prefix| prefix.as_str())
            .is_none_or(|prefix| prefix.contains('#'))
    });
    let Some(table) = entry.as_table_like_mut() else {
        return false;
    };
    if table.len() > 1 || commented {
        return table.remove("trust_level").is_some();
    }
    table.contains_key("trust_level") && projects.remove(project).is_some()
}

fn set_project_trust(doc: &mut DocumentMut, project: &str, expected: &str) -> Result<bool> {
    let projects = ensure_table(doc, "projects")?;
    if projects.get(project).is_none() {
        projects[project] = Item::Table(Table::new());
    }
    let table = projects
        .get_mut(project)
        .and_then(Item::as_table_mut)
        .ok_or_else(|| Error::policy(format!("projects.{project} is not a table")))?;
    if item_str(table.get("trust_level")) == Some(expected) {
        return Ok(false);
    }
    table["trust_level"] = value(expected);
    Ok(true)
}

fn set_mcp_enabled(doc: &mut DocumentMut, name: &str, expected: bool) -> Result<bool> {
    let servers = ensure_table(doc, "mcp_servers")?;
    let Some(server) = servers.get_mut(name).and_then(Item::as_table_mut) else {
        return Ok(false);
    };
    if item_bool(server.get("enabled")) == Some(expected) {
        return Ok(false);
    }
    server["enabled"] = value(expected);
    Ok(true)
}

fn set_plugin_enabled(doc: &mut DocumentMut, name: &str, expected: bool) -> Result<bool> {
    let plugins = ensure_table(doc, "plugins")?;
    let Some(plugin) = plugins.get_mut(name).and_then(Item::as_table_mut) else {
        return Ok(false);
    };
    if item_bool(plugin.get("enabled")) == Some(expected) {
        return Ok(false);
    }
    plugin["enabled"] = value(expected);
    Ok(true)
}

/// `content` with `allowctl serve` registered as an MCP server whose `restrict`
/// tool always asks. Unchanged when that is already the case.
pub fn connect_server(
    path: &PathBuf,
    content: &str,
    command: &str,
    variables: &[&str],
) -> Result<String> {
    let mut doc: DocumentMut = content
        .parse()
        .map_err(|error| Error::policy(format!("{} is invalid TOML: {error}", path.display())))?;
    let servers = ensure_table(&mut doc, "mcp_servers")?;
    servers.set_implicit(true);
    let server = child_table(servers, "allowctl")?;
    if item_str(server.get("command")) != Some(command) {
        server["command"] = value(command);
    }
    let args = |item: Option<&Item>| {
        item.and_then(Item::as_array).is_some_and(|args| {
            args.len() == 1 && args.get(0).and_then(TomlItemValue::as_str) == Some("serve")
        })
    };
    if !args(server.get("args")) {
        server["args"] = value(toml_edit::Array::from_iter(["serve"]));
    }
    if item_bool(server.get("enabled")) == Some(false) {
        server.remove("enabled");
    }
    if !variables.is_empty() {
        if server.get("env_vars").is_none() {
            server["env_vars"] = value(toml_edit::Array::new());
        }
        let names = server["env_vars"]
            .as_array_mut()
            .ok_or_else(|| Error::policy("mcp_servers.allowctl.env_vars is not an array"))?;
        for name in variables {
            if !names.iter().any(|item| item.as_str() == Some(name)) {
                names.push(*name);
            }
        }
    }
    let tools = child_table(server, "tools")?;
    tools.set_implicit(true);
    let restrict = child_table(tools, "restrict")?;
    if item_str(restrict.get("approval_mode")) != Some("prompt") {
        restrict["approval_mode"] = value("prompt");
    }
    let after = doc.to_string();
    validate_document(path, &after)?;
    Ok(after)
}

fn child_table<'a>(parent: &'a mut Table, key: &str) -> Result<&'a mut Table> {
    if parent.get(key).is_none() {
        parent[key] = Item::Table(Table::new());
    }
    parent
        .get_mut(key)
        .and_then(Item::as_table_mut)
        .ok_or_else(|| {
            Error::policy(format!(
                "the Codex setting `{key}` is not written as a [table]; add allowctl by hand"
            ))
        })
}

fn ensure_table<'a>(doc: &'a mut DocumentMut, key: &str) -> Result<&'a mut Table> {
    if doc.get(key).is_none() {
        doc[key] = Item::Table(Table::new());
    }
    doc.get_mut(key)
        .and_then(Item::as_table_mut)
        .ok_or_else(|| Error::policy(format!("{key} is not a TOML table")))
}

fn item_str(item: Option<&Item>) -> Option<&str> {
    item.and_then(Item::as_value)
        .and_then(|value| value.as_str())
}

fn item_bool(item: Option<&Item>) -> Option<bool> {
    item.and_then(Item::as_value)
        .and_then(|value| value.as_bool())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_mutations_are_idempotent() {
        let mut doc = "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n"
            .parse::<DocumentMut>()
            .unwrap();
        assert!(set_top_string(&mut doc, "approval_policy", "untrusted").unwrap());
        assert!(!set_top_string(&mut doc, "approval_policy", "untrusted").unwrap());
        assert!(set_network_access(&mut doc, false).unwrap());
        assert!(!set_network_access(&mut doc, false).unwrap());
        validate_document(&PathBuf::from("test.toml"), &doc.to_string()).unwrap();
    }

    #[test]
    fn disables_mcp_and_untrusts_projects() {
        let mut doc = r#"
[mcp_servers.github]
command = "gh-mcp"

[projects."/work/app"]
trust_level = "trusted"
"#
        .parse::<DocumentMut>()
        .unwrap();
        assert_eq!(disable_mcp_servers(&mut doc).unwrap(), vec!["github"]);
        assert_eq!(untrust_projects(&mut doc).unwrap(), vec!["/work/app"]);
        assert!(doc.to_string().contains("enabled = false"));
        assert!(doc.to_string().contains("trust_level = \"untrusted\""));
    }
}
