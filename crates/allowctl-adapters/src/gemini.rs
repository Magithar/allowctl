use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use allowctl_core::discovery::{push_unique_source, DiscoveryContext};
use allowctl_core::fsutil;
use allowctl_core::models::{
    AgentId, AgentScan, Check, ConfigSource, Coverage, CoverageState, EditPlan, Effect, FileAction,
    Finding, McpServerState, Needle, PermissionRule, Profile, RiskAssessment, RiskCategory,
    RiskLevel, Scope, Selection, SkippedAccess, SourceFormat, UnknownAccess,
    ADAPTER_INTERFACE_VERSION,
};
use allowctl_core::redact;
use allowctl_core::{Error, Result};
use serde_json::{json, Value};

use crate::risk::{
    is_delegation_tool, is_mcp_tool, is_network_tool, is_shell_tool, is_write_tool, parse_rule,
};
use crate::{AdapterCapabilities, AgentAdapter};

const POLICY_MARKER: &str =
    "# Managed by allowctl. Do not edit; use allowctl off, readonly, or revoke.\n";
const POLICY_RULE_PRIORITY: u16 = 999;
const SETTINGS_RULE_BASE: u16 = 40_000;
const USER_POLICY_BASE: u16 = 40_000;
const ADMIN_POLICY_BASE: u16 = 60_000;

pub struct GeminiAdapter;

impl AgentAdapter for GeminiAdapter {
    fn agent(&self) -> AgentId {
        AgentId::GeminiCli
    }

    fn display_name(&self) -> &'static str {
        "Gemini CLI"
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
                "mutates user-level settings and an allowctl-managed policy file".to_string(),
                "does not revoke credentials, sessions, extensions, hooks, or admin policy"
                    .to_string(),
            ],
        }
    }

    fn scan(&self, ctx: &DiscoveryContext) -> Result<AgentScan> {
        scan_gemini(ctx)
    }

    fn plan(
        &self,
        ctx: &DiscoveryContext,
        scan: &AgentScan,
        profile: Profile,
        selection: &Selection,
    ) -> Result<EditPlan> {
        plan_gemini(ctx, scan, profile, selection)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceKind {
    Settings,
    TrustedFolders,
}

#[derive(Debug, Clone)]
struct SourceSpec {
    path: PathBuf,
    scope: Scope,
    mutable: bool,
    reason: Option<&'static str>,
    kind: SourceKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyTier {
    User,
    Admin,
}

impl PolicyTier {
    fn precedence(self, priority: i64) -> u16 {
        let base = match self {
            PolicyTier::User => USER_POLICY_BASE,
            PolicyTier::Admin => ADMIN_POLICY_BASE,
        };
        base.saturating_add(priority.clamp(0, 999) as u16)
    }
}

#[derive(Debug, Clone)]
struct McpServer {
    name: String,
    config: Value,
    source_path: PathBuf,
    scope: Scope,
    mutable: bool,
    precedence: u16,
}

#[derive(Debug, Clone)]
struct ManagedRule {
    tools: Vec<String>,
    mcp_name: Option<String>,
    command_prefix: Option<String>,
    decision: String,
    priority: u16,
    message: Option<String>,
}

impl ManagedRule {
    fn deny(tool: impl Into<String>) -> Self {
        Self {
            tools: vec![tool.into()],
            mcp_name: None,
            command_prefix: None,
            decision: "deny".to_string(),
            priority: POLICY_RULE_PRIORITY,
            message: None,
        }
    }

    fn key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.tools.join(","),
            self.mcp_name.as_deref().unwrap_or(""),
            self.command_prefix.as_deref().unwrap_or(""),
            self.decision
        )
    }
}

fn scan_gemini(ctx: &DiscoveryContext) -> Result<AgentScan> {
    let source_specs = vec![
        SourceSpec {
            path: ctx.gemini_system_defaults.clone(),
            scope: Scope::System,
            mutable: false,
            reason: Some("system-wide Gemini defaults are read-only"),
            kind: SourceKind::Settings,
        },
        SourceSpec {
            path: ctx.gemini_trusted_folders.clone(),
            scope: Scope::User,
            mutable: false,
            reason: Some("folder trust is a session consent record; allowctl does not edit it"),
            kind: SourceKind::TrustedFolders,
        },
        SourceSpec {
            path: ctx.gemini_user_settings(),
            scope: Scope::User,
            mutable: true,
            reason: None,
            kind: SourceKind::Settings,
        },
        SourceSpec {
            path: ctx.gemini_system_settings.clone(),
            scope: Scope::Managed,
            mutable: false,
            reason: Some("system-wide Gemini settings are read-only"),
            kind: SourceKind::Settings,
        },
    ];

    let mut sources: Vec<ConfigSource> = Vec::new();
    let mut parsed: Vec<(ConfigSource, Value, SourceKind)> = Vec::new();
    let mut warnings = Vec::new();
    let mut had_errors = false;

    for spec in source_specs {
        let mut source = ctx.source(
            AgentId::GeminiCli,
            spec.path.clone(),
            spec.scope,
            SourceFormat::Json,
            spec.mutable,
            spec.reason,
        );
        if source.exists && source.readable {
            let content = match fsutil::read_to_string(&source.path) {
                Ok(content) => content,
                Err(error) => {
                    source.readable = false;
                    source.error = Some(error.to_string());
                    warnings.push(format!("could not read {}: {error}", source.path.display()));
                    had_errors = true;
                    push_unique_source(&mut sources, source);
                    continue;
                }
            };
            let content = if spec.kind == SourceKind::TrustedFolders {
                strip_json_comments(&content)
            } else {
                content
            };
            match serde_json::from_str::<Value>(&content) {
                Ok(value) => parsed.push((source.clone(), value, spec.kind)),
                Err(error) => {
                    source.readable = false;
                    source.error = Some(error.to_string());
                    warnings.push(format!(
                        "could not parse {}: {error}",
                        source.path.display()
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

    let mut permissions = Vec::new();
    let mut findings = Vec::new();
    let mut unknown_access = Vec::new();
    let mut settings: BTreeMap<String, String> = BTreeMap::new();
    let mut setting_sources: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut setting_precedence: BTreeMap<String, u16> = BTreeMap::new();
    let mut mcp_servers: BTreeMap<String, McpServer> = BTreeMap::new();
    let mut policy_paths: BTreeMap<PathBuf, (PolicyTier, Scope, bool)> = BTreeMap::new();
    let mut trust_map: BTreeMap<String, String> = BTreeMap::new();
    let mut trust_file_seen = false;

    for (source, value, kind) in &parsed {
        match kind {
            SourceKind::TrustedFolders => {
                trust_file_seen = true;
                match value.as_object() {
                    Some(object) => {
                        for (path, status) in object {
                            if let Some(status) = status.as_str() {
                                trust_map.insert(path.clone(), status.to_string());
                            } else {
                                warnings.push(format!(
                                    "{} contains a non-string trust entry; it was ignored",
                                    source.path.display()
                                ));
                            }
                        }
                    }
                    None => {
                        warnings.push(format!(
                            "{} is not a JSON object; project trust was ignored",
                            source.path.display()
                        ));
                        had_errors = true;
                    }
                }
            }
            SourceKind::Settings => {
                collect_settings(
                    ctx,
                    source,
                    value,
                    &mut permissions,
                    &mut settings,
                    &mut setting_sources,
                    &mut setting_precedence,
                    &mut mcp_servers,
                    &mut policy_paths,
                    &mut unknown_access,
                    &mut warnings,
                );
            }
        }
    }

    let folder_trust_enabled = settings
        .get("folderTrust")
        .is_none_or(|value| value != "false");
    // Started from the home directory, the workspace settings file is the user
    // settings file, which Gemini loads once and which is already scanned above.
    let project_settings = ctx.cwd.join(".gemini").join("settings.json");
    let project_settings_exists = project_settings.exists()
        && !fsutil::same_file(&project_settings, &ctx.gemini_user_settings());
    let folder_trusted = if folder_trust_enabled {
        trust_status(ctx, &trust_map, &mut warnings)
    } else {
        None
    };
    if folder_trusted == Some(true) {
        unknown_access.push(
            UnknownAccess::new(
                "Current Gemini folder is trusted",
                Some(ctx.gemini_trusted_folders.clone()),
                "trusted project settings and MCP servers can be loaded without a prompt",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
    }
    if project_settings_exists && folder_trust_enabled && folder_trusted != Some(true) {
        warnings.push(format!(
            "skipped {} because the current folder is not trusted",
            project_settings.display()
        ));
    } else if project_settings_exists {
        let source = ctx.source(
            AgentId::GeminiCli,
            project_settings.clone(),
            Scope::Project,
            SourceFormat::Json,
            false,
            Some("project settings are read-only; user policy overrides their grants"),
        );
        if source.readable {
            match fsutil::read_to_string(&source.path).and_then(|content| {
                serde_json::from_str::<Value>(&content)
                    .map_err(|error| Error::json(&source.path, error))
            }) {
                Ok(value) => {
                    collect_settings(
                        ctx,
                        &source,
                        &value,
                        &mut permissions,
                        &mut settings,
                        &mut setting_sources,
                        &mut setting_precedence,
                        &mut mcp_servers,
                        &mut policy_paths,
                        &mut unknown_access,
                        &mut warnings,
                    );
                }
                Err(error) => {
                    warnings.push(format!(
                        "could not parse {}: {error}",
                        source.path.display()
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

    if folder_trust_enabled && !trust_file_seen && project_settings_exists {
        unknown_access.push(UnknownAccess::new(
            "Gemini folder trust state",
            Some(ctx.gemini_trusted_folders.clone()),
            "folder trust is enabled but no trust record exists, so project settings were skipped",
            RiskLevel::Medium,
        ));
    }

    for server in mcp_servers.values() {
        let trusted = server
            .config
            .get("trust")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let risk = if trusted {
            RiskAssessment::new(
                RiskLevel::Critical,
                RiskCategory::TrustBypass,
                "MCP server is trusted and bypasses tool confirmation",
            )
        } else {
            RiskAssessment::new(
                RiskLevel::High,
                RiskCategory::McpServer,
                "MCP server can expose arbitrary tools and network access",
            )
        };
        let mut rule = PermissionRule::new(
            AgentId::GeminiCli,
            Effect::Allow,
            "mcp_server",
            "mcp_server",
            Some(server.name.clone()),
            server.name.clone(),
            server.source_path.clone(),
            server.scope,
            server.mutable,
            risk.clone(),
        );
        rule.precedence = SETTINGS_RULE_BASE + if trusted { 200 } else { 100 };
        rule.mcp_server = Some(McpServerState {
            enabled: true,
            trusted,
        });
        if trusted {
            findings.push(Finding::new(
                AgentId::GeminiCli,
                RiskLevel::Critical,
                RiskCategory::TrustBypass,
                "Gemini MCP server bypasses confirmation",
                format!(
                    "mcpServers.{} is trusted in {}; its tools are not confirmed even if the server is denied by policy only at invocation time",
                    redact::text(&server.name),
                    server.source_path.display()
                ),
                vec![rule.id.clone()],
                Some(server.source_path.clone()),
                server.mutable,
            ));
        }
        unknown_access.push(UnknownAccess::new(
            format!("MCP server '{}' tool surface", redact::text(&server.name)),
            Some(server.source_path.clone()),
            "MCP tools are dynamic and are not individually enumerated in configuration",
            RiskLevel::High,
        ));
        permissions.push(rule);
    }
    if !mcp_servers.is_empty() {
        settings.insert("mcpServers".to_string(), mcp_servers.len().to_string());
    }

    let managed_policy = ctx.gemini_policy_file();
    for (path, (tier, scope, _)) in &policy_paths {
        let is_managed = path == &managed_policy;
        collect_policy_file(
            ctx,
            path,
            *tier,
            *scope,
            is_managed,
            &mut sources,
            &mut permissions,
            &mut warnings,
            &mut had_errors,
        );
    }
    // Gemini loads the default user policy directory only while no settings
    // layer lists policyPaths; any entry, including allowctl's file, replaces it.
    let user_policy_paths = policy_paths
        .values()
        .filter(|(tier, _, _)| *tier == PolicyTier::User)
        .count();
    if user_policy_paths > 0 {
        settings.insert("policyPaths".to_string(), user_policy_paths.to_string());
    }
    let user_policies_dir = ctx.gemini_user_policies_dir();
    let default_user_policies = if user_policy_paths == 0 {
        policy_files_in(ctx, &user_policies_dir)
    } else {
        if !policy_paths.contains_key(&user_policies_dir)
            && !policy_files_in(ctx, &user_policies_dir).is_empty()
        {
            warnings.push(format!(
                "{} is not loaded by Gemini because settings.policyPaths is set and does not list it",
                user_policies_dir.display()
            ));
        }
        Vec::new()
    };
    for path in default_user_policies {
        collect_policy_file(
            ctx,
            &path,
            PolicyTier::User,
            Scope::User,
            false,
            &mut sources,
            &mut permissions,
            &mut warnings,
            &mut had_errors,
        );
    }
    for path in policy_files_in(ctx, &ctx.gemini_system_policies_dir) {
        collect_policy_file(
            ctx,
            &path,
            PolicyTier::Admin,
            Scope::Managed,
            false,
            &mut sources,
            &mut permissions,
            &mut warnings,
            &mut had_errors,
        );
    }
    if managed_policy.exists() && !policy_paths.contains_key(&managed_policy) {
        warnings.push(format!(
            "{} exists but is not listed in settings.policyPaths; Gemini will not load it",
            managed_policy.display()
        ));
    }

    mark_effective(&mut permissions);

    for rule in permissions
        .iter()
        .filter(|rule| rule.is_grant() && rule.risk.level.is_at_least(RiskLevel::High))
    {
        if rule.pool == "mcp_server" {
            continue;
        }
        findings.push(Finding::new(
            AgentId::GeminiCli,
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

    if let Some(mode) = settings.get("defaultApprovalMode") {
        let severity = match mode.as_str() {
            "yolo" => Some(RiskLevel::Critical),
            "auto_edit" => Some(RiskLevel::High),
            "default" | "plan" => None,
            _ => Some(RiskLevel::Medium),
        };
        if let Some(severity) = severity {
            findings.push(Finding::new(
                AgentId::GeminiCli,
                severity,
                RiskCategory::TrustBypass,
                format!("Gemini approval mode is '{mode}'"),
                format!(
                    "general.defaultApprovalMode is '{mode}'; tool calls may proceed without confirmation"
                ),
                Vec::new(),
                setting_sources.get("defaultApprovalMode").cloned(),
                setting_is_controllable(&sources, &setting_sources, "defaultApprovalMode"),
            ));
        }
    }
    if settings.get("folderTrust").map(String::as_str) == Some("false") {
        findings.push(Finding::new(
            AgentId::GeminiCli,
            RiskLevel::High,
            RiskCategory::TrustBypass,
            "Gemini folder trust is disabled",
            "project settings and MCP servers can load without a folder trust prompt".to_string(),
            Vec::new(),
            setting_sources.get("folderTrust").cloned(),
            setting_is_controllable(&sources, &setting_sources, "folderTrust"),
        ));
    }
    for (key, name) in [
        ("disableYoloMode", "YOLO mode"),
        ("disableAlwaysAllow", "always-allow"),
    ] {
        if settings.get(key).map(String::as_str) == Some("false") {
            findings.push(Finding::new(
                AgentId::GeminiCli,
                RiskLevel::High,
                RiskCategory::TrustBypass,
                format!("Gemini {name} is not disabled"),
                format!("security.{key} is false; a user can opt into confirmation bypass"),
                Vec::new(),
                setting_sources.get(key).cloned(),
                setting_is_controllable(&sources, &setting_sources, key),
            ));
        }
    }
    if settings
        .get("enablePermanentToolApproval")
        .map(String::as_str)
        == Some("true")
    {
        findings.push(Finding::new(
            AgentId::GeminiCli,
            RiskLevel::High,
            RiskCategory::TrustBypass,
            "Gemini permanent tool approval is enabled",
            "permanent approvals persist tool access outside normal confirmation".to_string(),
            Vec::new(),
            setting_sources.get("enablePermanentToolApproval").cloned(),
            setting_is_controllable(&sources, &setting_sources, "enablePermanentToolApproval"),
        ));
    }
    if settings.get("autoAddToPolicyByDefault").map(String::as_str) == Some("true") {
        findings.push(Finding::new(
            AgentId::GeminiCli,
            RiskLevel::Medium,
            RiskCategory::TrustBypass,
            "Gemini auto-adds approvals to policy",
            "approved tools can be written into policy without an explicit review".to_string(),
            Vec::new(),
            setting_sources.get("autoAddToPolicyByDefault").cloned(),
            setting_is_controllable(&sources, &setting_sources, "autoAddToPolicyByDefault"),
        ));
    }

    if let Some(dir) = non_empty_dir(&ctx.gemini_dir.join("extensions")) {
        unknown_access.push(
            UnknownAccess::new(
                "Gemini CLI extensions",
                Some(dir),
                "extensions can add tools, MCP servers, hooks, and commands outside allowctl's policy",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
    }
    if let Some(dir) = non_empty_dir(&ctx.gemini_dir.join("hooks")) {
        unknown_access.push(
            UnknownAccess::new(
                "Gemini CLI hooks",
                Some(dir),
                "hooks execute local commands outside Gemini's tool policy",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
    }
    if let Some(dir) = non_empty_dir(&ctx.gemini_dir.join("commands")) {
        unknown_access.push(UnknownAccess::new(
            "Gemini custom commands",
            Some(dir),
            "custom commands are prompt templates and are not permission rules",
            RiskLevel::Medium,
        ));
    }
    if let Some(dir) = non_empty_dir(&ctx.gemini_dir.join("skills")) {
        unknown_access.push(UnknownAccess::new(
            "Gemini agent skills",
            Some(dir),
            "skills can direct the agent to invoke tools and are not permission rules",
            RiskLevel::Medium,
        ));
    }

    let installed = is_gemini_dir(&ctx.gemini_dir) || sources.iter().any(|source| source.exists);
    if installed {
        unknown_access.push(UnknownAccess::new(
            "Gemini credentials, existing sessions, and upstream account permissions",
            Some(ctx.gemini_dir.join("oauth_creds.json")),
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
    if !trust_file_seen && ctx.gemini_trusted_folders.exists() {
        warnings.push(format!(
            "{} exists but could not be read",
            ctx.gemini_trusted_folders.display()
        ));
    }

    for value in settings.values_mut() {
        *value = redact::text(value);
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

    Ok(AgentScan {
        agent: AgentId::GeminiCli,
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

#[allow(clippy::too_many_arguments)]
fn collect_settings(
    _ctx: &DiscoveryContext,
    source: &ConfigSource,
    value: &Value,
    permissions: &mut Vec<PermissionRule>,
    settings: &mut BTreeMap<String, String>,
    setting_sources: &mut BTreeMap<String, PathBuf>,
    setting_precedence: &mut BTreeMap<String, u16>,
    mcp_servers: &mut BTreeMap<String, McpServer>,
    policy_paths: &mut BTreeMap<PathBuf, (PolicyTier, Scope, bool)>,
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

    if let Some(tools) = object.get("tools") {
        match tools.as_object() {
            Some(tools) => {
                for (key, effect, pool) in [
                    ("core", Effect::Allow, "core"),
                    ("allowed", Effect::Allow, "allowed"),
                    ("exclude", Effect::Deny, "exclude"),
                    ("confirmationRequired", Effect::Ask, "confirmation"),
                ] {
                    match tools.get(key) {
                        Some(Value::Array(items)) => {
                            for item in items {
                                if let Some(raw) = item.as_str() {
                                    if raw.trim().is_empty() {
                                        continue;
                                    }
                                    permissions.push(gemini_rule(
                                        source,
                                        effect,
                                        pool,
                                        raw,
                                        source.mutable,
                                    ));
                                } else {
                                    warnings.push(format!(
                                        "{} tools.{key} contains a non-string value; it was ignored",
                                        source.path.display()
                                    ));
                                }
                            }
                        }
                        Some(_) => warnings.push(format!(
                            "{} tools.{key} is not an array; it was ignored",
                            source.path.display()
                        )),
                        None => {}
                    }
                }
                for key in ["discoveryCommand", "callCommand"] {
                    if tools.get(key).is_some() {
                        unknown_access.push(
                            UnknownAccess::new(
                                format!("Gemini custom tool setting tools.{key}"),
                                Some(source.path.clone()),
                                "custom tool registration is executed outside allowctl's policy",
                                RiskLevel::High,
                            )
                            .bypassing_policy(),
                        );
                    }
                }
                if let Some(sandbox) = tools.get("sandbox") {
                    let value = sandbox
                        .as_str()
                        .map(str::to_string)
                        .or_else(|| sandbox.as_bool().map(|value| value.to_string()));
                    if let Some(value) = value {
                        set_effective(
                            settings,
                            setting_sources,
                            setting_precedence,
                            source,
                            "sandbox",
                            value,
                        );
                    }
                }
            }
            None => warnings.push(format!(
                "{} tools is not an object; tool settings were ignored",
                source.path.display()
            )),
        }
    }

    if let Some(servers) = object.get("mcpServers") {
        match servers.as_object() {
            Some(servers) => {
                for (name, config) in servers {
                    let entry = McpServer {
                        name: name.clone(),
                        config: config.clone(),
                        source_path: source.path.clone(),
                        scope: source.scope,
                        mutable: source.mutable,
                        precedence: source.precedence,
                    };
                    if mcp_servers
                        .get(name)
                        .is_none_or(|current| entry.precedence >= current.precedence)
                    {
                        mcp_servers.insert(name.clone(), entry);
                    }
                }
            }
            None => warnings.push(format!(
                "{} mcpServers is not an object; MCP servers were ignored",
                source.path.display()
            )),
        }
    }

    if let Some(security) = object.get("security") {
        match security.as_object() {
            Some(security) => {
                if let Some(trust) = security.get("folderTrust") {
                    if let Some(enabled) = trust.get("enabled").and_then(Value::as_bool) {
                        set_effective(
                            settings,
                            setting_sources,
                            setting_precedence,
                            source,
                            "folderTrust",
                            enabled.to_string(),
                        );
                    }
                }
                for key in [
                    "disableYoloMode",
                    "disableAlwaysAllow",
                    "enablePermanentToolApproval",
                    "autoAddToPolicyByDefault",
                ] {
                    if let Some(value) = security.get(key).and_then(Value::as_bool) {
                        set_effective(
                            settings,
                            setting_sources,
                            setting_precedence,
                            source,
                            key,
                            value.to_string(),
                        );
                    }
                }
            }
            None => warnings.push(format!(
                "{} security is not an object; security settings were ignored",
                source.path.display()
            )),
        }
    }

    if let Some(mode) = object
        .get("general")
        .and_then(Value::as_object)
        .and_then(|general| general.get("defaultApprovalMode"))
        .and_then(Value::as_str)
    {
        set_effective(
            settings,
            setting_sources,
            setting_precedence,
            source,
            "defaultApprovalMode",
            mode.to_string(),
        );
    }

    for (key, tier) in [
        ("policyPaths", PolicyTier::User),
        ("adminPolicyPaths", PolicyTier::Admin),
    ] {
        if let Some(Value::Array(paths)) = object.get(key) {
            for path in paths {
                if let Some(path) = path.as_str() {
                    let path = expand_path(path);
                    let scope = if tier == PolicyTier::Admin {
                        Scope::Managed
                    } else {
                        source.scope
                    };
                    policy_paths.insert(path, (tier, scope, false));
                }
            }
        } else if object.get(key).is_some() {
            warnings.push(format!(
                "{} {key} is not an array; policy paths were ignored",
                source.path.display()
            ));
        }
    }

    if object.get("hooks").is_some() {
        unknown_access.push(
            UnknownAccess::new(
                "Gemini CLI settings hooks",
                Some(source.path.clone()),
                "hooks execute local commands outside Gemini's tool policy",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
    }
    if object.get("extensions").is_some() {
        unknown_access.push(UnknownAccess::new(
            "Gemini extension settings",
            Some(source.path.clone()),
            "extension configuration can enable tools outside allowctl's policy",
            RiskLevel::Medium,
        ));
    }
}

fn set_effective(
    settings: &mut BTreeMap<String, String>,
    setting_sources: &mut BTreeMap<String, PathBuf>,
    setting_precedence: &mut BTreeMap<String, u16>,
    source: &ConfigSource,
    key: &str,
    value: String,
) {
    if setting_precedence
        .get(key)
        .is_none_or(|precedence| source.precedence >= *precedence)
    {
        settings.insert(key.to_string(), value);
        setting_sources.insert(key.to_string(), source.path.clone());
        setting_precedence.insert(key.to_string(), source.precedence);
    }
}

/// Antigravity keeps its data in `~/.gemini` too, so a directory holding nothing
/// else is not a Gemini CLI installation.
fn is_gemini_dir(dir: &std::path::Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return dir.exists();
    };
    let names: Vec<_> = entries.flatten().map(|entry| entry.file_name()).collect();
    names.is_empty()
        || names
            .iter()
            .any(|name| !name.to_string_lossy().starts_with("antigravity"))
}

fn gemini_rule(
    source: &ConfigSource,
    effect: Effect,
    pool: &str,
    raw: &str,
    controllable: bool,
) -> PermissionRule {
    let parsed = parse_rule(raw);
    let tool = canonical_tool(&parsed.tool);
    let specifier = parsed.specifier.clone();
    let display = redact::rule_display(&tool, specifier.as_deref());
    let risk = crate::risk::classify_rule(raw);
    let mut rule = PermissionRule::new(
        AgentId::GeminiCli,
        effect,
        pool,
        tool,
        specifier,
        raw.to_string(),
        source.path.clone(),
        source.scope,
        controllable,
        risk,
    );
    rule.display = display;
    rule.precedence = SETTINGS_RULE_BASE
        + match pool {
            "core" => 250,
            "allowed" => 300,
            "confirmation" => 350,
            "exclude" => 400,
            _ => 300,
        };
    rule
}

fn canonical_tool(tool: &str) -> String {
    match tool.to_ascii_lowercase().as_str() {
        "shelltool" => "run_shell_command",
        "edittool" => "replace",
        "writefiletool" => "write_file",
        "readfiletool" => "read_file",
        "globtool" => "glob",
        "searchtexttool" | "greptool" => "grep_search",
        "webfetchtool" => "web_fetch",
        "googlesearchtool" => "google_web_search",
        "memorytool" => "save_memory",
        _ => tool,
    }
    .to_string()
}

#[allow(clippy::too_many_arguments)]
fn collect_policy_file(
    ctx: &DiscoveryContext,
    path: &Path,
    tier: PolicyTier,
    scope: Scope,
    mutable: bool,
    sources: &mut Vec<ConfigSource>,
    permissions: &mut Vec<PermissionRule>,
    warnings: &mut Vec<String>,
    had_errors: &mut bool,
) {
    if !path.exists() {
        return;
    }
    if path.is_dir() {
        for file in policy_files_in(ctx, path) {
            collect_policy_file(
                ctx,
                &file,
                tier,
                scope,
                false,
                sources,
                permissions,
                warnings,
                had_errors,
            );
        }
        return;
    }
    let path = path.to_path_buf();
    let source = ctx.source(
        AgentId::GeminiCli,
        path.clone(),
        scope,
        SourceFormat::Toml,
        mutable,
        Some("Gemini policy is read-only unless it is allowctl's managed policy"),
    );
    if !source.readable {
        if let Some(error) = &source.error {
            warnings.push(format!("could not read {}: {error}", path.display()));
            *had_errors = true;
        }
        push_unique_source(sources, source);
        return;
    }
    let content = match fsutil::read_to_string(&path) {
        Ok(content) => content,
        Err(error) => {
            warnings.push(format!("could not read {}: {error}", path.display()));
            *had_errors = true;
            push_unique_source(sources, source);
            return;
        }
    };
    match toml::from_str::<toml::Value>(&content) {
        Ok(value) => {
            parse_policy_rules(&source, &value, tier, permissions, warnings);
        }
        Err(error) => {
            warnings.push(format!(
                "could not parse {}: {}",
                path.display(),
                error.message()
            ));
            *had_errors = true;
        }
    }
    push_unique_source(sources, source);
}

fn parse_policy_rules(
    source: &ConfigSource,
    value: &toml::Value,
    tier: PolicyTier,
    permissions: &mut Vec<PermissionRule>,
    warnings: &mut Vec<String>,
) {
    let Some(rules) = value.get("rule").and_then(toml::Value::as_array) else {
        return;
    };
    for rule in rules {
        let Some(table) = rule.as_table() else {
            warnings.push(format!(
                "{} contains a non-table policy rule; it was ignored",
                source.path.display()
            ));
            continue;
        };
        let decision = table
            .get("decision")
            .and_then(toml::Value::as_str)
            .unwrap_or("allow");
        let effect = match decision {
            "allow" => Effect::Allow,
            "deny" => Effect::Deny,
            "ask_user" | "ask" => Effect::Ask,
            other => {
                warnings.push(format!(
                    "{} has unknown policy decision '{}'; it was ignored",
                    source.path.display(),
                    redact::text(other)
                ));
                continue;
            }
        };
        let conditional = [
            "argsPattern",
            "modes",
            "interactive",
            "toolAnnotations",
            "subagent",
            "commandRegex",
        ]
        .iter()
        .any(|key| table.contains_key(*key));
        if conditional && effect != Effect::Allow {
            warnings.push(format!(
                "{} has a conditional {:?} rule for a tool that allowctl does not model; it was not applied to effective access",
                source.path.display(),
                decision
            ));
            continue;
        }
        if conditional {
            warnings.push(format!(
                "{} has a conditional allow rule; allowctl treats it as a broader grant",
                source.path.display()
            ));
        }
        let priority = table
            .get("priority")
            .and_then(toml::Value::as_integer)
            .unwrap_or(0);
        let mcp_name = table
            .get("mcpName")
            .and_then(toml::Value::as_str)
            .map(str::to_string);
        let command_prefix = table
            .get("commandPrefix")
            .and_then(toml::Value::as_str)
            .map(str::to_string);
        let command_regex = table
            .get("commandRegex")
            .and_then(toml::Value::as_str)
            .map(str::to_string);
        let mut tools: Vec<String> = match table.get("toolName") {
            Some(toml::Value::String(tool)) => vec![tool.clone()],
            Some(toml::Value::Array(tools)) => tools
                .iter()
                .filter_map(|tool| tool.as_str().map(str::to_string))
                .collect(),
            _ => Vec::new(),
        };
        if tools.is_empty() {
            tools.push(
                if mcp_name.is_some() || command_prefix.is_some() || command_regex.is_some() {
                    if mcp_name.is_some() {
                        "mcp_server".to_string()
                    } else {
                        "run_shell_command".to_string()
                    }
                } else {
                    "*".to_string()
                },
            );
        }
        if mcp_name.is_some() && tools.iter().all(|tool| tool == "*") {
            tools = vec!["mcp_server".to_string()];
        }
        for tool in tools {
            let tool = canonical_tool(&tool);
            let specifier = command_prefix.clone().or_else(|| mcp_name.clone());
            let risk = if mcp_name.is_some() {
                RiskAssessment::new(RiskLevel::High, RiskCategory::McpServer, "MCP policy rule")
            } else {
                crate::risk::classify_rule(&format!(
                    "{}({})",
                    tool,
                    specifier.as_deref().unwrap_or("")
                ))
            };
            let raw = format!("{tool}({})", specifier.as_deref().unwrap_or(""));
            let mut rule = PermissionRule::new(
                AgentId::GeminiCli,
                effect,
                "policy",
                tool,
                specifier,
                raw,
                source.path.clone(),
                source.scope,
                source.mutable,
                risk,
            );
            rule.precedence = tier.precedence(priority);
            permissions.push(rule);
        }
    }
}

fn mark_effective(permissions: &mut [PermissionRule]) {
    for index in 0..permissions.len() {
        if permissions[index].effect == Effect::Deny {
            continue;
        }
        let (effect, precedence, tool, specifier) = {
            let rule = &permissions[index];
            (
                rule.effect,
                rule.precedence,
                rule.tool.clone(),
                rule.specifier.clone(),
            )
        };
        let mut shadow = None;
        for candidate in permissions.iter() {
            if candidate.id == permissions[index].id
                || !covers(
                    &candidate.tool,
                    candidate.specifier.as_deref(),
                    &tool,
                    specifier.as_deref(),
                )
            {
                continue;
            }
            if candidate.effect == Effect::Deny && candidate.precedence > precedence {
                shadow = Some(candidate.display.clone());
                break;
            }
            if effect == Effect::Allow
                && candidate.effect == Effect::Ask
                && candidate.precedence > precedence
            {
                shadow = Some(candidate.display.clone());
                break;
            }
        }
        if let Some(shadow) = shadow {
            permissions[index].effective = false;
            permissions[index].shadowed_by = Some(shadow);
        }
    }
}

fn covers(
    deny_tool: &str,
    deny_specifier: Option<&str>,
    allow_tool: &str,
    allow_specifier: Option<&str>,
) -> bool {
    let deny_tool = deny_tool.to_ascii_lowercase();
    let allow_tool = allow_tool.to_ascii_lowercase();
    let tool_match = deny_tool == "*"
        || deny_tool == allow_tool
        || (deny_tool.ends_with('*') && allow_tool.starts_with(deny_tool.trim_end_matches('*')));
    let mcp_match = matches!(deny_tool.as_str(), "mcp" | "mcp_server" | "mcp_tool")
        && is_mcp_tool(&allow_tool)
        && match deny_specifier {
            None => true,
            Some("*") | Some("**") => true,
            Some(server) => {
                let server = server.to_ascii_lowercase();
                allow_tool == "mcp_server"
                    && allow_specifier.is_some_and(|value| value.eq_ignore_ascii_case(&server))
                    || allow_tool.starts_with(&format!("mcp_{server}_"))
                    || allow_tool.starts_with(&format!("mcp__{server}__"))
            }
        };
    if mcp_match {
        return true;
    }
    if !tool_match {
        return false;
    }
    let Some(deny_specifier) = deny_specifier else {
        return true;
    };
    if matches!(deny_specifier, "*" | "**") {
        return true;
    }
    let Some(allow_specifier) = allow_specifier else {
        return false;
    };
    if is_shell_tool(&allow_tool) {
        let deny = deny_specifier.trim_end_matches(":*");
        return allow_specifier == deny || allow_specifier.starts_with(&format!("{deny} "));
    }
    deny_specifier == allow_specifier
        || (deny_specifier.ends_with('*')
            && allow_specifier.starts_with(deny_specifier.trim_end_matches('*')))
}

fn plan_gemini(
    ctx: &DiscoveryContext,
    scan: &AgentScan,
    profile: Profile,
    selection: &Selection,
) -> Result<EditPlan> {
    let mut plan = EditPlan::new(AgentId::GeminiCli, profile);
    for unknown in &scan.coverage.unknown_access {
        plan.skipped.push(SkippedAccess {
            description: unknown.description.clone(),
            source: unknown.source.clone(),
            reason: unknown.reason.clone(),
        });
    }

    let settings_path = ctx.gemini_user_settings();
    let policy_path = ctx.gemini_policy_file();
    let existing_policy = fsutil::read_optional_string(&policy_path)?;
    if !policy_parent_writable(&policy_path, &mut plan.warnings)
        || existing_policy
            .as_deref()
            .is_some_and(|content| !content.starts_with(POLICY_MARKER))
    {
        if existing_policy.is_some() {
            plan.warnings.push(format!(
                "{} exists but is not managed by allowctl; refusing to overwrite it",
                policy_path.display()
            ));
        }
        plan.already_compliant = false;
        return Ok(plan);
    }
    let existing_managed_rules = if matches!(selection, Selection::All) {
        None
    } else {
        match managed_rules_from_text(existing_policy.as_deref().unwrap_or(POLICY_MARKER)) {
            Some(rules) => Some(rules),
            None => {
                plan.warnings.push(format!(
                    "{} contains managed rules that could not be parsed; refusing to rewrite it",
                    policy_path.display()
                ));
                plan.already_compliant = false;
                return Ok(plan);
            }
        }
    };
    let writable = load_writable_json(&settings_path, &mut plan.warnings)?;
    let Some(item) = writable else {
        plan.already_compliant = false;
        return Ok(plan);
    };
    let mut value = item.value;
    let mut summaries: Vec<String> = Vec::new();
    let mut changes = false;
    let mut core_replaced = false;
    let select_all = matches!(selection, Selection::All);
    let selected: Vec<PermissionRule> = scan
        .permissions
        .iter()
        .filter(|rule| {
            selection.includes(rule) && matches!(rule.effect, Effect::Allow | Effect::Ask)
        })
        .cloned()
        .collect();

    // Listing allowctl's file in policyPaths stops Gemini from loading the
    // default user policy directory, which would silently drop the user's own
    // deny rules. Keep loading it unless the user already chose policyPaths.
    let user_policies_dir = ctx.gemini_user_policies_dir();
    let configured_paths = scan
        .settings
        .get("policyPaths")
        .and_then(|count| count.parse::<usize>().ok())
        .unwrap_or(0);
    let allowctl_listed = usize::from(json_array_has(&value, "/policyPaths", &policy_path));
    let keep_user_policies = configured_paths.saturating_sub(allowctl_listed) == 0
        || json_array_has(&value, "/policyPaths", &user_policies_dir);
    if keep_user_policies
        && ensure_policy_path(
            &mut value,
            &user_policies_dir,
            "kept the default user policy directory in policyPaths",
            &mut summaries,
        )?
    {
        changes = true;
    }
    if ensure_policy_path(
        &mut value,
        &policy_path,
        "added the allowctl policy file to policyPaths",
        &mut summaries,
    )? {
        changes = true;
    }
    if keep_user_policies {
        plan.checks.push(Check::JsonArrayContains {
            path: settings_path.clone(),
            pointer: "/policyPaths".to_string(),
            needle: Needle::new(
                &user_policies_dir.to_string_lossy(),
                user_policies_dir.display().to_string(),
            ),
        });
    }

    if select_all {
        if let Some(core) = value.pointer("/tools/core") {
            let Some(array) = core.as_array() else {
                return Err(Error::policy(format!(
                    "{} tools.core is not an array",
                    settings_path.display()
                )));
            };
            let kept: Vec<Value> = array
                .iter()
                .filter(|item| {
                    item.as_str().is_none_or(|raw| {
                        let parsed = parse_rule(raw);
                        !should_remove_for_profile(&canonical_tool(&parsed.tool), profile)
                    })
                })
                .cloned()
                .collect();
            if kept.len() != array.len() {
                let tools = ensure_object(&mut value, "/tools")?;
                tools.insert("core".to_string(), Value::Array(kept));
                summaries.push(
                    "removed write, shell, network, or MCP tools from tools.core".to_string(),
                );
                changes = true;
            }
        } else {
            let tools = ensure_object(&mut value, "/tools")?;
            tools.insert(
                "core".to_string(),
                Value::Array(safe_core(profile).iter().map(|tool| json!(tool)).collect()),
            );
            summaries.push("set tools.core to allowctl's read-only tool set".to_string());
            changes = true;
            core_replaced = true;
        }

        for (pointer, label) in [
            ("/tools/allowed", "tools.allowed"),
            ("/tools/confirmationRequired", "tools.confirmationRequired"),
        ] {
            if remove_dangerous(value.pointer_mut(pointer), profile) {
                summaries.push(format!("removed dangerous entries from {label}"));
                changes = true;
            }
        }
        for (key, expected) in [
            ("disableYoloMode", true),
            ("disableAlwaysAllow", true),
            ("enablePermanentToolApproval", false),
            ("autoAddToPolicyByDefault", false),
        ] {
            if set_object_bool(&mut value, &format!("/security/{key}"), expected)? {
                summaries.push(format!("set security.{key} = {expected}"));
                changes = true;
            }
        }
        if set_object_bool(&mut value, "/security/folderTrust/enabled", true)? {
            summaries.push("enabled folder trust checking".to_string());
            changes = true;
        }
        // `plan` is stricter than `default`; never loosen it.
        let approval_mode = match value
            .pointer("/general/defaultApprovalMode")
            .and_then(Value::as_str)
        {
            Some("plan") => "plan",
            _ => "default",
        };
        if set_object_string(&mut value, "/general/defaultApprovalMode", approval_mode)? {
            summaries.push("set general.defaultApprovalMode = default".to_string());
            changes = true;
        }

        plan.checks.push(Check::JsonArrayContains {
            path: settings_path.clone(),
            pointer: "/policyPaths".to_string(),
            needle: Needle::new(
                &policy_path.to_string_lossy(),
                policy_path.display().to_string(),
            ),
        });
        if core_replaced {
            for tool in safe_core(profile) {
                plan.checks.push(Check::JsonArrayContains {
                    path: settings_path.clone(),
                    pointer: "/tools/core".to_string(),
                    needle: Needle::new(tool, *tool),
                });
            }
        }
        for tool in base_denial_tools(profile) {
            plan.checks.push(Check::JsonArrayExcludes {
                path: settings_path.clone(),
                pointer: "/tools/core".to_string(),
                needle: Needle::new(tool, *tool),
            });
        }
        for (key, expected) in [
            ("disableYoloMode", json!(true)),
            ("disableAlwaysAllow", json!(true)),
            ("enablePermanentToolApproval", json!(false)),
            ("autoAddToPolicyByDefault", json!(false)),
        ] {
            plan.checks.push(Check::JsonValueEquals {
                path: settings_path.clone(),
                pointer: format!("/security/{key}"),
                expected,
            });
        }
        plan.checks.push(Check::JsonValueEquals {
            path: settings_path.clone(),
            pointer: "/security/folderTrust/enabled".to_string(),
            expected: json!(true),
        });
        plan.checks.push(Check::JsonValueEquals {
            path: settings_path.clone(),
            pointer: "/general/defaultApprovalMode".to_string(),
            expected: json!(approval_mode),
        });
    } else {
        for rule in &selected {
            if rule.source_path != settings_path {
                continue;
            }
            let mut removed = false;
            for pointer in [
                "/tools/allowed",
                "/tools/confirmationRequired",
                "/tools/core",
            ] {
                removed |= remove_exact(value.pointer_mut(pointer), &rule.raw);
            }
            if removed {
                summaries.push(format!("removed grant {}", rule.display));
                changes = true;
            }
        }
        plan.checks.push(Check::JsonArrayContains {
            path: settings_path.clone(),
            pointer: "/policyPaths".to_string(),
            needle: Needle::new(
                &policy_path.to_string_lossy(),
                policy_path.display().to_string(),
            ),
        });
    }

    for rule in &selected {
        if rule.source_path != settings_path || rule.pool != "allowed" {
            continue;
        }
        if select_all && !should_remove_for_profile(&rule.tool, profile) {
            continue;
        }
        plan.checks.push(Check::JsonArrayExcludes {
            path: settings_path.clone(),
            pointer: "/tools/allowed".to_string(),
            needle: Needle::new(&rule.raw, rule.display.clone()),
        });
    }

    if changes {
        let after = format_json(&value)?;
        if item.original.as_deref() != Some(after.as_str()) {
            plan.actions.push(FileAction {
                path: settings_path.clone(),
                scope: Scope::User,
                format: SourceFormat::Json,
                before: item.original.clone(),
                after,
                expected_hash: item
                    .original
                    .as_ref()
                    .map(|original| fsutil::sha256_hex(original.as_bytes())),
                summary: summaries,
            });
        }
    }

    {
        let existing = existing_policy;
        {
            let mut desired = if select_all {
                base_managed_rules(profile)
            } else {
                existing_managed_rules.clone().unwrap_or_default()
            };
            if select_all {
                for rule in &selected {
                    if should_remove_for_profile(&rule.tool, profile) && !is_mcp_tool(&rule.tool) {
                        add_managed_rule(&mut desired, ManagedRule::deny(&rule.tool));
                    }
                }
            } else {
                for rule in &selected {
                    add_managed_rule(&mut desired, managed_rule_for(rule));
                }
            }
            let after = format_policy(&desired);
            if existing.as_deref() != Some(after.as_str()) {
                plan.actions.push(FileAction {
                    path: policy_path.clone(),
                    scope: Scope::User,
                    format: SourceFormat::Toml,
                    before: existing.clone(),
                    after,
                    expected_hash: existing
                        .as_ref()
                        .map(|original| fsutil::sha256_hex(original.as_bytes())),
                    summary: vec![format!("wrote {} managed policy rule(s)", desired.len())],
                });
            }
            for rule in &desired {
                for tool in &rule.tools {
                    plan.checks.push(Check::TomlRuleContains {
                        path: policy_path.clone(),
                        array_key: "rule".to_string(),
                        decision: rule.decision.clone(),
                        tool: Some(Needle::new(tool, redact::text(tool))),
                        mcp_name: rule.mcp_name.as_ref().map(|name| {
                            Needle::new(name, format!("mcpName {}", redact::text(name)))
                        }),
                        command_prefix: rule.command_prefix.as_ref().map(|prefix| {
                            Needle::new(prefix, format!("commandPrefix {}", redact::text(prefix)))
                        }),
                        priority: Some(rule.priority as i64),
                    });
                }
                if rule.tools.is_empty() {
                    plan.checks.push(Check::TomlRuleContains {
                        path: policy_path.clone(),
                        array_key: "rule".to_string(),
                        decision: rule.decision.clone(),
                        tool: None,
                        mcp_name: rule.mcp_name.as_ref().map(|name| {
                            Needle::new(name, format!("mcpName {}", redact::text(name)))
                        }),
                        command_prefix: rule.command_prefix.as_ref().map(|prefix| {
                            Needle::new(prefix, format!("commandPrefix {}", redact::text(prefix)))
                        }),
                        priority: Some(rule.priority as i64),
                    });
                }
            }
        }
    }

    plan.already_compliant &= plan.actions.is_empty();
    Ok(plan)
}

fn managed_rule_for(rule: &PermissionRule) -> ManagedRule {
    if rule.pool == "mcp_server"
        || matches!(
            rule.tool.to_ascii_lowercase().as_str(),
            "mcp" | "mcp_server" | "mcp_tool"
        )
    {
        return ManagedRule {
            tools: vec!["*".to_string()],
            mcp_name: Some(rule.specifier.clone().unwrap_or_else(|| "*".to_string())),
            command_prefix: None,
            decision: "deny".to_string(),
            priority: POLICY_RULE_PRIORITY,
            message: None,
        };
    }
    ManagedRule {
        tools: vec![rule.tool.clone()],
        mcp_name: None,
        command_prefix: if is_shell_tool(&rule.tool) {
            rule.specifier.clone()
        } else {
            None
        },
        decision: "deny".to_string(),
        priority: POLICY_RULE_PRIORITY,
        message: None,
    }
}

fn base_managed_rules(profile: Profile) -> Vec<ManagedRule> {
    let mut rules: Vec<ManagedRule> = base_denial_tools(profile)
        .iter()
        .map(|tool| ManagedRule::deny(*tool))
        .collect();
    rules.push(ManagedRule {
        tools: vec!["*".to_string()],
        mcp_name: Some("*".to_string()),
        command_prefix: None,
        decision: "deny".to_string(),
        priority: POLICY_RULE_PRIORITY,
        message: None,
    });
    rules
}

fn base_denial_tools(profile: Profile) -> &'static [&'static str] {
    match profile {
        Profile::Off => &[
            "run_shell_command",
            "write_file",
            "replace",
            "save_memory",
            "web_fetch",
            "google_web_search",
            "invoke_agent",
            "complete_task",
            "list_mcp_resources",
            "read_mcp_resource",
        ],
        Profile::ReadOnly => &[
            "run_shell_command",
            "write_file",
            "replace",
            "save_memory",
            "invoke_agent",
            "complete_task",
            "list_mcp_resources",
            "read_mcp_resource",
        ],
    }
}

fn safe_core(profile: Profile) -> &'static [&'static str] {
    match profile {
        Profile::Off => &[
            "read_file",
            "read_many_files",
            "list_directory",
            "glob",
            "grep_search",
            "ask_user",
            "write_todos",
            "get_internal_docs",
            "enter_plan_mode",
            "exit_plan_mode",
            "update_topic",
        ],
        Profile::ReadOnly => &[
            "read_file",
            "read_many_files",
            "list_directory",
            "glob",
            "grep_search",
            "ask_user",
            "write_todos",
            "get_internal_docs",
            "enter_plan_mode",
            "exit_plan_mode",
            "update_topic",
            "web_fetch",
            "google_web_search",
        ],
    }
}

fn should_remove_for_profile(tool: &str, profile: Profile) -> bool {
    is_shell_tool(tool)
        || is_write_tool(tool)
        || is_delegation_tool(tool)
        || (profile == Profile::Off && is_network_tool(tool))
        || is_mcp_tool(tool)
        || matches!(
            tool.to_ascii_lowercase().as_str(),
            "list_mcp_resources" | "read_mcp_resource"
        )
}

fn add_managed_rule(rules: &mut Vec<ManagedRule>, rule: ManagedRule) {
    if !rules.iter().any(|existing| existing.key() == rule.key()) {
        rules.push(rule);
    }
}

fn managed_rules_from_text(text: &str) -> Option<Vec<ManagedRule>> {
    let value = toml::from_str::<toml::Value>(text).ok()?;
    let Some(rules) = value.get("rule") else {
        return Some(Vec::new());
    };
    let rules = rules.as_array()?;
    let mut output = Vec::new();
    for rule in rules {
        let table = rule.as_table()?;
        const KNOWN_KEYS: &[&str] = &[
            "toolName",
            "mcpName",
            "commandPrefix",
            "decision",
            "priority",
            "denyMessage",
        ];
        if table.keys().any(|key| !KNOWN_KEYS.contains(&key.as_str())) {
            return None;
        }
        if table.get("decision").and_then(toml::Value::as_str) != Some("deny") {
            return None;
        }
        let tools = match table.get("toolName") {
            Some(toml::Value::String(tool)) => vec![tool.clone()],
            Some(toml::Value::Array(tools)) => tools
                .iter()
                .filter_map(|tool| tool.as_str().map(str::to_string))
                .collect(),
            _ => Vec::new(),
        };
        output.push(ManagedRule {
            tools,
            mcp_name: table
                .get("mcpName")
                .and_then(toml::Value::as_str)
                .map(str::to_string),
            command_prefix: table
                .get("commandPrefix")
                .and_then(toml::Value::as_str)
                .map(str::to_string),
            decision: table
                .get("decision")
                .and_then(toml::Value::as_str)
                .unwrap_or("deny")
                .to_string(),
            priority: table
                .get("priority")
                .and_then(toml::Value::as_integer)
                .unwrap_or(POLICY_RULE_PRIORITY as i64)
                .clamp(0, u16::MAX as i64) as u16,
            message: table
                .get("denyMessage")
                .and_then(toml::Value::as_str)
                .map(str::to_string),
        });
    }
    Some(output)
}

fn format_policy(rules: &[ManagedRule]) -> String {
    let mut output = String::from(POLICY_MARKER);
    for rule in rules {
        output.push_str("\n[[rule]]\n");
        let tools: Vec<String> = if rule.tools.is_empty() {
            vec![toml_string("*")]
        } else {
            rule.tools.iter().map(|tool| toml_string(tool)).collect()
        };
        output.push_str(&format!("toolName = [{}]\n", tools.join(", ")));
        if let Some(mcp) = &rule.mcp_name {
            output.push_str(&format!("mcpName = {}\n", toml_string(mcp)));
        }
        if let Some(prefix) = &rule.command_prefix {
            output.push_str(&format!("commandPrefix = {}\n", toml_string(prefix)));
        }
        output.push_str(&format!("decision = {}\n", toml_string(&rule.decision)));
        output.push_str(&format!("priority = {}\n", rule.priority));
        if let Some(message) = &rule.message {
            output.push_str(&format!("denyMessage = {}\n", toml_string(message)));
        }
    }
    output
}

fn toml_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

struct WritableJson {
    original: Option<String>,
    value: Value,
}

fn load_writable_json(path: &Path, warnings: &mut Vec<String>) -> Result<Option<WritableJson>> {
    if fsutil::is_symlink(path) {
        warnings.push(format!(
            "{} is a symbolic link; allowctl will not write through it",
            path.display()
        ));
        return Ok(None);
    }
    match fsutil::read_optional_string(path)? {
        Some(content) => match serde_json::from_str::<Value>(&content) {
            Ok(value) if value.is_object() => Ok(Some(WritableJson {
                original: Some(content),
                value,
            })),
            Ok(_) => {
                warnings.push(format!(
                    "{} is not a JSON object; settings were not changed",
                    path.display()
                ));
                Ok(None)
            }
            Err(error) => {
                warnings.push(format!(
                    "could not parse {}: {error}; settings were not changed",
                    path.display()
                ));
                Ok(None)
            }
        },
        None => {
            let Some(parent) = path.parent() else {
                return Ok(None);
            };
            if !parent.is_dir() {
                warnings.push(format!(
                    "{} does not exist; settings were not changed",
                    path.display()
                ));
                return Ok(None);
            }
            Ok(Some(WritableJson {
                original: None,
                value: json!({}),
            }))
        }
    }
}

fn policy_parent_writable(path: &Path, warnings: &mut Vec<String>) -> bool {
    if fsutil::is_symlink(path) {
        warnings.push(format!(
            "{} is a symbolic link; allowctl will not write through it",
            path.display()
        ));
        return false;
    }
    path.parent().is_some_and(Path::is_dir)
}

fn json_array_has(value: &Value, pointer: &str, path: &Path) -> bool {
    let path = path.to_string_lossy();
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .is_some_and(|paths| paths.iter().any(|item| item.as_str() == Some(&*path)))
}

fn ensure_policy_path(
    value: &mut Value,
    path: &Path,
    summary: &str,
    summaries: &mut Vec<String>,
) -> Result<bool> {
    if json_array_has(value, "/policyPaths", path) {
        return Ok(false);
    }
    let path = path.to_string_lossy().to_string();
    let object = ensure_object(value, "")?;
    let paths = object
        .entry("policyPaths")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| Error::policy("policyPaths is not an array"))?;
    paths.push(json!(path));
    summaries.push(summary.to_string());
    Ok(true)
}

fn ensure_object<'a>(
    value: &'a mut Value,
    pointer: &str,
) -> Result<&'a mut serde_json::Map<String, Value>> {
    let mut current = value;
    if !pointer.is_empty() {
        for part in pointer.trim_start_matches('/').split('/') {
            if !current.is_object() {
                return Err(Error::policy(format!(
                    "cannot create {pointer}: parent is not an object"
                )));
            }
            if current.get(part).is_none() {
                current[part] = json!({});
            }
            current = current.get_mut(part).ok_or_else(|| {
                Error::policy(format!("cannot create {pointer}: missing parent '{part}'"))
            })?;
        }
    }
    current
        .as_object_mut()
        .ok_or_else(|| Error::policy(format!("{pointer} is not an object")))
}

fn set_object_bool(value: &mut Value, pointer: &str, expected: bool) -> Result<bool> {
    let (parent, key) = pointer_parent(pointer)?;
    let object = ensure_object(value, parent)?;
    if object.get(key).and_then(Value::as_bool) == Some(expected) {
        return Ok(false);
    }
    object.insert(key.to_string(), json!(expected));
    Ok(true)
}

fn set_object_string(value: &mut Value, pointer: &str, expected: &str) -> Result<bool> {
    let (parent, key) = pointer_parent(pointer)?;
    let object = ensure_object(value, parent)?;
    if object.get(key).and_then(Value::as_str) == Some(expected) {
        return Ok(false);
    }
    object.insert(key.to_string(), json!(expected));
    Ok(true)
}

fn pointer_parent(pointer: &str) -> Result<(&str, &str)> {
    pointer
        .rfind('/')
        .map(|index| (&pointer[..index], &pointer[index + 1..]))
        .ok_or_else(|| Error::policy("invalid JSON pointer"))
}

fn remove_exact(value: Option<&mut Value>, needle: &str) -> bool {
    let Some(array) = value.and_then(Value::as_array_mut) else {
        return false;
    };
    let before = array.len();
    array.retain(|item| item.as_str() != Some(needle));
    before != array.len()
}

fn remove_dangerous(value: Option<&mut Value>, profile: Profile) -> bool {
    let Some(array) = value.and_then(Value::as_array_mut) else {
        return false;
    };
    let before = array.len();
    array.retain(|item| {
        item.as_str().is_none_or(|raw| {
            let parsed = parse_rule(raw);
            !should_remove_for_profile(&canonical_tool(&parsed.tool), profile)
        })
    });
    before != array.len()
}

fn format_json(value: &Value) -> Result<String> {
    let mut output = serde_json::to_string_pretty(value)
        .map_err(|error| Error::policy(format!("cannot serialize settings: {error}")))?;
    output.push('\n');
    Ok(output)
}

fn setting_is_controllable(
    sources: &[ConfigSource],
    setting_sources: &BTreeMap<String, PathBuf>,
    key: &str,
) -> bool {
    setting_sources
        .get(key)
        .and_then(|path| sources.iter().find(|source| &source.path == path))
        .map(|source| source.mutable)
        .unwrap_or(true)
}

fn trust_status(
    ctx: &DiscoveryContext,
    trust_map: &BTreeMap<String, String>,
    warnings: &mut Vec<String>,
) -> Option<bool> {
    if std::env::var("GEMINI_RESTRICTED_MODE").is_ok_and(|value| value == "true")
        || std::env::var("GEMINI_CLI_TRUST_WORKSPACE").is_ok_and(|value| value == "false")
    {
        return Some(false);
    }
    if std::env::var("GEMINI_CLI_TRUST_WORKSPACE").is_ok_and(|value| value == "true") {
        return Some(true);
    }
    let cwd = normalize_path(&ctx.cwd);
    let mut best: Option<(usize, bool)> = None;
    for (raw, status) in trust_map {
        let raw_path = expand_path(raw);
        let effective_path = if status == "TRUST_PARENT" {
            raw_path.parent().unwrap_or(&raw_path).to_path_buf()
        } else {
            raw_path
        };
        let trusted_path = normalize_path(&effective_path);
        if cwd == trusted_path || cwd.starts_with(&trusted_path) {
            let length = raw.len();
            if best.is_none_or(|(best_length, _)| length > best_length) {
                let trusted = matches!(status.as_str(), "TRUST_FOLDER" | "TRUST_PARENT");
                best = Some((length, trusted));
            }
        }
    }
    if best.is_none() && !trust_map.is_empty() {
        warnings.push(format!(
            "no trustedFolders entry matches {}",
            ctx.cwd.display()
        ));
    }
    best.map(|(_, trusted)| trusted)
}

fn normalize_path(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn expand_path(value: &str) -> PathBuf {
    if let Some(rest) = value.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(value)
}

fn policy_files_in(_ctx: &DiscoveryContext, dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.is_file() && path.extension().and_then(|ext| ext.to_str()) == Some("toml")
        })
        .collect();
    files.sort();
    files
}

fn non_empty_dir(path: &Path) -> Option<PathBuf> {
    std::fs::read_dir(path)
        .ok()
        .and_then(|mut entries| entries.next().map(|_| path.to_path_buf()))
}

fn strip_json_comments(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;
    while let Some(ch) = chars.next() {
        if in_string {
            output.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            output.push(ch);
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'/') {
            for next in chars.by_ref() {
                if next == '\n' {
                    output.push('\n');
                    break;
                }
            }
            continue;
        }
        output.push(ch);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_matching_handles_mcp_and_shell_prefixes() {
        assert!(covers(
            "mcp_server",
            Some("*"),
            "mcp_server",
            Some("github")
        ));
        assert!(covers(
            "run_shell_command",
            Some("git"),
            "run_shell_command",
            Some("git status")
        ));
        assert!(!covers(
            "run_shell_command",
            Some("git"),
            "run_shell_command",
            Some("gitx status")
        ));
        assert!(covers("mcp_*", None, "mcp_server", Some("github")));
        assert!(!covers(
            "mcp_github_create_issue",
            None,
            "mcp_server",
            Some("other")
        ));
    }

    #[test]
    fn comments_are_removed_outside_strings() {
        let value = strip_json_comments("{\"a\":\"http://x\",// hi\n\"b\":true}");
        let parsed: Value = serde_json::from_str(&value).unwrap();
        assert_eq!(parsed["a"], "http://x");
        assert_eq!(parsed["b"], true);
    }

    #[test]
    fn generated_policy_is_parseable() {
        let text = format_policy(&base_managed_rules(Profile::Off));
        let value: toml::Value = toml::from_str(&text).unwrap();
        assert!(value.get("rule").and_then(toml::Value::as_array).is_some());
    }
}
