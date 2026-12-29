//! OpenCode. Version 2 enforces `policies`: a deny in the global configuration
//! outranks agent rules, saved approvals, `--auto`, and anything a project
//! says. Version 1 ignores them and only knows `permission`, which a project can
//! loosen, so both are written and version 1 is reported as residual access.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use allowctl_core::discovery::{managed_preference_profiles, push_unique_source, DiscoveryContext};
use allowctl_core::models::{
    AgentId, AgentScan, Check, ConfigSource, Coverage, CoverageState, EditPlan, Effect, FileAction,
    Finding, McpServerState, Needle, PermissionRule, Profile, RiskAssessment, RiskCategory,
    RiskLevel, Scope, Selection, SkippedAccess, SourceFormat, UnknownAccess,
    ADAPTER_INTERFACE_VERSION,
};
use allowctl_core::{fsutil, jsonc, redact, Error, Result};
use serde_json::{json, Map, Value};

use crate::{AdapterCapabilities, AgentAdapter};

const FILES: [&str; 2] = ["opencode.jsonc", "opencode.json"];

/// OpenCode 1.x adds `$schema` to a file without one, and that edit would make
/// a later undo look like a conflict.
const EMPTY: &str = "{\n  \"$schema\": \"https://opencode.ai/config.json\"\n}\n";

/// What OpenCode 2 allows when no rule says otherwise, by its own names.
const DEFAULT_ACTIONS: &[&str] = &[
    "shell",
    "edit",
    "subagent",
    "webfetch",
    "websearch",
    "external_directory",
];

/// Version 1 names for the actions allowctl denies.
const V1_NAMES: &[(&str, &str)] = &[("shell", "bash"), ("subagent", "task")];

/// OpenCode 2 tools that never ask for permission, so no policy applies to
/// them. Denying them by name hides them, unless a project allows them again.
const UNCHECKED_TOOLS: &[&str] = &["automation_*", "opencode_worktree_*", "opencode_session_*"];

pub struct OpenCodeAdapter;

impl AgentAdapter for OpenCodeAdapter {
    fn agent(&self) -> AgentId {
        AgentId::OpenCode
    }

    fn display_name(&self) -> &'static str {
        "OpenCode"
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            discovery: CoverageState::Full,
            enforcement: CoverageState::Partial,
            can_mutate: true,
            notes: vec![
                "mutates the global opencode.json(c)".to_string(),
                "does not control plugins, OpenCode 1.x project overrides, credentials, or organization policy".to_string(),
            ],
        }
    }

    fn scan(&self, ctx: &DiscoveryContext) -> Result<AgentScan> {
        Ok(scan_opencode(ctx))
    }

    fn plan(
        &self,
        ctx: &DiscoveryContext,
        scan: &AgentScan,
        profile: Profile,
        selection: &Selection,
    ) -> Result<EditPlan> {
        plan_opencode(ctx, scan, profile, selection)
    }
}

/// One `policies` entry.
#[derive(Debug, Clone, PartialEq)]
struct Statement {
    action: String,
    resource: String,
    deny: bool,
}

impl Statement {
    fn deny(action: &str, resource: impl Into<String>) -> Self {
        Self {
            action: action.to_string(),
            resource: resource.into(),
            deny: true,
        }
    }
}

#[derive(Debug, Clone)]
struct Rule {
    action: String,
    resource: String,
    effect: Effect,
    source: PathBuf,
    scope: Scope,
    agent: Option<String>,
}

fn scan_opencode(ctx: &DiscoveryContext) -> AgentScan {
    let dir = &ctx.opencode_dir;
    let global: Vec<PathBuf> = FILES.iter().map(|file| dir.join(file)).collect();

    // Lowest precedence first.
    let mut layers: Vec<(PathBuf, Scope)> =
        global.iter().cloned().map(|p| (p, Scope::User)).collect();
    let mut ancestors = ctx.project_ancestors();
    ancestors.reverse();
    for sub in ["", ".opencode"] {
        for ancestor in &ancestors {
            for file in FILES {
                let path = if sub.is_empty() {
                    ancestor.join(file)
                } else {
                    ancestor.join(sub).join(file)
                };
                if path.exists() && !global.iter().any(|known| fsutil::same_file(known, &path)) {
                    layers.push((path, Scope::Project));
                }
            }
        }
    }
    if let Some(system) = &ctx.opencode_system_dir {
        layers.extend(FILES.iter().map(|file| (system.join(file), Scope::Managed)));
    }

    let mut sources: Vec<ConfigSource> = Vec::new();
    let mut warnings = Vec::new();
    let mut had_errors = false;
    let mut rules: Vec<Rule> = DEFAULT_ACTIONS
        .iter()
        .map(|action| Rule {
            action: action.to_string(),
            resource: "*".to_string(),
            effect: Effect::Allow,
            source: dir.join("opencode.json"),
            scope: Scope::User,
            agent: None,
        })
        .collect();
    let defaults = rules.len();
    let mut agent_rules = Vec::new();
    let mut statements: BTreeMap<usize, Vec<Statement>> = BTreeMap::new();
    let mut servers: BTreeMap<String, (bool, PathBuf, Scope)> = BTreeMap::new();
    let mut plugins: Vec<PathBuf> = Vec::new();

    for (index, (path, scope)) in layers.iter().enumerate() {
        let source = ctx.source(
            AgentId::OpenCode,
            path.clone(),
            *scope,
            SourceFormat::Json,
            *scope == Scope::User,
            (*scope != Scope::User).then_some(
                "allowctl only edits the global configuration, which outranks project policies",
            ),
        );
        let parsed = match (&source.error, source.exists && source.readable) {
            (Some(error), _) => {
                warnings.push(format!("could not read {}: {error}", path.display()));
                had_errors = true;
                None
            }
            (None, false) => None,
            (None, true) => match fsutil::read_to_string(path)
                .map_err(|error| error.to_string())
                .and_then(|text| jsonc::parse(&text).map_err(|error| error.to_string()))
            {
                Ok(value) if value.is_object() => Some(value),
                Ok(_) => {
                    warnings.push(format!(
                        "could not parse {}: it is not a JSON object",
                        path.display()
                    ));
                    had_errors = true;
                    None
                }
                Err(error) => {
                    warnings.push(format!("could not parse {}: {error}", path.display()));
                    had_errors = true;
                    None
                }
            },
        };
        push_unique_source(&mut sources, source);
        let Some(value) = parsed else { continue };

        let rule = |(action, resource, effect): (String, String, Effect)| Rule {
            action,
            resource,
            effect,
            source: path.clone(),
            scope: *scope,
            agent: None,
        };
        rules.extend(permission_rules(&value).into_iter().map(rule));
        for key in ["mode", "agent", "agents"] {
            for (name, agent) in value
                .get(key)
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                agent_rules.extend(permission_rules(agent).into_iter().map(|parts| Rule {
                    agent: Some(name.clone()),
                    ..rule(parts)
                }));
            }
        }
        statements.insert(index, policy_statements(&value));
        for (name, server) in configured_servers(&value) {
            let enabled = if server.get("enabled") == Some(&json!(false))
                || server.get("disabled") == Some(&json!(true))
            {
                Some(false)
            } else if server.get("type").is_some()
                || server.get("enabled").is_some()
                || server.get("disabled").is_some()
            {
                Some(true)
            } else {
                None
            };
            let entry = servers
                .entry(name)
                .or_insert_with(|| (true, path.clone(), *scope));
            if let Some(enabled) = enabled {
                *entry = (enabled, path.clone(), *scope);
            }
        }
        if ["plugin", "plugins"].iter().any(|key| {
            value
                .get(key)
                .and_then(Value::as_array)
                .is_some_and(|items| !items.is_empty())
        }) {
            plugins.push(path.clone());
        }
    }

    // Broader configuration is evaluated later, except that the machine-wide
    // file outranks everything: project, then global, then system.
    let of = |wanted: Scope| -> Vec<Statement> {
        layers
            .iter()
            .enumerate()
            .filter(|(_, (_, scope))| *scope == wanted)
            .filter_map(|(index, _)| statements.get(&index))
            .flatten()
            .cloned()
            .collect()
    };
    let system = of(Scope::Managed);
    let policy: Vec<Statement> = [of(Scope::Project), of(Scope::User), system.clone()].concat();

    let mut permissions: Vec<PermissionRule> = Vec::new();
    let mut push = |rule: &Rule, shadowed: Option<String>, pool: &str| {
        let resource = (rule.resource != "*").then(|| rule.resource.clone());
        let raw = match &rule.agent {
            Some(agent) => format!("{agent}: {}({})", rule.action, rule.resource),
            None => format!("{}({})", rule.action, rule.resource),
        };
        let mut permission = PermissionRule::new(
            AgentId::OpenCode,
            rule.effect,
            pool,
            rule.action.clone(),
            resource,
            raw,
            rule.source.clone(),
            rule.scope,
            true,
            risk(&rule.action, &rule.resource),
        );
        let key = format!("{}:{}", rule.action, rule.resource);
        // Only the machine-wide file can lift allowctl's global deny.
        permission.controllable = !lifted(&system, "tool.use", &key);
        if rule.effect != Effect::Deny {
            permission.shadowed_by = shadowed.or_else(|| {
                blocked(&policy, "tool.use", &key).then(|| "a deny policy".to_string())
            });
            permission.effective = permission.shadowed_by.is_none();
        }
        permissions.push(permission);
    };
    for (index, rule) in rules.iter().enumerate() {
        let shadowed = rules[index + 1..]
            .iter()
            .any(|later| {
                covers(&later.action, &rule.action) && covers(&later.resource, &rule.resource)
            })
            .then(|| "a later rule".to_string());
        push(
            rule,
            shadowed,
            if index < defaults {
                "default"
            } else {
                "permission"
            },
        );
    }
    for rule in &agent_rules {
        push(rule, None, "agent");
    }

    let mut unknown_access = Vec::new();
    for (name, (enabled, path, scope)) in &servers {
        let mut rule = PermissionRule::new(
            AgentId::OpenCode,
            Effect::Allow,
            "mcp_server",
            "mcp_server",
            Some(name.clone()),
            name.clone(),
            path.clone(),
            *scope,
            !lifted(&system, "mcp.use", name),
            RiskAssessment::new(
                RiskLevel::High,
                RiskCategory::McpServer,
                "MCP server can expose arbitrary tools and network access",
            ),
        );
        rule.mcp_server = Some(McpServerState {
            enabled: *enabled,
            trusted: false,
        });
        if !enabled {
            rule.shadowed_by = Some("disabled in configuration".to_string());
        } else if blocked(&policy, "mcp.use", name) {
            rule.shadowed_by = Some("a deny policy".to_string());
        }
        rule.effective = rule.shadowed_by.is_none();
        permissions.push(rule);
    }

    let findings = permissions
        .iter()
        .filter(|rule| {
            rule.is_grant()
                && rule.effect == Effect::Allow
                && rule.pool != "mcp_server"
                && rule.risk.level.is_at_least(RiskLevel::High)
        })
        .map(|rule| {
            Finding::new(
                AgentId::OpenCode,
                rule.risk.level,
                rule.risk.category,
                format!(
                    "{} {} permission is enabled",
                    rule.risk.level.label(),
                    rule.risk.category.label()
                ),
                if rule.pool == "default" {
                    format!("OpenCode allows {} unless told otherwise", rule.display)
                } else {
                    format!(
                        "{} rule {} from {} ({})",
                        rule.effect,
                        rule.display,
                        rule.source_path.display(),
                        rule.scope
                    )
                },
                vec![rule.id.clone()],
                Some(rule.source_path.clone()),
                rule.controllable,
            )
        })
        .collect();

    let mut plugin_roots = vec![dir.clone()];
    plugin_roots.extend(ancestors.iter().map(|ancestor| ancestor.join(".opencode")));
    plugin_roots.extend(ctx.opencode_system_dir.clone());
    for root in plugin_roots {
        for name in ["plugin", "plugins", "tool", "tools"] {
            let path = root.join(name);
            if std::fs::read_dir(&path).is_ok_and(|mut entries| entries.next().is_some()) {
                plugins.push(path);
            }
        }
    }
    for path in plugins {
        unknown_access.push(
            UnknownAccess::new(
                "OpenCode plugins or custom tools",
                Some(path),
                "plugins run their own code outside OpenCode's permissions and policies",
                RiskLevel::High,
            )
            .bypassing_policy(),
        );
    }

    let installed = dir.is_dir();
    if installed {
        let version_1 = UnknownAccess::new(
            "OpenCode 1.x",
            None,
            "version 1 ignores policies, so a project's settings can undo these restrictions there; use OpenCode 2.2.3 or later",
            RiskLevel::High,
        );
        // Only version 2 writes these files.
        let has_version_2 = ["service.json", "cli.json"]
            .iter()
            .any(|file| dir.join(file).exists());
        unknown_access.push(if has_version_2 {
            version_1
        } else {
            version_1.bypassing_policy()
        });
        for path in managed_preference_profiles(ctx, "ai.opencode.managed") {
            unknown_access.push(
                UnknownAccess::new(
                    "OpenCode managed preferences",
                    Some(path),
                    "allowctl does not read this profile, and it outranks allowctl's policies",
                    RiskLevel::High,
                )
                .bypassing_policy(),
            );
        }
        for name in ["OPENCODE_CONFIG", "OPENCODE_CONFIG_CONTENT"] {
            if std::env::var_os(name).is_some_and(|value| !value.is_empty()) {
                unknown_access.push(
                    UnknownAccess::new(
                        format!("Configuration from {name}"),
                        None,
                        "allowctl does not read configuration passed through the environment",
                        RiskLevel::High,
                    )
                    .bypassing_policy(),
                );
            }
        }
        for (description, reason, severity) in [
            (
                "OpenCode Console organization policy",
                "an organization you are signed in to can lift global policies; allowctl cannot see it",
                RiskLevel::Medium,
            ),
            (
                "OpenCode credentials, saved sessions, and upstream account permissions",
                "allowctl does not read, modify, or revoke credentials or sessions",
                RiskLevel::High,
            ),
            (
                "OpenCode git worktrees and scheduled prompts",
                "allowctl hides these tools, but policies do not cover them, so a project can turn them back on",
                RiskLevel::Medium,
            ),
            (
                "Permissions in OpenCode agent files",
                "allowctl does not list rules in agents/*.md; global policies outrank them",
                RiskLevel::Low,
            ),
        ] {
            unknown_access.push(UnknownAccess::new(description, None, reason, severity));
        }
    }

    AgentScan {
        agent: AgentId::OpenCode,
        installed,
        permissions: if installed { permissions } else { Vec::new() },
        findings: if installed { findings } else { Vec::new() },
        coverage: Coverage {
            discovery: match (installed, had_errors) {
                (false, _) => CoverageState::None,
                (true, true) => CoverageState::Partial,
                (true, false) => CoverageState::Full,
            },
            enforcement: CoverageState::Partial,
            unknown_access,
        },
        sources,
        settings: BTreeMap::new(),
        setting_sources: BTreeMap::new(),
        adapter_version: ADAPTER_INTERFACE_VERSION,
        warnings,
    }
}

/// `tools`, `permission` (version 1), then `permissions` (version 2), in order.
fn permission_rules(value: &Value) -> Vec<(String, String, Effect)> {
    let mut found: Vec<(String, String, Effect)> = Vec::new();
    for (tool, enabled) in value
        .get("tools")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if let Some(enabled) = enabled.as_bool() {
            let effect = if enabled { Effect::Allow } else { Effect::Deny };
            found.push((tool.clone(), "*".to_string(), effect));
        }
    }
    match value.get("permission") {
        Some(Value::String(all)) => {
            if let Some(effect) = effect(all) {
                found.push(("*".to_string(), "*".to_string(), effect));
            }
        }
        Some(Value::Object(actions)) => {
            for (action, rule) in actions {
                match rule {
                    Value::String(all) => {
                        if let Some(effect) = effect(all) {
                            found.push((action.clone(), "*".to_string(), effect));
                        }
                    }
                    Value::Object(resources) => {
                        for (resource, value) in resources {
                            if let Some(effect) = value.as_str().and_then(effect) {
                                found.push((action.clone(), resource.clone(), effect));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    for rule in value
        .get("permissions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let text = |key: &str| rule.get(key).and_then(Value::as_str);
        if let (Some(action), Some(resource), Some(effect)) = (
            text("action"),
            text("resource"),
            text("effect").and_then(effect),
        ) {
            found.push((action.to_string(), resource.to_string(), effect));
        }
    }

    found
        .into_iter()
        .flat_map(|(action, resource, effect)| {
            let action = match action.as_str() {
                "bash" => "shell".to_string(),
                "task" => "subagent".to_string(),
                "write" | "patch" => "edit".to_string(),
                _ => action,
            };
            // `*` says nothing to a reader, so name what it covers.
            let names: Vec<String> = if action == "*" && effect != Effect::Deny {
                DEFAULT_ACTIONS
                    .iter()
                    .map(|name| name.to_string())
                    .collect()
            } else {
                vec![action]
            };
            names
                .into_iter()
                .map(move |name| (name, resource.clone(), effect))
        })
        .collect()
}

fn effect(value: &str) -> Option<Effect> {
    match value {
        "allow" => Some(Effect::Allow),
        "ask" => Some(Effect::Ask),
        "deny" => Some(Effect::Deny),
        _ => None,
    }
}

fn policy_statements(value: &Value) -> Vec<Statement> {
    [
        value.pointer("/experimental/policies"),
        value.get("policies"),
    ]
    .into_iter()
    .flatten()
    .filter_map(Value::as_array)
    .flatten()
    .filter_map(|item| {
        Some(Statement {
            action: item.get("action")?.as_str()?.to_string(),
            resource: item.get("resource")?.as_str()?.to_string(),
            deny: match item.get("effect")?.as_str()? {
                "deny" => true,
                "allow" => false,
                _ => return None,
            },
        })
    })
    .collect()
}

/// Servers under `mcp` (version 1) and `mcp.servers` (version 2).
fn configured_servers(value: &Value) -> Vec<(String, Value)> {
    let Some(mcp) = value.get("mcp").and_then(Value::as_object) else {
        return Vec::new();
    };
    let is_v1_entry =
        |server: &Value| server.get("type").is_some() || server.get("enabled").is_some();
    let nested = mcp
        .get("servers")
        .filter(|servers| !servers.get("type").is_some_and(Value::is_string))
        .and_then(Value::as_object);
    mcp.iter()
        .filter(|(_, server)| is_v1_entry(server))
        .filter(|(name, _)| *name != "servers" || nested.is_none())
        .chain(nested.into_iter().flatten())
        .map(|(name, server)| (name.clone(), server.clone()))
        .collect()
}

fn risk(action: &str, resource: &str) -> RiskAssessment {
    match action {
        "external_directory" => RiskAssessment::new(
            RiskLevel::Medium,
            RiskCategory::FileRead,
            "files outside the project can be reached",
        ),
        "opencode_read_mcp_resource" | "opencode_list_mcp_resources" => RiskAssessment::new(
            RiskLevel::High,
            RiskCategory::McpServer,
            "MCP resource access",
        ),
        "question" | "todowrite" | "lsp" | "doom_loop" | "execute" => RiskAssessment::new(
            RiskLevel::Low,
            RiskCategory::Other,
            "no file, shell, or network reach of its own",
        ),
        _ if resource == "*" => crate::risk::classify_rule(action),
        _ => crate::risk::classify_rule(&format!("{action}({resource})")),
    }
}

/// Whether every value that matches `inner` also matches `outer`, using
/// OpenCode's whole-value wildcards. A trailing ` *` also matches no arguments.
fn covers(outer: &str, inner: &str) -> bool {
    fn matches(pattern: &[u8], text: &[u8]) -> bool {
        let (mut p, mut t) = (0, 0);
        let mut retry: Option<(usize, usize)> = None;
        while t < text.len() {
            if pattern.get(p) == Some(&b'*') {
                retry = Some((p + 1, t));
                p += 1;
            } else if pattern
                .get(p)
                .is_some_and(|byte| (*byte == b'?' && text[t] != b'*') || *byte == text[t])
            {
                p += 1;
                t += 1;
            } else if let Some((after, from)) = retry {
                p = after;
                t = from + 1;
                retry = Some((after, t));
            } else {
                return false;
            }
        }
        pattern[p..].iter().all(|byte| *byte == b'*')
    }
    matches(outer.as_bytes(), inner.as_bytes())
        || outer
            .strip_suffix(" *")
            .is_some_and(|bare| matches(bare.as_bytes(), inner.as_bytes()))
}

fn overlaps(statement: &Statement, action: &str, resource: &str) -> bool {
    statement.action == action
        && (covers(&statement.resource, resource) || covers(resource, &statement.resource))
}

/// Whether the ordered statements deny all of `resource`. The last match wins,
/// so an allow for even part of it after the deny leaves a gap.
fn blocked(statements: &[Statement], action: &str, resource: &str) -> bool {
    let mut denied = false;
    for statement in statements {
        if statement.deny {
            denied |= statement.action == action && covers(&statement.resource, resource);
        } else if overlaps(statement, action, resource) {
            denied = false;
        }
    }
    denied
}

fn lifted(statements: &[Statement], action: &str, resource: &str) -> bool {
    statements
        .iter()
        .any(|statement| !statement.deny && overlaps(statement, action, resource))
}

/// The permission action of an MCP server's tools, `<server>_<tool>`.
fn server_action(name: &str) -> String {
    let name: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    format!("{name}_*")
}

fn plan_opencode(
    ctx: &DiscoveryContext,
    scan: &AgentScan,
    profile: Profile,
    selection: &Selection,
) -> Result<EditPlan> {
    let mut plan = EditPlan::new(AgentId::OpenCode, profile);
    plan.skipped.extend(
        scan.coverage
            .unknown_access
            .iter()
            .map(|unknown| SkippedAccess {
                description: unknown.description.clone(),
                source: unknown.source.clone(),
                reason: unknown.reason.clone(),
            }),
    );

    let selected: Vec<&PermissionRule> = scan
        .permissions
        .iter()
        .filter(|rule| rule.effect != Effect::Deny && selection.includes(rule))
        .collect();
    // `(action, resource)` pairs to deny, and MCP servers to block.
    let mut denials: Vec<(String, String)> = Vec::new();
    let mut statements: Vec<Statement> = Vec::new();
    let every = "*".to_string();
    match selection {
        Selection::All => {
            let actions: &[&str] = match profile {
                Profile::ReadOnly => &[],
                Profile::Off => &["webfetch", "websearch"],
            };
            for action in [
                "edit",
                "shell",
                "subagent",
                "generate_image",
                "generate_video",
            ]
            .iter()
            .chain(actions)
            {
                denials.push((action.to_string(), every.clone()));
            }
            for action in ["opencode_list_mcp_resources", "opencode_read_mcp_resource"] {
                denials.push((action.to_string(), every.clone()));
            }
            statements.push(Statement::deny("mcp.use", "*"));
        }
        Selection::Grants(_) => {
            if selected.is_empty() {
                return Ok(plan);
            }
        }
        // Claude Code only (build_plan checks); never a denial here.
        Selection::AskFirst(_) | Selection::Forget(_) => return Ok(plan),
    }
    for rule in &selected {
        if rule.pool == "mcp_server" {
            // `mcp.use` needs OpenCode 2.2.3; the tool rule covers older ones.
            denials.push((server_action(&rule.raw), every.clone()));
            if matches!(selection, Selection::Grants(_)) {
                statements.push(Statement::deny("mcp.use", rule.raw.clone()));
            }
        } else if matches!(selection, Selection::Grants(_)) {
            denials.push((
                rule.tool.clone(),
                rule.specifier.clone().unwrap_or_else(|| every.clone()),
            ));
        }
    }
    denials.dedup();
    statements.extend(
        denials
            .iter()
            .map(|(action, resource)| Statement::deny("tool.use", format!("{action}:{resource}"))),
    );

    // OpenCode reads both files, and versions differ on which one wins, so a
    // restriction in one must not be undone by the other.
    let mut paths: Vec<PathBuf> = FILES
        .iter()
        .map(|file| ctx.opencode_dir.join(file))
        .filter(|path| path.exists() || fsutil::is_symlink(path))
        .collect();
    if paths.is_empty() {
        paths.push(ctx.opencode_dir.join("opencode.json"));
    }
    for path in paths {
        let Some((before, value)) = load(&path, &mut plan.warnings)? else {
            plan.already_compliant = false;
            continue;
        };
        let mut after = before
            .clone()
            .filter(|text| !text.trim().is_empty())
            .unwrap_or_else(|| EMPTY.to_string());
        let mut summary = Vec::new();

        let existing = policy_statements(&value);
        let missing: Vec<&Statement> = statements
            .iter()
            .filter(|statement| {
                // Verification looks for these exact entries, so a broader deny
                // of the user's own does not replace them.
                !existing.contains(statement)
                    || !blocked(&existing, &statement.action, &statement.resource)
            })
            .collect();
        if !missing.is_empty() {
            let mut list = array(&path, &value, "policies")?;
            list.extend(missing.iter().map(|statement| {
                json!({ "action": statement.action, "resource": statement.resource, "effect": "deny" })
            }));
            after = set(&path, &after, "policies", &Value::Array(list))?;
            summary.push(format!("added {} deny policies", missing.len()));
        }

        // Version 1 ignores policies. In version 2 this also hides the tools
        // from the model, which is all that stops the unchecked ones.
        let mut v1: Vec<String> = denials
            .iter()
            .filter(|(_, resource)| resource == "*")
            .map(|(action, _)| action.clone())
            .collect();
        if matches!(selection, Selection::All) {
            v1.extend(UNCHECKED_TOOLS.iter().map(|tool| tool.to_string()));
        }
        if value.get("permissions").is_some() {
            let mut list = array(&path, &value, "permissions")?;
            let count = list.len();
            let current = |list: &[Value], action: &str| {
                permission_rules(&json!({ "permissions": list }))
                    .iter()
                    .rfind(|(name, _, _)| covers(name, action) || covers(action, name))
                    .is_some_and(|(name, resource, effect)| {
                        *effect == Effect::Deny && covers(name, action) && resource == "*"
                    })
            };
            for action in &v1 {
                if !current(&list, action) {
                    list.push(json!({ "action": action, "resource": "*", "effect": "deny" }));
                }
            }
            if list.len() > count {
                summary.push(format!("denied {} permissions", list.len() - count));
                after = set(&path, &after, "permissions", &Value::Array(list))?;
            }
        }
        if let Some(permission) = denied_permission(&path, &value, &v1)? {
            summary.push("denied the same permissions for OpenCode 1.x".to_string());
            after = set(&path, &after, "permission", &permission)?;
        }

        for statement in &statements {
            plan.checks.push(Check::OpencodePolicyDenies {
                path: path.clone(),
                action: statement.action.clone(),
                resource: Needle::new(&statement.resource, redact::text(&statement.resource)),
            });
        }
        if summary.is_empty() {
            continue;
        }
        plan.actions.push(FileAction {
            path,
            scope: Scope::User,
            format: SourceFormat::Json,
            expected_hash: before
                .as_ref()
                .map(|text| fsutil::sha256_hex(text.as_bytes())),
            before,
            after,
            summary,
        });
    }
    plan.already_compliant &= plan.actions.is_empty();
    Ok(plan)
}

/// The version 1 `permission` object with `actions` denied last, since later
/// keys win. `None` when nothing needs to change.
fn denied_permission(path: &Path, value: &Value, actions: &[String]) -> Result<Option<Value>> {
    let mut object = permission_object(path, value)?;
    let mut changed = false;
    for action in actions {
        let name = V1_NAMES
            .iter()
            .find(|(new, _)| new == action)
            .map_or(action.as_str(), |(_, old)| *old);
        let last = object
            .iter()
            .rfind(|(key, _)| covers(key, name) || covers(name, key));
        if last.is_some_and(|(key, value)| value == "deny" && covers(key, name)) {
            continue;
        }
        object.shift_remove(name);
        object.insert(name.to_string(), json!("deny"));
        changed = true;
    }
    Ok(changed.then_some(Value::Object(object)))
}

fn permission_object(path: &Path, value: &Value) -> Result<Map<String, Value>> {
    match value.get("permission") {
        None | Some(Value::Null) => Ok(Map::new()),
        Some(Value::String(all)) => Ok(Map::from_iter([("*".to_string(), json!(all))])),
        Some(Value::Object(object)) => Ok(object.clone()),
        Some(_) => Err(Error::policy(format!(
            "{}: `permission` is not an object",
            path.display()
        ))),
    }
}

fn array(path: &Path, value: &Value, key: &str) -> Result<Vec<Value>> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => Ok(items.clone()),
        Some(_) => Err(Error::policy(format!(
            "{}: `{key}` is not an array",
            path.display()
        ))),
    }
}

fn set(path: &Path, text: &str, key: &str, value: &Value) -> Result<String> {
    let after = jsonc::set_key(text, key, value);
    // The file is the user's, so check the edit before anything is written.
    after
        .filter(|after| jsonc::parse(after).is_ok_and(|parsed| parsed.get(key) == Some(value)))
        .ok_or_else(|| Error::policy(format!("{}: could not edit `{key}`", path.display())))
}

/// The file's text and value; `None`, with a warning, if it must not be edited.
fn load(path: &Path, warnings: &mut Vec<String>) -> Result<Option<(Option<String>, Value)>> {
    if fsutil::is_symlink(path) {
        warnings.push(format!(
            "{} is a symbolic link; allowctl will not write through it",
            path.display()
        ));
        return Ok(None);
    }
    let Some(text) = fsutil::read_optional_string(path)? else {
        return Ok(path
            .parent()
            .is_some_and(Path::is_dir)
            .then(|| (None, json!({}))));
    };
    match jsonc::parse(&text) {
        Ok(value) if value.is_object() => Ok(Some((Some(text), value))),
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
    }
}

/// The global file to register an MCP server in.
pub fn config_file(ctx: &DiscoveryContext) -> PathBuf {
    let [jsonc, json] = FILES.map(|file| ctx.opencode_dir.join(file));
    if jsonc.exists() && !json.exists() {
        jsonc
    } else {
        json
    }
}

/// `content` with `allowctl serve` registered as an MCP server whose `restrict`
/// tool always asks. Unchanged when that is already the case; `None` when a
/// policy blocks the server.
pub fn connect_server(path: &Path, content: &str, command: &str) -> Result<Option<String>> {
    let content = if content.trim().is_empty() {
        EMPTY
    } else {
        content
    };
    let value = jsonc::parse(content).map_err(|error| Error::json(path, error))?;
    if policy_statements(&value).iter().any(|statement| {
        statement.deny && statement.action == "mcp.use" && covers(&statement.resource, "allowctl")
    }) {
        return Ok(None);
    }
    let mut after = content.to_string();

    // Both versions read this shape; `mcp.servers` is version 2 only.
    let mut mcp = match value.get("mcp") {
        None => Map::new(),
        Some(Value::Object(mcp)) => mcp.clone(),
        Some(_) => {
            return Err(Error::policy(format!(
                "{}: `mcp` is not an object",
                path.display()
            )))
        }
    };
    let server = json!({ "type": "local", "command": [command, "serve"] });
    let existing = configured_servers(&value)
        .into_iter()
        .rfind(|(name, _)| name == "allowctl")
        .map(|(_, server)| server);
    let connected = existing.is_some_and(|existing| {
        existing.get("command") == server.get("command")
            && existing.get("enabled") != Some(&json!(false))
            && existing.get("disabled") != Some(&json!(true))
    });
    if !connected {
        match mcp.get_mut("servers").and_then(Value::as_object_mut) {
            Some(servers) if !servers.contains_key("type") => {
                servers.insert("allowctl".to_string(), server);
                mcp.shift_remove("allowctl");
            }
            _ => {
                mcp.insert("allowctl".to_string(), server);
            }
        }
        after = set(path, &after, "mcp", &Value::Object(mcp))?;
    }

    const RESTRICT: &str = "allowctl_restrict";
    if value.get("permissions").is_some() {
        let mut list = array(path, &value, "permissions")?;
        let asks = permission_rules(&json!({ "permissions": list }))
            .iter()
            .rfind(|(action, _, _)| covers(action, RESTRICT))
            .is_some_and(|(_, _, effect)| *effect != Effect::Allow);
        if !asks {
            list.push(json!({ "action": RESTRICT, "resource": "*", "effect": "ask" }));
            after = set(path, &after, "permissions", &Value::Array(list))?;
        }
    }
    let mut permission = permission_object(path, &value)?;
    let asks = permission
        .iter()
        .rfind(|(action, _)| covers(action, RESTRICT))
        .is_some_and(|(_, effect)| effect == "ask" || effect == "deny");
    if !asks {
        permission.shift_remove(RESTRICT);
        permission.insert(RESTRICT.to_string(), json!("ask"));
        after = set(path, &after, "permission", &Value::Object(permission))?;
    }
    Ok(Some(after))
}

/// Whether `text` denies `resource` for `action` with nothing allowing it later.
pub fn policy_denies(
    text: &str,
    action: &str,
    resource: &Needle,
) -> std::result::Result<bool, String> {
    let value = jsonc::parse(text).map_err(|error| error.to_string())?;
    let statements = policy_statements(&value);
    Ok(statements
        .iter()
        .filter(|statement| statement.deny && statement.action == action)
        .any(|statement| {
            resource.matches(&statement.resource)
                && blocked(&statements, action, &statement.resource)
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statement(deny: bool, resource: &str) -> Statement {
        Statement {
            deny,
            ..Statement::deny("tool.use", resource)
        }
    }

    #[test]
    fn wildcards_cover_narrower_patterns_only() {
        for (outer, inner, expected) in [
            ("*", "shell:git *", true),
            ("shell:*", "shell:*", true),
            ("shell:git *", "shell:git", true),
            ("shell:git *", "shell:git push *", true),
            ("shell:git *", "shell:*", false),
            ("shell:?", "shell:*", false),
            ("*.env", "read:a.env", true),
            ("shell:*", "edit:*", false),
        ] {
            assert_eq!(covers(outer, inner), expected, "{outer} {inner}");
        }
    }

    #[test]
    fn an_allow_after_the_deny_leaves_a_gap() {
        let deny = statement(true, "shell:*");
        let gap = statement(false, "shell:git *");
        assert!(blocked(&[gap.clone(), deny.clone()], "tool.use", "shell:*"));
        assert!(!blocked(&[deny.clone(), gap], "tool.use", "shell:*"));
        assert!(blocked(
            &[deny, statement(false, "read:*")],
            "tool.use",
            "shell:*"
        ));
    }

    #[test]
    fn connecting_keeps_comments_and_is_stable() {
        let path = Path::new("opencode.jsonc");
        for text in [
            "{\n  // mine\n  \"permission\": \"allow\",\n}\n",
            "{ // mine\n \"permissions\": [{\"action\":\"*\",\"resource\":\"*\",\"effect\":\"allow\"}], \"mcp\": {\"servers\": {}} }",
        ] {
            let after = connect_server(path, text, "/bin/allowctl").unwrap().unwrap();
            assert!(after.contains("// mine"), "{after}");
            assert_eq!(
                connect_server(path, &after, "/bin/allowctl").unwrap().unwrap(),
                after
            );
            let value = jsonc::parse(&after).unwrap();
            let last = permission_rules(&value).pop().unwrap();
            assert_eq!((last.0.as_str(), last.2), ("allowctl_restrict", Effect::Ask));
            assert_eq!(configured_servers(&value).len(), 1);
        }
        let blocked = r#"{"policies":[{"action":"mcp.use","resource":"*","effect":"deny"}]}"#;
        assert!(connect_server(path, blocked, "/bin/allowctl")
            .unwrap()
            .is_none());
    }
}
