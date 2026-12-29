use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::id::rule_id;

pub const SCHEMA_VERSION: u32 = 1;
pub const ADAPTER_INTERFACE_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentId {
    ClaudeCode,
    Codex,
    GeminiCli,
    #[serde(rename = "opencode")]
    OpenCode,
}

impl AgentId {
    pub const ALL: [AgentId; 4] = [
        AgentId::ClaudeCode,
        AgentId::Codex,
        AgentId::GeminiCli,
        AgentId::OpenCode,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            AgentId::ClaudeCode => "claude_code",
            AgentId::Codex => "codex",
            AgentId::GeminiCli => "gemini_cli",
            AgentId::OpenCode => "opencode",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            AgentId::ClaudeCode => "Claude Code",
            AgentId::Codex => "OpenAI Codex",
            AgentId::GeminiCli => "Gemini CLI",
            AgentId::OpenCode => "OpenCode",
        }
    }

    pub fn cli_name(self) -> &'static str {
        match self {
            AgentId::ClaudeCode => "claude",
            AgentId::Codex => "codex",
            AgentId::GeminiCli => "gemini",
            AgentId::OpenCode => "opencode",
        }
    }

    pub fn is_mvp(self) -> bool {
        matches!(self, AgentId::ClaudeCode | AgentId::Codex)
    }
}

impl fmt::Display for AgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AgentId {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().replace('_', "-").as_str() {
            "claude" | "claude-code" | "claudecode" => Ok(AgentId::ClaudeCode),
            "codex" | "openai-codex" | "openai" => Ok(AgentId::Codex),
            "gemini" | "gemini-cli" | "geminicli" => Ok(AgentId::GeminiCli),
            "opencode" | "open-code" => Ok(AgentId::OpenCode),
            other => Err(format!(
                "unknown agent '{other}' (expected claude, codex, gemini, or opencode)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Managed,
    ProjectLocal,
    Project,
    UserLocal,
    User,
    System,
    Profile,
    Unknown,
}

impl Scope {
    pub fn precedence(self) -> u16 {
        match self {
            Scope::Managed => 100,
            Scope::ProjectLocal => 50,
            Scope::Project => 40,
            Scope::UserLocal => 30,
            Scope::User => 20,
            Scope::System => 10,
            // Only active when selected at launch (`codex --profile`).
            Scope::Profile => 5,
            Scope::Unknown => 0,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Managed => "managed",
            Scope::ProjectLocal => "project-local",
            Scope::Project => "project",
            Scope::UserLocal => "user-local",
            Scope::User => "user",
            Scope::System => "system",
            Scope::Profile => "profile",
            Scope::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceFormat {
    Json,
    Toml,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigSource {
    pub agent: AgentId,
    pub path: PathBuf,
    pub scope: Scope,
    pub format: SourceFormat,
    pub precedence: u16,
    pub exists: bool,
    pub symlink: bool,
    pub readable: bool,
    pub mutable: bool,
    pub mutable_reason: Option<String>,
    pub sha256: Option<String>,
    pub error: Option<String>,
}

impl ConfigSource {
    pub fn label(&self) -> String {
        format!("{} ({})", self.path.display(), self.scope)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    Deny,
    Ask,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Effect::Allow => "allow",
            Effect::Deny => "deny",
            Effect::Ask => "ask",
        }
    }
}

impl fmt::Display for Effect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn rank(self) -> u8 {
        match self {
            RiskLevel::Unknown => 0,
            RiskLevel::Low => 1,
            RiskLevel::Medium => 2,
            RiskLevel::High => 3,
            RiskLevel::Critical => 4,
        }
    }

    pub fn is_at_least(self, threshold: RiskLevel) -> bool {
        self.rank() >= threshold.rank()
    }

    pub fn label(self) -> &'static str {
        match self {
            RiskLevel::Unknown => "UNKNOWN",
            RiskLevel::Low => "LOW",
            RiskLevel::Medium => "MEDIUM",
            RiskLevel::High => "HIGH",
            RiskLevel::Critical => "CRITICAL",
        }
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskCategory {
    ShellExecution,
    FileWrite,
    FileRead,
    NetworkEgress,
    CredentialAccess,
    McpServer,
    Plugin,
    TrustBypass,
    SandboxBypass,
    AgentDelegation,
    Configuration,
    Other,
}

impl RiskCategory {
    pub fn label(self) -> &'static str {
        match self {
            RiskCategory::ShellExecution => "shell execution",
            RiskCategory::FileWrite => "file write",
            RiskCategory::FileRead => "file read",
            RiskCategory::NetworkEgress => "network egress",
            RiskCategory::CredentialAccess => "credential access",
            RiskCategory::McpServer => "MCP server",
            RiskCategory::Plugin => "plugin",
            RiskCategory::TrustBypass => "trust bypass",
            RiskCategory::SandboxBypass => "sandbox bypass",
            RiskCategory::AgentDelegation => "agent delegation",
            RiskCategory::Configuration => "configuration",
            RiskCategory::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub level: RiskLevel,
    pub category: RiskCategory,
    pub reasons: Vec<String>,
}

impl RiskAssessment {
    pub fn new(level: RiskLevel, category: RiskCategory, reason: impl Into<String>) -> Self {
        Self {
            level,
            category,
            reasons: vec![reason.into()],
        }
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reasons.push(reason.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionRule {
    pub id: String,
    pub agent: AgentId,
    pub effect: Effect,
    pub pool: String,
    pub tool: String,
    /// Exact rule text. Kept in memory for planning and never serialized: it can
    /// contain credentials. Use `display` and `id` for anything user-visible.
    #[serde(skip)]
    pub specifier: Option<String>,
    #[serde(skip)]
    pub raw: String,
    /// Redacted summary safe to print and persist.
    #[serde(default)]
    pub display: String,
    pub source_path: PathBuf,
    pub scope: Scope,
    pub precedence: u16,
    pub controllable: bool,
    pub effective: bool,
    pub shadowed_by: Option<String>,
    pub risk: RiskAssessment,
    /// Configured state of an MCP server grant (`pool == "mcp_server"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_server: Option<McpServerState>,
}

/// What an agent's configuration says about one MCP server, independent of how
/// risky allowctl rates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerState {
    /// False when the configuration turns the server off.
    pub enabled: bool,
    /// True when the agent runs the server's tools without confirmation.
    pub trusted: bool,
}

impl PermissionRule {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        agent: AgentId,
        effect: Effect,
        pool: impl Into<String>,
        tool: impl Into<String>,
        specifier: Option<String>,
        raw: impl Into<String>,
        source_path: PathBuf,
        scope: Scope,
        controllable: bool,
        risk: RiskAssessment,
    ) -> Self {
        let pool = pool.into();
        let tool = tool.into();
        let raw = raw.into();
        let id = rule_id(&[
            agent.as_str(),
            effect.as_str(),
            &pool,
            &source_path.to_string_lossy(),
            scope.as_str(),
            &raw,
        ]);
        let display = crate::redact::rule_display(&tool, specifier.as_deref());
        Self {
            id,
            agent,
            effect,
            pool,
            tool,
            specifier,
            raw,
            display,
            source_path,
            scope,
            precedence: scope.precedence(),
            controllable,
            effective: true,
            shadowed_by: None,
            risk,
            mcp_server: None,
        }
    }

    pub fn is_grant(&self) -> bool {
        self.effective && matches!(self.effect, Effect::Allow | Effect::Ask)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub agent: AgentId,
    pub severity: RiskLevel,
    pub category: RiskCategory,
    pub title: String,
    pub detail: String,
    pub rule_ids: Vec<String>,
    pub source: Option<PathBuf>,
    pub controllable: bool,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        agent: AgentId,
        severity: RiskLevel,
        category: RiskCategory,
        title: impl Into<String>,
        detail: impl Into<String>,
        rule_ids: Vec<String>,
        source: Option<PathBuf>,
        controllable: bool,
    ) -> Self {
        let title = title.into();
        let detail = detail.into();
        let id = rule_id(&[
            agent.as_str(),
            &title,
            &rule_ids.join(","),
            &source
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
        ]);
        Self {
            id,
            agent,
            severity,
            category,
            title,
            detail,
            rule_ids,
            source,
            controllable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    Full,
    Partial,
    None,
}

impl CoverageState {
    pub fn label(self) -> &'static str {
        match self {
            CoverageState::Full => "full",
            CoverageState::Partial => "partial",
            CoverageState::None => "none",
        }
    }
}

impl fmt::Display for CoverageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnknownAccess {
    pub description: String,
    pub source: Option<PathBuf>,
    pub reason: String,
    pub severity: RiskLevel,
    /// The surface can act outside the restrictions allowctl writes (hooks, plugins,
    /// unmodeled permission profiles), so verification reports it as residual access.
    #[serde(default)]
    pub bypasses_policy: bool,
}

impl UnknownAccess {
    pub fn new(
        description: impl Into<String>,
        source: Option<PathBuf>,
        reason: impl Into<String>,
        severity: RiskLevel,
    ) -> Self {
        Self {
            description: description.into(),
            source,
            reason: reason.into(),
            severity,
            bypasses_policy: false,
        }
    }

    pub fn bypassing_policy(mut self) -> Self {
        self.bypasses_policy = true;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Coverage {
    pub discovery: CoverageState,
    pub enforcement: CoverageState,
    pub unknown_access: Vec<UnknownAccess>,
}

impl Coverage {
    pub fn new(discovery: CoverageState, enforcement: CoverageState) -> Self {
        Self {
            discovery,
            enforcement,
            unknown_access: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentScan {
    pub agent: AgentId,
    pub installed: bool,
    pub sources: Vec<ConfigSource>,
    pub permissions: Vec<PermissionRule>,
    pub findings: Vec<Finding>,
    pub coverage: Coverage,
    pub settings: BTreeMap<String, String>,
    #[serde(default)]
    pub setting_sources: BTreeMap<String, PathBuf>,
    pub adapter_version: u32,
    pub warnings: Vec<String>,
}

impl AgentScan {
    pub fn grants(&self) -> impl Iterator<Item = &PermissionRule> {
        self.permissions.iter().filter(|rule| rule.is_grant())
    }

    pub fn effective_allow_grants(&self) -> impl Iterator<Item = &PermissionRule> {
        self.permissions
            .iter()
            .filter(|rule| rule.effective && rule.effect == Effect::Allow)
    }

    pub fn max_risk(&self) -> RiskLevel {
        self.permissions
            .iter()
            .filter(|rule| rule.is_grant())
            .map(|rule| rule.risk.level)
            .chain(self.findings.iter().map(|finding| finding.severity))
            .max_by_key(|level| level.rank())
            .unwrap_or(RiskLevel::Low)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: u32,
    pub tool_version: String,
    pub id: String,
    pub created_at: String,
    pub cwd: PathBuf,
    pub agents: Vec<AgentScan>,
    /// Agents found on the machine that allowctl has no adapter for. Their
    /// permissions were not read, restricted, or verified.
    #[serde(default)]
    pub unsupported_agents: Vec<UnsupportedAgent>,
}

/// An agent detected by its configuration location but not supported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedAgent {
    pub id: String,
    pub name: String,
    /// The configuration location whose existence revealed the agent.
    pub evidence: PathBuf,
}

impl ScanReport {
    pub fn new(cwd: PathBuf, agents: Vec<AgentScan>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            id: crate::id::new_id("scan"),
            created_at: crate::id::now_rfc3339(),
            cwd,
            agents,
            unsupported_agents: Vec::new(),
        }
    }

    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.agents.iter().flat_map(|agent| agent.findings.iter())
    }

    pub fn permissions(&self) -> impl Iterator<Item = &PermissionRule> {
        self.agents
            .iter()
            .flat_map(|agent| agent.permissions.iter())
    }

    pub fn grants(&self) -> impl Iterator<Item = &PermissionRule> {
        self.permissions().filter(|rule| rule.is_grant())
    }

    pub fn grant_by_id(&self, id: &str) -> Option<&PermissionRule> {
        self.agents
            .iter()
            .flat_map(|agent| agent.grants())
            .find(|rule| rule.id == id)
    }

    pub fn installed_agents(&self) -> impl Iterator<Item = &AgentScan> {
        self.agents.iter().filter(|agent| agent.installed)
    }

    pub fn risk_counts(&self) -> BTreeMap<RiskLevel, usize> {
        let mut counts = BTreeMap::new();
        for rule in self.grants() {
            *counts.entry(rule.risk.level).or_insert(0) += 1;
        }
        counts
    }

    pub fn max_risk(&self) -> RiskLevel {
        self.agents
            .iter()
            .map(AgentScan::max_risk)
            .max_by_key(|level| level.rank())
            .unwrap_or(RiskLevel::Low)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Off,
    ReadOnly,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Off => "off",
            Profile::ReadOnly => "readonly",
        }
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone)]
pub enum Selection {
    All,
    Grants(Vec<String>),
    /// Take these allow rules away and add nothing, so the agent asks again.
    AskFirst(Vec<String>),
    /// Drop Codex's trust in these folders, which no longer exist.
    Forget(Vec<String>),
}

impl Selection {
    pub fn includes(&self, rule: &PermissionRule) -> bool {
        match self {
            Selection::All => true,
            Selection::Grants(ids) | Selection::AskFirst(ids) | Selection::Forget(ids) => {
                ids.iter().any(|id| id == &rule.id)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct SkippedAccess {
    pub description: String,
    pub source: Option<PathBuf>,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct FileAction {
    pub path: PathBuf,
    pub scope: Scope,
    pub format: SourceFormat,
    pub before: Option<String>,
    pub after: String,
    pub expected_hash: Option<String>,
    pub summary: Vec<String>,
}

/// A configuration value a check looks for, stored as a digest so receipts never
/// hold raw rule text; `label` is the redacted summary shown to users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Needle {
    pub sha256: String,
    pub label: String,
}

impl Needle {
    pub fn new(raw: &str, label: impl Into<String>) -> Self {
        Self {
            sha256: crate::fsutil::sha256_hex(raw.as_bytes()),
            label: label.into(),
        }
    }

    pub fn matches(&self, candidate: &str) -> bool {
        crate::fsutil::sha256_hex(candidate.as_bytes()) == self.sha256
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Check {
    JsonValueEquals {
        path: PathBuf,
        pointer: String,
        expected: serde_json::Value,
    },
    JsonArrayExcludes {
        path: PathBuf,
        pointer: String,
        needle: Needle,
    },
    JsonArrayContains {
        path: PathBuf,
        pointer: String,
        needle: Needle,
    },
    TomlValueEquals {
        path: PathBuf,
        key: String,
        expected: String,
    },
    TomlPathEquals {
        path: PathBuf,
        segments: Vec<String>,
        expected: String,
    },
    TomlArrayExcludes {
        path: PathBuf,
        segments: Vec<String>,
        needle: Needle,
    },
    /// A `[[rule]]` table in a Gemini policy file with matching fields.
    TomlRuleContains {
        path: PathBuf,
        array_key: String,
        decision: String,
        tool: Option<Needle>,
        mcp_name: Option<Needle>,
        command_prefix: Option<Needle>,
        #[serde(default)]
        priority: Option<i64>,
    },
    /// None of these folders is trusted in Codex's config.
    CodexFoldersNotTrusted { path: PathBuf, folders: Vec<Needle> },
    /// A deny in an OpenCode file's `policies` that no later entry lifts.
    OpencodePolicyDenies {
        path: PathBuf,
        action: String,
        resource: Needle,
    },
}

impl Check {
    pub fn path(&self) -> &Path {
        match self {
            Check::JsonValueEquals { path, .. }
            | Check::JsonArrayExcludes { path, .. }
            | Check::JsonArrayContains { path, .. }
            | Check::TomlValueEquals { path, .. }
            | Check::TomlPathEquals { path, .. }
            | Check::TomlArrayExcludes { path, .. }
            | Check::TomlRuleContains { path, .. }
            | Check::CodexFoldersNotTrusted { path, .. }
            | Check::OpencodePolicyDenies { path, .. } => path,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Check::CodexFoldersNotTrusted { path, folders } => format!(
                "{} trusts none of {} folder(s) that were gone",
                path.display(),
                folders.len()
            ),
            Check::JsonValueEquals {
                path,
                pointer,
                expected,
            } => format!("{} {pointer} == {expected}", path.display()),
            Check::JsonArrayExcludes {
                path,
                pointer,
                needle,
            } => format!("{} {pointer} excludes {}", path.display(), needle.label),
            Check::JsonArrayContains {
                path,
                pointer,
                needle,
            } => format!("{} {pointer} contains {}", path.display(), needle.label),
            Check::TomlValueEquals {
                path,
                key,
                expected,
            } => format!("{} {key} == {expected}", path.display()),
            Check::TomlPathEquals {
                path,
                segments,
                expected,
            } => format!(
                "{} {} == {expected}",
                path.display(),
                redacted_segments(segments)
            ),
            Check::TomlArrayExcludes {
                path,
                segments,
                needle,
            } => format!(
                "{} {} excludes {}",
                path.display(),
                redacted_segments(segments),
                needle.label
            ),
            Check::OpencodePolicyDenies {
                path,
                action,
                resource,
            } => format!(
                "{} policies deny {action} {}",
                path.display(),
                resource.label
            ),
            Check::TomlRuleContains {
                path,
                array_key,
                decision,
                tool,
                mcp_name,
                command_prefix,
                priority,
            } => {
                let mut selector = Vec::new();
                if let Some(tool) = tool {
                    selector.push(format!("toolName={}", tool.label));
                }
                if let Some(mcp) = mcp_name {
                    selector.push(format!("mcpName={}", mcp.label));
                }
                if let Some(prefix) = command_prefix {
                    selector.push(format!("commandPrefix={}", prefix.label));
                }
                if let Some(priority) = priority {
                    selector.push(format!("priority={priority}"));
                }
                format!(
                    "{} {array_key} has a {decision} rule {}",
                    path.display(),
                    selector.join(" ")
                )
            }
        }
    }
}

fn redacted_segments(segments: &[String]) -> String {
    segments
        .iter()
        .map(|segment| crate::redact::text(segment))
        .collect::<Vec<_>>()
        .join(".")
}

#[derive(Debug, Clone)]
pub struct EditPlan {
    pub agents: Vec<AgentId>,
    pub profile: Profile,
    pub actions: Vec<FileAction>,
    pub checks: Vec<Check>,
    pub warnings: Vec<String>,
    pub skipped: Vec<SkippedAccess>,
    pub grant_ids: Option<Vec<String>>,
    /// The selected grants go back to asking; nothing is denied.
    pub label: Option<&'static str>,
    pub target_agents: Option<Vec<AgentId>>,
    pub already_compliant: bool,
}

impl EditPlan {
    pub fn new(agent: AgentId, profile: Profile) -> Self {
        Self {
            agents: vec![agent],
            profile,
            actions: Vec::new(),
            checks: Vec::new(),
            warnings: Vec::new(),
            skipped: Vec::new(),
            grant_ids: None,
            label: None,
            target_agents: None,
            already_compliant: true,
        }
    }

    pub fn has_changes(&self) -> bool {
        !self.actions.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub agent: AgentId,
    pub severity: RiskLevel,
    pub description: String,
    pub source: Option<PathBuf>,
    pub controllable: bool,
}

impl PolicyViolation {
    pub fn new(
        agent: AgentId,
        severity: RiskLevel,
        description: impl Into<String>,
        source: Option<PathBuf>,
    ) -> Self {
        Self {
            agent,
            severity,
            description: description.into(),
            source,
            controllable: true,
        }
    }

    pub fn controllable(mut self, controllable: bool) -> Self {
        self.controllable = controllable;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanDiff {
    pub from: String,
    pub to: String,
    pub added: Vec<PermissionRule>,
    pub removed: Vec<PermissionRule>,
    pub changed_risk: Vec<RiskChange>,
    /// Agents both scans covered.
    pub compared: Vec<AgentId>,
    /// Agents only one of the scans covered, so nothing is known about changes.
    pub not_compared: Vec<AgentId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskChange {
    pub id: String,
    pub display: String,
    pub before: RiskLevel,
    pub after: RiskLevel,
}
