//! The default output: what agents can do, in everyday words. `--details`
//! prints the full reports in `output` instead.

use allowctl_core::models::{
    AgentId, AgentScan, Effect, PermissionRule, Profile, RiskCategory, RiskLevel, ScanReport, Scope,
};

use allowctl_policy::{PreparedPlan, VerifyReport};

use crate::output::{safe, unsupported_names};
use crate::reason::REASONS;

const MAX_NAMES: usize = 6;
const MAX_ITEMS: usize = 10;
/// Warnings per agent on the first screen. A longer list is one nobody reads.
const MAX_WARNINGS: usize = 5;
/// What a mode that accepts edits allows. Claude Code's also covers `rm` there.
const EDIT_MODE: &str = "Change or delete files in your project";
/// How `what` opens for a change that makes Claude Code ask.
pub const ASK_FIRST: &str = "ask first: ";
const SEARCH: &str = "Search the web";
const UNNAMED: &str = "a command allowctl can't name";

/// The screen `allowctl` opens with: what matters, and little else. `locked`
/// names the agents that are restricted already.
pub fn print_first(report: &ScanReport, locked: &[(AgentId, Profile)]) {
    print_agents(report, locked, false);
    if !report.unsupported_agents.is_empty() {
        say!(
            "Also found, but not checked: {}.",
            unsupported_names(report)
        );
    }
    if report.installed_agents().next().is_some() {
        say!("allowctl can't control everything, such as your logins or chats already open.");
    }
}

/// Whether no agent may do anything risky without asking, as far as allowctl
/// can tell. One setting it can't make sense of is enough to say no.
pub fn in_good_shape(report: &ScanReport) -> bool {
    report.installed_agents().all(|scan| {
        understood(scan)
            && !abilities(scan, Effect::Allow)
                .iter()
                .any(|ability| ability.high)
    })
}

/// Whether what risk there is, is only worth knowing.
pub fn nothing_urgent(report: &ScanReport) -> bool {
    report.installed_agents().all(|scan| {
        understood(scan)
            && !abilities(scan, Effect::Allow)
                .iter()
                .any(|ability| ability.high && !ability.note)
    })
}

/// What an agent under `profile` can do, in one sentence.
fn lock(agent: AgentId, profile: Profile) -> String {
    let name = agent.display_name();
    match (agent, profile) {
        (AgentId::Codex, _) => format!(
            "{name} is read-only: it must ask you before it changes files or uses the internet."
        ),
        (_, Profile::ReadOnly) => format!("{name} is read-only: it can look, but not touch."),
        (_, Profile::Off) => {
            format!("{name} is locked down: read-only, and no web access.")
        }
    }
}

fn print_agents(report: &ScanReport, locked: &[(AgentId, Profile)], full: bool) {
    for scan in report.installed_agents() {
        let name = scan.agent.display_name();
        let lock = locked
            .iter()
            .find(|(agent, _)| *agent == scan.agent)
            .map(|(agent, profile)| lock(*agent, *profile));
        let mut allowed = abilities(scan, Effect::Allow);
        // "Not touch" and then a list of websites reads like a contradiction, so
        // the web goes in the sentence itself.
        let web = locked.contains(&(scan.agent, Profile::ReadOnly))
            && scan.agent != AgentId::Codex
            && allowed.iter().any(Ability::is_web);
        let lock = if web {
            allowed.retain(|ability| !ability.is_web());
            Some(format!(
                "{name} is read-only: it can read files and use the web, but not run commands or change files."
            ))
        } else {
            lock
        };
        let unreadable: Vec<String> = scan.warnings.iter().filter_map(|w| unreadable(w)).collect();
        let high = allowed.iter().any(|ability| ability.high);
        if let Some(lock) = &lock {
            say!("{lock}");
        }
        if allowed.is_empty() && !unreadable.is_empty() {
            say!("{name}: allowctl can't tell what it may do.");
        } else if allowed.is_empty() || (!high && !full) {
            if lock.is_none() {
                if allowed.is_empty() {
                    say!("{name}: nothing is pre-approved in its settings.");
                } else {
                    say!("{name}: nothing risky found in its settings.");
                }
            }
        } else {
            match lock {
                Some(_) => say!("It can also do this without asking you:\n"),
                None => say!("{name} can do this without asking you:\n"),
            }
            let (mut warnings, mut minor) = (0, 0);
            let mut notes: Vec<String> = Vec::new();
            for ability in &allowed {
                if ability.high && !ability.note {
                    warnings += 1;
                    if full || warnings <= MAX_WARNINGS {
                        say!("  ! {}", safe(&ability.text));
                    }
                } else if full {
                    let mark = if ability.note { '*' } else { '-' };
                    say!("  {mark} {}", safe(&ability.text));
                } else if ability.note {
                    notes.extend(ability.names.iter().cloned());
                } else {
                    minor += ability.names.len();
                }
            }
            if !full && warnings > MAX_WARNINGS {
                say!(
                    "  ! and {} more. See them all: allowctl scan",
                    warnings - MAX_WARNINGS
                );
            }
            if !notes.is_empty() {
                say!("  Worth knowing: {}", safe(&list(&notes)));
            }
            if minor > 0 {
                say!(
                    "{}and {minor} lower-risk thing{}",
                    if notes.is_empty() { "    " } else { "  " },
                    if minor == 1 { "" } else { "s" }
                );
            }
        }
        print_leftovers(scan);
        print_gone_folders(scan);
        for problem in &unreadable {
            say!("  ! allowctl can't read {}", safe(problem));
        }
        if full {
            print_rest(scan);
        }
        for warning in scan
            .warnings
            .iter()
            .filter(|w| unreadable_path(w).is_none())
        {
            say!("  Note: {}", safe(warning));
        }
        say!();
    }
    if report.installed_agents().next().is_none() {
        say!("allowctl found no Claude Code, Codex, Gemini CLI, or OpenCode settings, so there is nothing to restrict.\n");
    }
}

/// Rules that allow nothing real are no ability, but they are clutter.
fn print_leftovers(scan: &AgentScan) {
    let rules: Vec<&PermissionRule> = scan
        .grants()
        .filter(|rule| rule.effect == Effect::Allow && crate::card::is_leftover(rule))
        .collect();
    if rules.is_empty() {
        return;
    }
    let fix = if rules.iter().any(|rule| rule.controllable) {
        " To clean up: allowctl revoke"
    } else {
        ""
    };
    say!("  Note: {}.{fix}", safe(&leftovers(&rules)));
}

/// What `allowctl tidy` would clean up.
fn print_gone_folders(scan: &AgentScan) {
    let count = crate::card::gone_folders(scan)
        .filter(|rule| rule.controllable)
        .count();
    let name = short_name(scan.agent);
    match count {
        0 => {}
        1 => {
            say!("  Note: {name} trusts 1 folder that no longer exists. To clean up: allowctl tidy")
        }
        _ => say!(
            "  Note: {name} trusts {count} folders that no longer exist. To clean up: allowctl tidy"
        ),
    }
}

/// `2 is a leftover rule, not a real command`
fn leftovers(rules: &[&PermissionRule]) -> String {
    let mut names: Vec<String> = Vec::new();
    for name in rules.iter().map(|rule| brief(rule)) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if names.len() == 1 {
        format!("{} is a leftover rule, not a real command", names[0])
    } else {
        format!(
            "{} are leftover rules, not real commands",
            and(&names.iter().map(String::as_str).collect::<Vec<_>>())
        )
    }
}

/// What an agent asks about, and what it is connected to.
fn print_rest(scan: &AgentScan) {
    let asked = abilities(scan, Effect::Ask);
    if !asked.is_empty() {
        say!("\nIt asks you first:\n");
        for ability in &asked {
            say!("  - {}", safe(&ability.text));
        }
    }
    let mut first = true;
    for (label, pool) in [
        ("Connected tools (MCP)", "mcp_server"),
        ("Plugins", "plugin"),
    ] {
        let names: Vec<String> = scan
            .grants()
            .filter(|rule| rule.pool == pool)
            .map(|rule| inner(&rule.display).unwrap_or(&rule.display))
            // `name@marketplace`
            .map(|name| name.split('@').next().unwrap_or(name).to_string())
            .collect();
        if !names.is_empty() {
            if first {
                say!();
            }
            first = false;
            say!("{label}: {}", safe(&list(&names)));
        }
    }
}

pub fn print_scan(report: &ScanReport, locked: &[(AgentId, Profile)]) {
    print_agents(report, locked, true);
    let has = |note: bool| {
        report.installed_agents().any(|scan| {
            abilities(scan, Effect::Allow)
                .iter()
                .any(|ability| ability.high && ability.note == note)
        })
    };
    if has(false) {
        say!("! can do real damage if something goes wrong.");
    }
    if has(true) {
        say!("* is worth knowing, and usually fine.");
    }
    if !report.unsupported_agents.is_empty() {
        say!(
            "Also found, but not checked: {}.",
            unsupported_names(report)
        );
    }
    if report
        .installed_agents()
        .any(|scan| !scan.coverage.unknown_access.is_empty())
    {
        say!(
            "allowctl can't control everything, such as your logins or chats already open. \
             See what: allowctl scan --details"
        );
    }
}

/// Every word `line` uses for an ability, most serious first.
const WORDS: [&str; 14] = [
    "unreadable",
    "anything",
    "no sandbox",
    "no prompts",
    "auto mode",
    "any shell",
    "some shell",
    "secrets",
    "edits",
    "web",
    "some sites",
    "agents",
    "MCP tools",
    "other",
];

/// What agents can do here without asking, on one line. It names no paths, rules,
/// or servers, so it can sit on a shared screen. It is never
/// shortened: a cut would hide an ability from whoever reads it. With `names`,
/// which is asked for, each agent's servers are named after their count.
pub fn line(report: &ScanReport, names: bool) -> String {
    let mut agents: Vec<(&str, Vec<String>)> = report
        .installed_agents()
        .map(|scan| (short_name(scan.agent), words(scan, names)))
        .filter(|(_, words)| !words.is_empty())
        .collect();
    // The most serious agent comes first.
    agents.sort_by_key(|(_, words)| {
        let place = WORDS.iter().position(|word| *word == words[0]);
        place.unwrap_or(WORDS.len())
    });

    let unchecked = match report.unsupported_agents.len() {
        0 => None,
        count => Some(format!("{count} unchecked")),
    };
    if agents.is_empty() {
        let text = if report.installed_agents().next().is_some() {
            "nothing pre-approved"
        } else {
            "no supported agents found"
        };
        return [Some(text.to_string()), unchecked]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
    }

    agents
        .iter()
        .map(|(name, words)| format!("{name}: {}", words.join(", ")))
        .chain(unchecked)
        .collect::<Vec<_>>()
        .join(" · ")
}

pub(crate) fn short_name(agent: AgentId) -> &'static str {
    match agent {
        AgentId::ClaudeCode => "Claude",
        AgentId::Codex => "Codex",
        AgentId::GeminiCli => "Gemini",
        AgentId::OpenCode => "OpenCode",
    }
}

/// `WORDS` for one agent, then how many MCP servers it has connected.
pub(crate) fn words(scan: &AgentScan, names: bool) -> Vec<String> {
    let mut found: Vec<&str> = Vec::new();
    if !understood(scan) {
        found.push("unreadable");
    }
    match mode_ability(scan) {
        Some((_, RiskLevel::Critical)) => found.push("anything"),
        Some((EDIT_MODE, _)) => found.push("edits"),
        Some((text, _)) if text.contains("auto mode") => found.push("auto mode"),
        Some(_) => found.push("other"),
        None => {}
    }
    found.extend(
        scan.grants()
            .filter(|rule| rule.effect == Effect::Allow)
            .filter_map(word),
    );
    let mut words: Vec<String> = WORDS
        .iter()
        .filter(|word| found.contains(word))
        // A narrower word adds nothing next to the broad one.
        .filter(|word| match **word {
            "some shell" => !found.contains(&"any shell"),
            "some sites" => !found.contains(&"web"),
            _ => true,
        })
        .map(|word| word.to_string())
        .collect();
    let servers: Vec<String> = scan
        .grants()
        .filter(|rule| rule.pool == "mcp_server")
        .map(|rule| server_name(inner(&rule.display).unwrap_or_default()))
        .collect();
    match servers.len() {
        0 => {}
        count if names => words.push(format!("{count} MCP ({})", servers.join(", "))),
        count => words.push(format!("{count} MCP")),
    }
    words
}

/// A server's name comes from a settings file, so nothing in it may pass for
/// another part of the line, or for a terminal code.
pub(crate) fn server_name(name: &str) -> String {
    let safe = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '@' | ':');
    let name: String = name
        .chars()
        .map(|c| if safe(c) { c } else { '_' })
        .take(40)
        .collect();
    if name.is_empty() {
        "unnamed".to_string()
    } else {
        name
    }
}

pub(crate) fn word(rule: &PermissionRule) -> Option<&'static str> {
    let target = inner(&rule.display).filter(|text| !matches!(*text, "" | "*" | "**" | "domain:*"));
    let high = is_high(rule.risk.level);
    match (rule.pool.as_str(), target) {
        // Servers are counted instead. Trust is mostly about other projects, and
        // Gemini's `core` tools still ask.
        ("mcp_server" | "plugin" | "trust_level" | "core", _) => return None,
        ("approval_policy", Some("never" | "on-failure")) => return Some("no prompts"),
        ("sandbox_mode", Some("danger-full-access")) => return Some("no sandbox"),
        ("sandbox_mode", Some("workspace-write")) | ("writable_root", _) => return Some("edits"),
        // Codex's own profiles; any other is one allowctl can't check (`understood`).
        ("default_permissions", name) => {
            return match name.and_then(profile_sandbox) {
                Some("danger-full-access") => Some("no sandbox"),
                Some("workspace-write") => Some("edits"),
                _ => None,
            }
        }
        ("network_access", _) => return Some("web"),
        ("approval_policy" | "sandbox_mode" | "approvals_reviewer" | "profile_override", _) => {
            return high.then_some("other")
        }
        _ => {}
    }
    if rule.tool == "*" {
        return Some("anything");
    }
    if is_shell(rule) {
        return Some(target.map_or("any shell", |_| "some shell"));
    }
    match rule.risk.category {
        RiskCategory::FileWrite => Some("edits"),
        RiskCategory::CredentialAccess => Some("secrets"),
        RiskCategory::NetworkEgress => Some(target.map_or("web", |_| "some sites")),
        RiskCategory::AgentDelegation => Some("agents"),
        RiskCategory::McpServer => Some("MCP tools"),
        // Reading files is what every agent does.
        _ => high.then_some("other"),
    }
}

pub fn has_unreadable_settings(report: &ScanReport) -> bool {
    report
        .installed_agents()
        .flat_map(|scan| &scan.warnings)
        .any(|warning| unreadable_path(warning).is_some())
}

/// Whether allowctl took in every setting that decides what an agent may do. A
/// file it can't read counts, and so does one it had to skip part of. A warning
/// nobody listed here counts too: better to say so than to call an agent fine.
pub(crate) fn understood(scan: &AgentScan) -> bool {
    const HARMLESS: [&str; 6] = [
        "loaded trusted project configuration",
        // The agent skips these too.
        "is not trusted",
        "no trustedFolders entry matches",
        "Gemini will not load it",
        "is not loaded by Gemini",
        // Shown as more than it is, never less.
        "allowctl treats it as a broader grant",
    ];
    let known_profile = scan
        .settings
        .get("default_permissions")
        .is_some_and(|name| profile_sandbox(name).is_some());
    scan.warnings.iter().all(|warning| {
        unreadable_path(warning).is_none()
            && (HARMLESS.iter().any(|text| warning.contains(text))
                || (known_profile && warning.starts_with("default_permissions = ")))
    })
}

/// The sandbox that one of Codex's own permission profiles stands for.
pub(crate) fn profile_sandbox(name: &str) -> Option<&'static str> {
    match name {
        ":read-only" => Some("read-only"),
        ":workspace" => Some("workspace-write"),
        ":danger-full-access" => Some("danger-full-access"),
        _ => None,
    }
}

/// Splits an adapter's "could not parse <path>: <why>" warning.
pub(crate) fn unreadable_path(warning: &str) -> Option<(&str, &str)> {
    warning
        .strip_prefix("could not parse ")
        .or_else(|| warning.strip_prefix("could not read "))?
        .split_once(": ")
}

fn unreadable(warning: &str) -> Option<String> {
    let (path, why) = unreadable_path(warning)?;
    // Some errors open with the path again.
    let why = why
        .strip_prefix(path)
        .map_or(why, |rest| rest.trim_start_matches(": "));
    Some(format!("{path} ({why})"))
}

/// One thing an agent may do, or a few commands that share a line.
struct Ability {
    text: String,
    high: bool,
    /// High risk, but only worth knowing: see `needs_asking`.
    note: bool,
    /// What a short list calls it: its commands, or else what it does.
    names: Vec<String>,
}

impl Ability {
    /// Any website, or a search: what `readonly` leaves on purpose.
    fn is_web(&self) -> bool {
        matches!(self.text.as_str(), "Open any website" | SEARCH)
    }
}

/// For the risky commands `reason` has nothing on.
const UNKNOWN: &str = "Run commands allowctl doesn't know";

/// What the agent's settings let it do, riskiest first.
fn abilities(scan: &AgentScan, effect: Effect) -> Vec<Ability> {
    let mut found: Vec<(String, RiskLevel, Vec<String>)> = Vec::new();
    let mut add = |text: String, level: RiskLevel, names: Vec<String>| match found
        .iter_mut()
        .find(|(known, ..)| *known == text)
    {
        Some((_, known, _)) if known.rank() < level.rank() => *known = level,
        Some(_) => {}
        None => found.push((text, level, names)),
    };
    if effect == Effect::Allow {
        if let Some((text, level)) = mode_ability(scan) {
            add(text.to_string(), level, Vec::new());
        }
    }

    // Commands are grouped by what they can do. The rest are only named: the
    // risky ones on one line, the others on another.
    let mut doing: Vec<Vec<String>> = vec![Vec::new(); REASONS.len()];
    let mut noted = doing.clone();
    // The same for what isn't a command.
    let mut known = vec![SEARCH.to_string(), EDIT_MODE.to_string()];
    let (mut risky, mut minor) = (Vec::new(), Vec::new());
    for rule in scan
        .grants()
        .filter(|rule| rule.effect == effect && rule.pool != "core" && is_shell(rule))
        .filter(|rule| !matches!(inner(&rule.display), None | Some("" | "*" | "**")))
        // `print_leftovers` names these.
        .filter(|rule| effect != Effect::Allow || !crate::card::is_leftover(rule))
    {
        let (_, why) = crate::card::command_risk(rule);
        let place = REASONS
            .iter()
            .position(|(reason, _)| *reason == why)
            // Two reasons can read the same.
            .and_then(|place| {
                REASONS
                    .iter()
                    .position(|(_, text)| *text == REASONS[place].1)
            });
        let group = match place {
            Some(place) if effect == Effect::Allow && needs_asking(rule) => &mut doing[place],
            Some(place) if effect == Effect::Allow && is_risky(rule) => &mut noted[place],
            _ if is_risky(rule) => &mut risky,
            _ => &mut minor,
        };
        let name = brief(rule);
        if !group.contains(&name) {
            group.push(name);
        }
    }
    for ((_, text), names) in REASONS.iter().zip(&doing) {
        if !names.is_empty() {
            add(
                format!("{text} ({})", list(names)),
                RiskLevel::High,
                names.clone(),
            );
        }
    }
    for (names, level) in [(risky, RiskLevel::High), (minor, RiskLevel::Low)] {
        if names.is_empty() {
            continue;
        }
        let text = if effect != Effect::Allow || level == RiskLevel::Low || names == [UNNAMED] {
            format!("Run {}", list(&names))
        } else {
            format!("{UNKNOWN} ({})", list(&names))
        };
        add(text, level, names);
    }
    for rule in scan.grants().filter(|rule| rule.effect == effect) {
        match rule.pool.as_str() {
            // Shown on their own line: being connected is not being pre-approved.
            "mcp_server" | "plugin" => continue,
            // Gemini's list of available tools, which still ask.
            "core" => continue,
            _ => {}
        }
        if is_shell(rule) {
            match inner(&rule.display) {
                None | Some("" | "*" | "**") => add(
                    "Run any command on this computer".to_string(),
                    rule.risk.level,
                    Vec::new(),
                ),
                // Named together, above.
                Some(_) => {}
            }
        } else {
            if is_high(rule.risk.level) && !needs_asking(rule) {
                known.push(describe(rule));
            }
            add(describe(rule), rule.risk.level, Vec::new());
        }
    }
    // A narrower line adds nothing next to the broad one.
    for (broad, narrow) in [
        ("Run any command on this computer", "Run "),
        ("Change files", "Change files in "),
        ("Open any website", "Open "),
    ] {
        if found.iter().any(|(text, ..)| text == broad) {
            found.retain(|(text, ..)| {
                text == broad || !text.starts_with(narrow) || text.starts_with("Run commands")
            });
        }
    }
    if found
        .iter()
        .any(|(text, ..)| text == "Run any command on this computer")
    {
        found.retain(|(text, ..)| {
            !REASONS
                .iter()
                .map(|(_, doing)| *doing)
                .chain([UNKNOWN])
                .any(|doing| text.starts_with(&format!("{doing} (")))
        });
    }
    let any_command = found
        .iter()
        .any(|(text, ..)| text == "Run any command on this computer");
    found.sort_by_key(|(_, level, _)| std::cmp::Reverse(level.rank()));
    let mut all: Vec<Ability> = found
        .into_iter()
        .map(|(text, level, names)| Ability {
            high: is_high(level),
            note: effect == Effect::Allow && is_high(level) && known.contains(&text),
            names: if names.is_empty() {
                vec![lower_first(&text)]
            } else {
                names
            },
            text,
        })
        .collect();
    if !any_command {
        all.extend(
            REASONS
                .iter()
                .zip(noted)
                .filter(|(_, names)| !names.is_empty())
                .map(|((_, text), names)| Ability {
                    text: format!("{text} ({})", list(&names)),
                    high: true,
                    note: true,
                    names,
                }),
        );
    }
    // What to ask about, then what is worth knowing, then the rest.
    all.sort_by_key(|ability| (!ability.high, ability.note));
    all
}

/// The programs an agent may run by name, and whether each is worth asking about. `…` is
/// one that can't be named.
pub(crate) fn commands(scan: &AgentScan, effect: Effect) -> Vec<(String, bool)> {
    let mut commands: Vec<(String, bool)> = Vec::new();
    for rule in scan
        .grants()
        .filter(|rule| rule.effect == effect && rule.pool != "core" && is_shell(rule))
    {
        let command = match inner(&rule.display) {
            None | Some("" | "*" | "**") => continue,
            Some(command) => command,
        };
        let name = command.split_whitespace().next().unwrap_or_default();
        let name = name.trim_end_matches(":*");
        // A rule can open with a redirect or a pattern, not a program.
        let named = name.starts_with(|first: char| first.is_ascii_alphabetic());
        let name = if named { name } else { "…" }.to_string();
        let high = needs_asking(rule);
        // Two that can't be named may be two different programs.
        match commands
            .iter_mut()
            .find(|(known, _)| *known == name && name != "…")
        {
            Some((_, known)) => *known |= high,
            None => commands.push((name, high)),
        }
    }
    commands
}

pub(crate) fn is_high(level: RiskLevel) -> bool {
    matches!(level, RiskLevel::Critical | RiskLevel::High)
}

/// High risk, and not just one of the project's own everyday scripts.
pub(crate) fn is_risky(rule: &PermissionRule) -> bool {
    is_high(rule.risk.level) && (!crate::card::is_script(rule) || crate::card::goes_live(rule))
}

/// Risky in a way a person would want to hear about before it happens. The other
/// risky ones are worth knowing, and no more.
pub(crate) fn needs_asking(rule: &PermissionRule) -> bool {
    is_risky(rule) && !only_worth_knowing(rule)
}

fn only_worth_knowing(rule: &PermissionRule) -> bool {
    if is_shell(rule) {
        rule.risk.level != RiskLevel::Critical
            && crate::reason::only_worth_knowing(crate::card::command_risk(rule).1)
    } else {
        describe(rule) == SEARCH
            || edits_the_project(rule)
            // Claude Code starts these without asking, rule or no rule, and they
            // follow the same permissions.
            || (rule.agent == AgentId::ClaudeCode
                && matches!(rule.tool.to_ascii_lowercase().as_str(), "agent" | "task"))
    }
}

/// Whether a rule only lets an agent change ordinary files in the project, which
/// is what it is there for. Hidden folders don't count: git, editors, and agents
/// run what is in theirs.
fn edits_the_project(rule: &PermissionRule) -> bool {
    if rule.risk.category != RiskCategory::FileWrite || rule.pool == "writable_root" {
        return false;
    }
    let Some(path) = rule.specifier.as_deref() else {
        return false;
    };
    let path = path.replace('\\', "/");
    // To Claude Code, `/src` is in the project and `//src` is not.
    let path = match path.strip_prefix('/') {
        Some(rest) if rule.agent == AgentId::ClaudeCode => rest,
        _ => &path,
    };
    let path = path.strip_prefix("./").unwrap_or(path);
    !matches!(path, "" | "*" | "**")
        && !path.starts_with(['/', '~', '$'])
        && !path.contains(':')
        && !path.split('/').any(|folder| folder.starts_with('.'))
}

/// Agents whose mode lets them do anything, so that a list of rules is not all
/// they can do.
pub fn skips_prompts(report: &ScanReport) -> Vec<&'static str> {
    report
        .installed_agents()
        .filter(|scan| matches!(mode_ability(scan), Some((_, RiskLevel::Critical))))
        .map(|scan| short_name(scan.agent))
        .collect()
}

/// Modes that approve things on their own are settings, not permission rules.
fn mode_ability(scan: &AgentScan) -> Option<(&'static str, RiskLevel)> {
    let key = match scan.agent {
        AgentId::ClaudeCode => "defaultMode",
        AgentId::GeminiCli => "defaultApprovalMode",
        AgentId::Codex | AgentId::OpenCode => return None,
    };
    match scan.settings.get(key)?.as_str() {
        "default" | "plan" | "dontAsk" => None,
        "acceptEdits" | "auto_edit" => Some((EDIT_MODE, RiskLevel::High)),
        "bypassPermissions" | "yolo" => Some((
            "Do anything: its mode skips permission prompts",
            RiskLevel::Critical,
        )),
        "auto" => Some((
            "Decide for itself what needs your approval (auto mode)",
            RiskLevel::High,
        )),
        _ => Some((
            "Follow a permission mode allowctl doesn't know",
            RiskLevel::High,
        )),
    }
}

pub(crate) fn is_shell(rule: &PermissionRule) -> bool {
    matches!(
        rule.tool.to_ascii_lowercase().as_str(),
        "bash" | "powershell" | "shell" | "run_shell_command"
    )
}

fn describe(rule: &PermissionRule) -> String {
    let target = inner(&rule.display).filter(|text| !matches!(*text, "" | "*" | "**" | "domain:*"));
    let fallback = || format!("Use {}", rule.display);
    match rule.pool.as_str() {
        "approval_policy" => {
            return match target {
                Some("never") => "Run commands",
                Some("on-failure") => "Run commands, and ask you only if one fails",
                Some("on-request") => "Decide for itself when to ask you",
                _ => return format!("Follow {}", rule.display),
            }
            .to_string()
        }
        "approvals_reviewer" => {
            return "Let an AI, not you, answer its approval requests".to_string()
        }
        "sandbox_mode" => {
            return match target {
                Some("danger-full-access") => "Change anything on this computer (no sandbox)",
                Some("workspace-write") => "Change files in the project",
                Some("read-only") => "Run commands that can't change files",
                _ => return format!("Follow {}", rule.display),
            }
            .to_string()
        }
        "network_access" => return "Use the internet from commands".to_string(),
        "writable_root" => {
            return format!(
                "Change files in {}",
                target.map_or("another folder", folder)
            )
        }
        "trust_level" => return "Load settings from projects you trusted".to_string(),
        "exec_policy_rules" => return "Follow your Codex command rules files".to_string(),
        "profile_override" => {
            return format!("Use looser settings with --profile ({})", rule.display)
        }
        _ => {}
    }
    if rule.tool == "external_directory" {
        return match target {
            None => "Read files outside the project".to_string(),
            Some(path) => format!("Read files in {}", folder(path)),
        };
    }
    match rule.risk.category {
        RiskCategory::FileWrite => match target {
            None => "Change files".to_string(),
            Some(path) => format!("Change files in {}", folder(path)),
        },
        RiskCategory::FileRead => match target {
            None => "Read files".to_string(),
            Some(path) => format!("Read files in {}", folder(path)),
        },
        RiskCategory::CredentialAccess => match target {
            None => fallback(),
            Some(path) => format!("Read secrets in {}", folder(path)),
        },
        RiskCategory::NetworkEgress if rule.tool.to_ascii_lowercase().contains("search") => {
            SEARCH.to_string()
        }
        RiskCategory::NetworkEgress => match target {
            None => "Open any website".to_string(),
            Some(site) => format!("Open {}", site.trim_start_matches("domain:")),
        },
        RiskCategory::AgentDelegation => "Start other agents".to_string(),
        RiskCategory::McpServer => {
            let server = target
                .and_then(|text| text.strip_prefix("mcp__"))
                .and_then(|text| text.split("__").next())
                .filter(|name| !name.is_empty() && *name != "*");
            match server {
                Some(server) => format!("Use the connected {server} tools (MCP)"),
                None => fallback(),
            }
        }
        _ => fallback(),
    }
}

/// A path pattern as a person would write it: `//tmp/**` is `/tmp`.
fn folder(pattern: &str) -> &str {
    if pattern.contains('…') {
        return "one or more folders (names hidden in case they're private)";
    }
    let path = pattern.strip_suffix("/**").unwrap_or(pattern);
    // Claude Code marks an absolute path with a second slash.
    if path.starts_with("//") {
        &path[1..]
    } else {
        path
    }
}

/// `x` in a redacted summary such as `Tool(x)`.
pub(crate) fn inner(display: &str) -> Option<&str> {
    display.split_once('(')?.1.strip_suffix(')')
}

/// Whether open chats already follow a change. OpenCode 2 rereads its settings;
/// the other agents read them when a chat starts.
pub fn when_active(agents: &[AgentId]) -> &'static str {
    if agents == [AgentId::OpenCode] {
        "OpenCode 2 applies this right away, even in open chats."
    } else {
        "Start a new chat in your agent for this to take effect."
    }
}

/// `A`, `A and B`, or `A, B, and C`.
pub fn and(names: &[&str]) -> String {
    match names {
        [rest @ .., last] if rest.len() > 1 => format!("{}, and {last}", rest.join(", ")),
        _ => names.join(" and "),
    }
}

pub fn list(names: &[String]) -> String {
    if names.len() <= MAX_NAMES {
        return names.join(", ");
    }
    format!(
        "{}, and {} more",
        names[..MAX_NAMES].join(", "),
        names.len() - MAX_NAMES
    )
}

pub fn print_plan(prepared: &PreparedPlan) {
    let edit = &prepared.edit;
    if edit.actions.is_empty() {
        if edit.already_compliant {
            say!(
                "{}; nothing to change.",
                if edit.grant_ids.is_some() {
                    "Already done"
                } else {
                    "Already restricted"
                }
            );
        } else {
            say!("allowctl found nothing it can change.");
        }
    } else {
        if edit.grant_ids.is_some() {
            print_selected(prepared);
        } else {
            say!("What will change:");
            for line in changes(prepared) {
                say!("  {line}");
            }
        }
        say!(
            "\nThis edits {} settings file{}, and saves a copy first.",
            edit.actions.len(),
            if edit.actions.len() == 1 { "" } else { "s" }
        );
        for action in edit
            .actions
            .iter()
            .filter(|action| action.scope == Scope::Project)
        {
            say!(
                "Note: {} is part of this project. If you share the project, for example in git, this changes it for everyone.",
                safe(&action.path.display().to_string())
            );
        }
    }
    for warning in &edit.warnings {
        say!("Note: {}", safe(warning));
    }
}

/// What a change to selected permissions does, one list per agent.
fn print_selected(prepared: &PreparedPlan) {
    let mut agents: Vec<AgentId> = prepared.selected.iter().map(|rule| rule.agent).collect();
    agents.sort();
    agents.dedup();
    for agent in agents {
        let name = agent.display_name();
        // Two rules can read the same once a private part is hidden, so compare
        // the rules, not the lines.
        let mut rules: Vec<&PermissionRule> = Vec::new();
        for rule in prepared.selected.iter().filter(|rule| rule.agent == agent) {
            if !rules.iter().any(|known| same_permission(known, rule)) {
                rules.push(rule);
            }
        }
        let (gone, rules): (Vec<_>, Vec<_>) = rules
            .into_iter()
            .partition(|rule| crate::card::is_leftover(rule));
        let ask = prepared.edit.label == Some("ask first");
        let lines: Vec<String> = rules
            .into_iter()
            .map(|rule| {
                let more = if ask { beyond(rule) } else { "" };
                format!("{}{more}", permission(rule))
            })
            .collect();
        match prepared.edit.label {
            _ if lines.is_empty() => {}
            Some("ask first") => say!("{name} will ask you before it can:"),
            Some("tidy") => say!(
                "{name} will stop trusting {} that no longer exist{}:",
                if lines.len() == 1 {
                    "1 folder".to_string()
                } else {
                    format!("{} folders", lines.len())
                },
                if lines.len() == 1 { "s" } else { "" }
            ),
            _ => say!("{name} will no longer be allowed to:"),
        }
        // Never cut: nobody can agree to what they weren't shown.
        for line in &lines {
            say!("  - {}", safe(line));
        }
        if !gone.is_empty() {
            say!("  This also cleans up: {}.", safe(&leftovers(&gone)));
        }
    }
}

/// The change in a few words, for `undo` to name it by later.
pub fn what(prepared: &PreparedPlan) -> Option<String> {
    let edit = &prepared.edit;
    edit.grant_ids.as_ref()?;
    if edit.label == Some("tidy") {
        return Some(match prepared.selected.len() {
            1 => "tidy 1 folder".to_string(),
            count => format!("tidy {count} folders"),
        });
    }
    let mut names: Vec<String> = Vec::new();
    for rule in &prepared.selected {
        let name = if edit.label == Some("ask first") {
            asked(rule)
        } else {
            brief(rule)
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let kind = edit.label.unwrap_or("take away");
    Some(format!("{kind}: {}", list(&names)))
}

/// `list`, as the end of a sentence.
pub(crate) fn sentence(names: &[String]) -> String {
    if names.len() > MAX_NAMES {
        return list(names);
    }
    and(&names.iter().map(String::as_str).collect::<Vec<_>>())
}

/// `Change files in Docs` as it reads inside a sentence.
fn lower_first(text: &str) -> String {
    let mut letters = text.chars();
    letters.next().map_or(String::new(), |first| {
        first.to_lowercase().chain(letters).collect()
    })
}

/// A permission Claude Code will ask about: `git push`, `changing files`.
pub(crate) fn asked(rule: &PermissionRule) -> String {
    let text = brief(rule);
    if is_shell(rule) {
        return text;
    }
    for (verb, doing) in [
        ("change ", "changing "),
        ("open ", "opening "),
        ("read ", "reading "),
        ("use ", "using "),
    ] {
        if let Some(rest) = text.strip_prefix(verb) {
            return format!("{doing}{rest}{}", beyond(rule));
        }
    }
    text
}

/// Claude Code never asks before it reads the project itself.
fn beyond(rule: &PermissionRule) -> &'static str {
    if rule.agent == AgentId::ClaudeCode && describe(rule) == "Read files" {
        " outside the project"
    } else {
        ""
    }
}

/// What Claude Code asks about since "Ask me first", from the names `what` gave
/// those changes.
pub fn asks_about(changes: &[String]) -> Option<String> {
    let mut names: Vec<&str> = Vec::new();
    for name in changes
        .iter()
        .filter_map(|what| what.strip_prefix(ASK_FIRST))
        .flat_map(|names| names.split(", "))
        .map(|name| name.strip_prefix("and ").unwrap_or(name))
    {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    (!names.is_empty()).then(|| and(&names))
}

/// A permission as it reads inside a sentence: `git push`, `open any website`.
pub fn brief(rule: &PermissionRule) -> String {
    let text = permission(rule);
    let text = text.trim_end_matches(", with any options");
    if let Some(command) = text.strip_prefix("Run ").filter(|_| is_shell(rule)) {
        return command.to_string();
    }
    lower_first(text)
}

/// One permission in everyday words, exact enough to tell it from the others.
pub fn permission(rule: &PermissionRule) -> String {
    let target = inner(&rule.display).filter(|text| !matches!(*text, "" | "*" | "**"));
    if rule.pool == "trust_level" {
        // `display` hides a long name in a path as if it were a password.
        let path = rule.specifier.as_deref().unwrap_or(&rule.display);
        return allowctl_core::redact::path(path);
    }
    if is_shell(rule) {
        return match target {
            None => "Run any command on this computer".to_string(),
            Some(shown) => {
                let rule = rule.specifier.as_deref().unwrap_or(shown);
                let name = allowctl_core::redact::command_name(rule)
                    .unwrap_or_else(|| UNNAMED.to_string());
                if rule.ends_with('*') && !name.ends_with('…') {
                    format!("Run {name}, with any options")
                } else {
                    format!("Run {name}")
                }
            }
        };
    }
    if rule.pool == "mcp_server" {
        return format!(
            "Use the connected {} tools (MCP)",
            target.unwrap_or(&rule.display)
        );
    }
    // One tool of a server: name it, not just the server.
    if rule.risk.category == RiskCategory::McpServer {
        return format!("Use {}", target.unwrap_or(&rule.display));
    }
    describe(rule)
}

fn same_permission(a: &PermissionRule, b: &PermissionRule) -> bool {
    a.agent == b.agent
        && a.pool == b.pool
        && a.tool == b.tool
        && a.specifier == b.specifier
        && a.raw == b.raw
}

/// Why a permission is worth a look, or nothing.
fn reason(rule: &PermissionRule) -> &'static str {
    if is_shell(rule) && is_risky(rule) {
        crate::card::command_risk(rule).1
    } else {
        ""
    }
}

/// The permissions `allowctl revoke` can offer, riskiest first. The same one in
/// two files is one choice. Folders that are gone are left to `allowctl tidy`.
pub fn choices(report: &ScanReport) -> Vec<(String, Vec<&PermissionRule>)> {
    let mut rules: Vec<&PermissionRule> = report
        .grants()
        .filter(|rule| rule.effect == Effect::Allow && rule.controllable)
        .filter(|rule| !matches!(rule.pool.as_str(), "core" | "plugin"))
        .filter(|rule| !crate::card::is_gone(rule))
        .collect();
    // Then the ones with a known reason, before others that rank the same.
    rules.sort_by_key(|rule| {
        (
            !needs_asking(rule),
            !is_risky(rule),
            std::cmp::Reverse(rule.risk.level.rank()),
            reason(rule).is_empty(),
            rule.agent,
        )
    });
    let mut choices: Vec<(String, Vec<&PermissionRule>)> = Vec::new();
    for rule in rules {
        let what = if rule.pool == "trust_level" {
            format!("Load settings from {}", permission(rule))
        } else {
            permission(rule)
        };
        let mut text = format!("{}: {what}", short_name(rule.agent));
        if !reason(rule).is_empty() {
            text = format!("{text} ({})", reason(rule));
        }
        match choices
            .iter_mut()
            .find(|(_, known)| same_permission(known[0], rule))
        {
            Some((_, known)) => known.push(rule),
            None => choices.push((text, vec![rule])),
        }
    }
    // Different ones that read the same get their id, to tell them apart.
    let texts: Vec<String> = choices.iter().map(|(text, _)| text.clone()).collect();
    for (text, rules) in &mut choices {
        if texts.iter().filter(|known| *known == text).count() > 1 {
            *text = format!("{text} [{}]", rules[0].id);
        }
    }
    choices
}

/// `1 3-5, 7` as places in a list of `count`. `None` if any part is not one.
pub fn picked(line: &str, count: usize) -> Option<Vec<usize>> {
    let mut places = std::collections::BTreeSet::new();
    for part in line
        .split([' ', ',', '\t'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let (first, last): (usize, usize) = (first.parse().ok()?, last.parse().ok()?);
        if first == 0 || last > count || first > last {
            return None;
        }
        places.extend(first - 1..last);
    }
    Some(places.into_iter().collect())
}

/// One line per distinct effect, naming the agents it applies to.
pub fn changes(prepared: &PreparedPlan) -> Vec<String> {
    let mut groups: Vec<(&str, Vec<&str>)> = Vec::new();
    for agent in &prepared.edit.agents {
        let effect = effect(*agent, prepared.edit.profile);
        match groups.iter_mut().find(|(known, _)| *known == effect) {
            Some((_, names)) => names.push(agent.display_name()),
            None => groups.push((effect, vec![agent.display_name()])),
        }
    }
    groups
        .into_iter()
        .map(|(effect, names)| format!("{}: {effect}", and(&names)))
        .collect()
}

fn effect(agent: AgentId, profile: Profile) -> &'static str {
    match (agent, profile) {
        (AgentId::Codex, _) => {
            "can't change files or use the internet from commands unless you approve, and can't use connected tools (MCP)"
        }
        (_, Profile::ReadOnly) => {
            "can still read files and use the web, but can't run commands, change files, start other agents, or use connected tools (MCP)"
        }
        (_, Profile::Off) => {
            "can still read files, but can't run commands, change files, use the web, start other agents, or use connected tools (MCP)"
        }
    }
}

/// What a change that worked did, a sentence per agent.
pub fn done(prepared: &PreparedPlan) -> Vec<String> {
    let edit = &prepared.edit;
    if edit.grant_ids.is_none() {
        return edit
            .agents
            .iter()
            .map(|agent| lock(*agent, edit.profile))
            .collect();
    }
    let mut agents: Vec<AgentId> = prepared.selected.iter().map(|rule| rule.agent).collect();
    agents.sort();
    agents.dedup();
    agents
        .into_iter()
        .map(|agent| {
            let name = agent.display_name();
            let (gone, rules): (Vec<&PermissionRule>, Vec<_>) = prepared
                .selected
                .iter()
                .filter(|rule| rule.agent == agent)
                .partition(|rule| crate::card::is_leftover(rule));
            let cleared = match gone.len() {
                0 => "",
                1 => "The leftover rule is gone.",
                _ => "The leftover rules are gone.",
            };
            if rules.is_empty() {
                return format!("{name}: {cleared}");
            }
            let mut names: Vec<String> = Vec::new();
            for rule in &rules {
                let name = if edit.label == Some("ask first") {
                    asked(rule)
                } else {
                    brief(rule)
                };
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            let commands = rules.iter().all(|rule| is_shell(rule)) && names.len() <= MAX_NAMES;
            let any = names.iter().any(|name| name.starts_with("any command"));
            if any && commands {
                names = vec!["any command".to_string()];
            }
            let joined = and(&names.iter().map(String::as_str).collect::<Vec<_>>());
            let text = match edit.label {
                Some("tidy") if names.len() == 1 => {
                    format!("{name} no longer trusts the folder that is gone.")
                }
                Some("tidy") => {
                    format!(
                        "{name} no longer trusts the {} folders that are gone.",
                        names.len()
                    )
                }
                Some("ask first") if commands => format!("{name} will ask you before {joined}."),
                Some("ask first") => {
                    format!("{name} will ask you first about {}.", sentence(&names))
                }
                _ if commands => format!("{name} can no longer run {joined}."),
                _ => format!("{name} is no longer allowed: {}.", list(&names)),
            };
            format!("{text} {cleared}").trim_end().to_string()
        })
        .collect()
}

pub fn print_verify(report: &VerifyReport) {
    if report.passed() && report.grant_ids.is_some() {
        say!("PASS: the permissions allowctl removed are still gone. Nothing else was checked.");
    } else if report.passed() {
        say!("PASS: the restrictions are in place.");
    } else if report.control_failures() == 0 {
        say!(
            "INCOMPLETE: the restrictions are in place, but these are outside allowctl's control:"
        );
    } else {
        if report.undone {
            say!("FAIL: nothing is restricted, because the last change was undone.");
        } else {
            say!("FAIL: some restrictions are not in place.");
        }
        print_missing(report);
    }
    // What a fix can't reach, or what was selected, is named one by one.
    let named: Vec<_> = report
        .violations
        .iter()
        .filter(|violation| !violation.controllable || report.grant_ids.is_some())
        .collect();
    for violation in named.iter().take(MAX_ITEMS) {
        say!(
            "  - {}: {}",
            violation.agent.display_name(),
            safe(&everyday(&violation.description))
        );
    }
    if named.len() > MAX_ITEMS {
        say!(
            "  ... and {} more: allowctl verify --details",
            named.len() - MAX_ITEMS
        );
    }
    if report.control_failures() > 0 && !report.undone {
        match report.grant_ids {
            Some(_) => say!("To take a permission away again: allowctl revoke"),
            None => say!("To put them back: allowctl {}", report.profile),
        }
        say!("Every check: allowctl verify --details");
    }
    if !report.scan.unsupported_agents.is_empty() {
        say!(
            "Not checked (unsupported): {}.",
            unsupported_names(&report.scan)
        );
    }
}

/// What each agent that lost a restriction can do now.
fn print_missing(report: &VerifyReport) {
    let mut unknown = 0;
    for check in report.checks.iter().filter(|check| !check.passed) {
        unknown += usize::from(check.agents.is_empty());
    }
    for scan in &report.scan.agents {
        let missing = report
            .checks
            .iter()
            .filter(|check| !check.passed && check.agents.contains(&scan.agent))
            .count();
        let open = report
            .violations
            .iter()
            .any(|violation| violation.controllable && violation.agent == scan.agent);
        if missing == 0 && !open {
            continue;
        }
        let name = scan.agent.display_name();
        let can: Vec<String> = abilities(scan, Effect::Allow)
            .into_iter()
            .filter(|ability| ability.high)
            .map(|ability| ability.text)
            .collect();
        if can.is_empty() {
            say!("  - {name}: some of its blocks are gone, so it may do more than you chose");
        } else {
            say!("  - {name} can do this without asking you:");
            for text in can.iter().take(MAX_ITEMS) {
                say!("      {}", safe(text));
            }
        }
    }
    if unknown > 0 {
        say!("  - a settings file allowctl changed is missing or is no longer used");
    }
}

/// A violation without its grant id and "(s)" plurals.
fn everyday(description: &str) -> String {
    let text = match description.rsplit_once(" [") {
        Some((text, id)) if id.ends_with(']') => text,
        _ => description,
    };
    if let Some(project) = text
        .strip_prefix("Codex settings in trusted project ")
        .and_then(|text| text.strip_suffix(" can act outside the applied policy"))
    {
        return format!(
            "the project {project} has its own settings, which can undo this there. Run allowctl in that folder too, or use allowctl off"
        );
    }
    let plural = if text.starts_with("1 ") { "" } else { "s" };
    text.replace("(s)", plural)
        .replace(
            "OpenCode 1.x can act outside the applied policy",
            "if you still use version 1.x, a project's settings can undo this",
        )
        .replace("can act outside the applied policy", "can still run")
}

#[cfg(test)]
mod tests {
    use super::picked;

    #[test]
    fn numbers_ranges_and_mistakes() {
        assert_eq!(picked("1 3-5, 4", 5), Some(vec![0, 2, 3, 4]));
        assert_eq!(picked(" ", 5), Some(vec![]));
        for wrong in ["0", "6", "3-1", "x", "1 x", "-2", "2-9"] {
            assert_eq!(picked(wrong, 5), None, "{wrong}");
        }
    }
}
