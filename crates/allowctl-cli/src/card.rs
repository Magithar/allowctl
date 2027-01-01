//! `status --line --card`: one line of JSON that a dashboard such as modBOARD
//! draws as a card. It answers "is there anything here I should fix?": each
//! problem in one sentence with its fix, the agents that are fine, and the facts
//! behind them. It names commands, websites, and servers, never a full command
//! or a path, so it is for a screen only you see.

use std::path::Path;

use allowctl_core::models::{AgentId, AgentScan, Effect, PermissionRule, RiskCategory, ScanReport};
use serde::Serialize;

use crate::plain::{
    commands, inner, is_high, is_shell, needs_asking, profile_sandbox, server_name, short_name,
    word, words,
};

const MAX_NAMES: usize = 6;

#[derive(Serialize)]
struct Card {
    /// Which card this is, so a dashboard can tell it from any other JSON.
    card: &'static str,
    version: u32,
    problems: Vec<Problem>,
    agents: Vec<Agent>,
    unchecked: Vec<String>,
}

/// One thing to fix. Without a fix there is no problem to show.
#[derive(Serialize)]
struct Problem {
    agent: &'static str,
    /// The same for the same problem on every scan.
    id: &'static str,
    level: Level,
    text: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    detail: String,
    fix: String,
    /// The commands to choose from for `allowctl revoke --ask`; all of them is
    /// the whole fix. Empty where asking first can't fix it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ask: Vec<Ask>,
    /// Whether `allowctl tidy` fixes it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    tidy: bool,
}

/// A command the agent can be made to ask about, and the grant ids that let it.
#[derive(Serialize)]
struct Ask {
    name: String,
    #[serde(skip_serializing_if = "str::is_empty")]
    why: &'static str,
    ids: Vec<String>,
}

/// `High` and `Review` matter now; `Tidy` can wait.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum Level {
    High,
    Review,
    Tidy,
}

#[derive(Serialize)]
struct Agent {
    name: &'static str,
    facts: Vec<Fact>,
}

#[derive(Serialize)]
struct Fact {
    label: &'static str,
    text: String,
}

pub fn card(report: &ScanReport) -> String {
    let mut problems = Vec::new();
    let mut agents = Vec::new();
    for scan in report.installed_agents() {
        let access = Access::of(scan);
        problems.extend(self::problems(scan, &access));
        agents.push(Agent {
            name: short_name(scan.agent),
            facts: facts(scan, &access),
        });
    }
    problems.sort_by_key(|problem| problem.level);
    let card = Card {
        card: "access",
        version: 1,
        problems,
        agents,
        unchecked: report
            .unsupported_agents
            .iter()
            .map(|agent| agent.name.clone())
            .collect(),
    };
    serde_json::to_string(&card).expect("a card is plain data")
}

/// How far an agent may go with one kind of action.
#[derive(PartialEq)]
enum Reach {
    Any,
    Some,
    Blocked,
    /// No rule says: what happens is up to the agent's own default.
    Unset,
}

struct Access {
    words: Vec<String>,
    shell: Reach,
    files: Reach,
    web: Reach,
    trusted: usize,
    /// Trusted folders that no longer exist.
    gone: usize,
}

impl Access {
    fn of(scan: &AgentScan) -> Self {
        let words = words(scan, false);
        let has = |word: &str| words.iter().any(|known| known == word);
        let trust: Vec<&PermissionRule> = scan
            .grants()
            .filter(|rule| rule.pool == "trust_level" && rule.effect == Effect::Allow)
            .collect();
        let reach = |any: bool, some: bool, kind: fn(&PermissionRule) -> bool| {
            if any {
                Reach::Any
            } else if some {
                Reach::Some
            } else if blocks(scan, kind) {
                Reach::Blocked
            } else {
                Reach::Unset
            }
        };
        Access {
            shell: reach(has("any shell"), has("some shell"), is_shell),
            files: match file_grants(scan) {
                (true, _) => Reach::Any,
                (false, some) => reach(false, some || has("edits"), is_write),
            },
            web: reach(opens_any(scan), has("web") || has("some sites"), is_fetch),
            trusted: trust.len(),
            gone: gone_folders(scan).count(),
            words,
        }
    }

    fn has(&self, word: &str) -> bool {
        self.words.iter().any(|known| known == word)
    }
}

/// A rule that turns a whole kind of action off, with nothing let through.
fn blocks(scan: &AgentScan, kind: fn(&PermissionRule) -> bool) -> bool {
    scan.permissions.iter().any(|rule| {
        rule.effective && rule.effect == Effect::Deny && kind(rule) && target(rule).is_none()
    }) && !scan.grants().any(kind)
}

fn target(rule: &PermissionRule) -> Option<&str> {
    inner(&rule.display).filter(|text| !matches!(*text, "" | "*" | "**" | "domain:*"))
}

fn is_write(rule: &PermissionRule) -> bool {
    rule.risk.category == RiskCategory::FileWrite
}

fn is_search(rule: &PermissionRule) -> bool {
    rule.tool.to_ascii_lowercase().contains("search")
}

fn is_fetch(rule: &PermissionRule) -> bool {
    rule.risk.category == RiskCategory::NetworkEgress && !is_search(rule)
}

/// Whether files may be changed anywhere, and whether some may.
fn file_grants(scan: &AgentScan) -> (bool, bool) {
    let writes = || {
        scan.grants()
            .filter(|rule| rule.effect == Effect::Allow && is_write(rule))
    };
    // Codex's sandbox settings are not file rules; its row says what they are.
    let any = mode_allows_edits(scan)
        || writes().any(|rule| target(rule).is_none() && rule.pool != "sandbox_mode");
    (any, writes().next().is_some())
}

fn opens_any(scan: &AgentScan) -> bool {
    scan.grants()
        .any(|rule| rule.effect == Effect::Allow && is_fetch(rule) && target(rule).is_none())
}

/// The folders Codex trusts that are gone.
pub(crate) fn gone_folders(scan: &AgentScan) -> impl Iterator<Item = &PermissionRule> {
    scan.grants()
        .filter(|rule| rule.pool == "trust_level" && rule.effect == Effect::Allow && is_gone(rule))
}

/// A trusted folder that isn't there any more. One on a disk that may only be
/// unplugged doesn't count.
pub(crate) fn is_gone(rule: &PermissionRule) -> bool {
    let Some(path) = rule.specifier.as_deref().map(Path::new) else {
        return false;
    };
    rule.pool == "trust_level"
        && path.is_absolute()
        && !["/Volumes", "/mnt", "/media", "/run/media"]
            .iter()
            .any(|disk| path.starts_with(disk))
        // On Windows, a drive or a network share that isn't there now.
        && path.ancestors().last().is_some_and(Path::exists)
        && matches!(path.try_exists(), Ok(false))
}

/// What to fix. A problem a bigger one already covers is left out: an agent that
/// may run any command may change any file too.
fn problems(scan: &AgentScan, access: &Access) -> Vec<Problem> {
    let agent = short_name(scan.agent);
    let mut found = Vec::new();
    let mut add = |id, level, text: &str, detail: String, fix: String| {
        found.push(Problem {
            agent,
            id,
            level,
            text: format!("{agent} {text}"),
            detail,
            fix,
            ask: if id == "risky-commands"
                // Asking about some of them would not fix "any command".
                || (id == "any-command" && askable(scan).1.is_empty())
            {
                ask_first(scan)
            } else {
                Vec::new()
            },
            tidy: id == "gone-folders" && gone_folders(scan).all(|rule| rule.controllable),
        })
    };
    let none = String::new;
    if access.has("unreadable") {
        add(
            "unreadable",
            Level::High,
            "has settings allowctl can't make sense of",
            "So it can't tell what this agent may do".to_string(),
            "run allowctl to see which file".to_string(),
        );
    }
    if access.has("anything") {
        add(
            "anything",
            Level::High,
            "can do anything without asking",
            none(),
            mode_fix(scan),
        );
        return found;
    }
    if access.has("no sandbox") {
        add(
            "no-sandbox",
            Level::High,
            "runs with no sandbox",
            "Its commands can change anything on this computer".to_string(),
            if scan.settings.contains_key("default_permissions") {
                "set default_permissions to :workspace in Codex's config.toml"
            } else {
                "set sandbox_mode to workspace-write in Codex's config.toml"
            }
            .to_string(),
        );
    }
    // Inside a sandbox that can't change anything, there is little to ask about.
    if access.has("no prompts") && sandbox(scan) != Some("read-only") {
        let (level, detail) = if access.has("no sandbox") || access.has("unreadable") {
            (Level::High, none())
        } else {
            (
                Level::Review,
                "Its sandbox still limits what they can change".to_string(),
            )
        };
        add(
            "no-prompts",
            level,
            "runs commands without asking first",
            detail,
            "set approval_policy to on-request in Codex's config.toml".to_string(),
        );
    }
    if access.has("auto mode") {
        add(
            "auto-mode",
            Level::Review,
            "decides for itself when to ask you",
            none(),
            mode_fix(scan),
        );
    }
    if access.shell == Reach::Any {
        add(
            "any-command",
            Level::High,
            "can run any command without asking",
            none(),
            rule_fix(scan),
        );
    } else {
        let count = |risky: &[String]| match risky.len() {
            1 => "a risky command".to_string(),
            many => format!("{many} risky commands"),
        };
        let (ask, left) = askable(scan);
        let by_mode = !left.is_empty() && by_accept_edits(scan, &left);
        if by_mode || (!ask.is_empty() && !left.is_empty()) {
            // Two problems, so that fixing the first doesn't read as fixing both.
            let named = |rules: &[&PermissionRule]| {
                let mut found: Vec<String> = Vec::new();
                for rule in rules {
                    let (name, _) = command_risk(rule);
                    if !found.contains(&name) {
                        found.push(name);
                    }
                }
                found
            };
            let (ask, still) = (named(&ask), named(&left));
            if !ask.is_empty() {
                add(
                    "risky-commands",
                    Level::Review,
                    &format!("can run {} without asking", count(&ask)),
                    names(&ask),
                    rule_fix(scan),
                );
            }
            add(
                "always-allowed-commands",
                Level::Review,
                &format!(
                    "can run {} without asking, {}",
                    count(&still),
                    if by_mode {
                        "because it accepts edits"
                    } else {
                        "because another setting allows it"
                    }
                ),
                names(&still),
                if by_mode {
                    mode_fix(scan)
                } else {
                    rule_fix(scan)
                },
            );
        } else {
            let risky: Vec<String> = commands(scan, Effect::Allow)
                .into_iter()
                .filter(|(_, high)| *high)
                .map(|(name, _)| name)
                .collect();
            if !risky.is_empty() {
                add(
                    "risky-commands",
                    Level::Review,
                    &format!("can run {} without asking", count(&risky)),
                    names(&risky),
                    rule_fix(scan),
                );
            }
        }
        if reads_any(scan) {
            add(
                "reads-any",
                Level::Review,
                "can read any file without asking",
                "Some may hold passwords or keys".to_string(),
                rule_fix(scan),
            );
        } else if access.has("secrets") {
            add(
                "secrets",
                Level::Review,
                "can read files that may hold passwords or keys",
                none(),
                rule_fix(scan),
            );
        }
        // Codex changes files inside its sandbox, which is what it is for.
        if access.files != Reach::Blocked && access.has("edits") && scan.agent != AgentId::Codex {
            let by_mode = mode_allows_edits(scan);
            add(
                "edits",
                Level::Review,
                "can change files without asking",
                none(),
                if by_mode {
                    mode_fix(scan)
                } else {
                    rule_fix(scan)
                },
            );
        }
    }
    if access.has("MCP tools") {
        add(
            "tools",
            Level::Review,
            "can use connected tools without asking",
            none(),
            rule_fix(scan),
        );
    }
    if unknown_mode(scan) {
        add(
            "unknown-mode",
            Level::Review,
            "uses a permission mode allowctl doesn't know",
            none(),
            mode_fix(scan),
        );
    }
    let other = |rule: &PermissionRule| {
        rule.effect == Effect::Allow && word(rule) == Some("other") && !is_read(rule)
    };
    if scan.grants().any(other) {
        add(
            "other",
            Level::Review,
            "has other high-risk access",
            none(),
            "run allowctl scan --details to see it".to_string(),
        );
    }
    if access.gone > 0 {
        let (folders, them) = match access.gone {
            1 => ("a folder that is gone".to_string(), "it"),
            gone => (format!("{gone} folders that are gone"), "them"),
        };
        add(
            "gone-folders",
            Level::Tidy,
            &format!("still trusts {folders}"),
            none(),
            if gone_folders(scan).all(|rule| rule.controllable) {
                "run allowctl tidy".to_string()
            } else {
                format!("remove {them} from Codex's config.toml")
            },
        );
    }
    found
}

/// Claude Code's rules for commands worth asking about: those it asks about once
/// they are gone, then those it would still run, because something else allows
/// them or their file is one allowctl doesn't modify.
fn askable(scan: &AgentScan) -> (Vec<&PermissionRule>, Vec<&PermissionRule>) {
    askable_among(scan, is_shell)
}

fn askable_among(
    scan: &AgentScan,
    wanted: impl Fn(&PermissionRule) -> bool,
) -> (Vec<&PermissionRule>, Vec<&PermissionRule>) {
    if scan.agent != AgentId::ClaudeCode {
        return (Vec::new(), Vec::new());
    }
    let rules: Vec<&PermissionRule> = scan
        .grants()
        // Being connected is not being pre-approved.
        .filter(|rule| !matches!(rule.pool.as_str(), "mcp_server" | "plugin") || is_shell(rule))
        .filter(|rule| rule.effect == Effect::Allow && wanted(rule) && needs_asking(rule))
        .collect();
    // A command in a plugin or in Claude's own list can stand in for any other.
    let elsewhere = rules
        .iter()
        .any(|rule| is_shell(rule) && rule.pool != "allow");
    let ids: Vec<String> = rules
        .iter()
        .filter(|rule| !(elsewhere && is_shell(rule)))
        .map(|rule| rule.id.clone())
        .collect();
    let ids = allowctl_policy::claude_would_ask(scan, &ids);
    rules.into_iter().partition(|rule| ids.contains(&rule.id))
}

/// The risky commands Claude Code can be told to ask about, riskiest first.
fn ask_first(scan: &AgentScan) -> Vec<Ask> {
    let (mut rules, _) = askable(scan);
    rules.sort_by_key(|rule| std::cmp::Reverse(rule.risk.level.rank()));
    let mut commands: Vec<Ask> = Vec::new();
    for rule in rules {
        let (name, why) = command_risk(rule);
        match commands.iter_mut().find(|known| known.name == name) {
            Some(known) => {
                known.ids.push(rule.id.clone());
                if crate::reason::rank(why) < crate::reason::rank(known.why) {
                    known.why = why;
                }
            }
            None => commands.push(Ask {
                name,
                why,
                ids: vec![rule.id.clone()],
            }),
        }
    }
    commands
}

/// What a person knows the command by, and the risk in a few words where it is
/// a known one.
pub(crate) fn command_risk(rule: &PermissionRule) -> (String, &'static str) {
    let Some(command) = target(rule) else {
        return ("any command".to_string(), "");
    };
    if is_leftover(rule) {
        let name = command.trim_end_matches([' ', ':', '*']);
        return (name.to_string(), "not a program, so probably a leftover");
    }
    let why = crate::reason::of(rule.specifier.as_deref().unwrap_or(command));
    let name = command.split_whitespace().next().unwrap_or_default();
    let name = name.trim_end_matches(":*");
    if name.is_empty() || !name.starts_with(|first: char| first.is_ascii_alphanumeric()) {
        return ("one allowctl can't name".to_string(), why);
    }
    (server_name(name), why)
}

/// A rule such as `Bash(2)`, which names no program: most likely a piece of a
/// longer command that was approved in parts.
pub(crate) fn is_leftover(rule: &PermissionRule) -> bool {
    is_shell(rule)
        && target(rule).is_some_and(|name| {
            let name = name.trim_end_matches([' ', ':', '*']);
            !name.is_empty() && name.chars().all(|c| c.is_ascii_digit())
        })
}

/// A rule for one of the project's own scripts, such as `npm run test`. It does
/// what the project says, so it is not worth a warning of its own.
pub(crate) fn is_script(rule: &PermissionRule) -> bool {
    rule.specifier.as_deref().is_some_and(names_script)
}

/// A script whose name says it reaches past the project, such as `npm run deploy`.
pub(crate) fn goes_live(rule: &PermissionRule) -> bool {
    rule.specifier.as_deref().is_some_and(names_going_live)
}

pub(crate) fn names_script(command: &str) -> bool {
    // `npm test && rm x` does more than the project's script.
    if !allowctl_adapters::risk::is_single_command(command) {
        return false;
    }
    let name = allowctl_core::redact::command_name(command).unwrap_or_default();
    let mut words = name.split(' ');
    match (words.next(), words.next(), words.next()) {
        (Some("npm" | "pnpm" | "yarn" | "bun"), Some("test" | "start"), _) => true,
        (Some("npm" | "pnpm" | "yarn" | "bun"), Some("run"), Some(script)) => script != "…",
        // These two also run a script without the `run`.
        (Some("pnpm" | "yarn"), Some(script), _) => {
            let task = script.split([':', '-']).next().unwrap_or_default();
            matches!(
                task,
                "build" | "check" | "dev" | "format" | "lint" | "typecheck"
            )
        }
        _ => false,
    }
}

pub(crate) fn names_going_live(command: &str) -> bool {
    names_script(command) && sounds_live(command)
}

pub(crate) fn sounds_live(script: &str) -> bool {
    const WORDS: [&str; 10] = [
        "deploy",
        "publish",
        "release",
        "ship",
        "push",
        "prod",
        "production",
        "destroy",
        "delete",
        "drop",
    ];
    let words: Vec<&str> = script.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    // `build:prod` makes the real thing, and puts it nowhere.
    let builds = words.contains(&"build");
    words
        .iter()
        .any(|word| WORDS.contains(word) && !(builds && word.starts_with("prod")))
}

/// Everything worth asking about, commands or not, that `allowctl` can offer to have Claude Code ask about.
pub(crate) struct WorthAsking {
    pub ids: Vec<String>,
    /// Those that are not among them, and why.
    pub except: Option<(String, &'static str)>,
}

pub(crate) fn worth_asking(scan: &AgentScan) -> WorthAsking {
    let (mut rules, left) = askable_among(scan, |_| true);
    rules.sort_by_key(|rule| std::cmp::Reverse(rule.risk.level.rank()));
    WorthAsking {
        ids: rules.iter().map(|rule| rule.id.clone()).collect(),
        except: why_not(scan, &left),
    }
}

/// These rules' names, and why Claude Code can't be told to ask about them.
pub(crate) fn why_not(
    scan: &AgentScan,
    rules: &[&PermissionRule],
) -> Option<(String, &'static str)> {
    if rules.is_empty() {
        return None;
    }
    let names = crate::plain::sentence(&briefly(rules));
    let why = if by_accept_edits(scan, rules) {
        "it is set to accept edits, which allows that in your project"
    } else if mode(scan) == Some("dontAsk") {
        "its mode blocks instead of asking"
    } else {
        "something else in its settings still allows that"
    };
    Some((names, why))
}

fn by_accept_edits(scan: &AgentScan, rules: &[&PermissionRule]) -> bool {
    mode(scan) == Some("acceptEdits")
        && rules
            .iter()
            .all(|rule| allowctl_policy::accept_edits_allows(rule))
}

fn briefly(rules: &[&PermissionRule]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for name in rules.iter().map(|rule| crate::plain::asked(rule)) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// Where a person takes an allow rule back.
fn rule_fix(scan: &AgentScan) -> String {
    match scan.agent {
        AgentId::ClaudeCode => "type /permissions in Claude Code",
        AgentId::Codex => "change it in Codex's config.toml",
        AgentId::GeminiCli => "remove the rule from Gemini's settings.json",
        // OpenCode allows what no rule mentions, so there may be no rule to change.
        AgentId::OpenCode
            if scan
                .grants()
                .any(|rule| rule.pool == "default" && is_shell(rule)) =>
        {
            "add \"permission\": \"ask\" to OpenCode's opencode.json"
        }
        AgentId::OpenCode => "change allow to ask in OpenCode's opencode.json",
    }
    .to_string()
}

fn mode_fix(scan: &AgentScan) -> String {
    match scan.agent {
        AgentId::GeminiCli => "set defaultApprovalMode to default in Gemini's settings.json",
        AgentId::ClaudeCode if mode(scan).is_some() => {
            "set defaultMode to default in Claude's settings.json"
        }
        _ => return rule_fix(scan),
    }
    .to_string()
}

/// The mode that decides what is approved when no rule says.
fn mode(scan: &AgentScan) -> Option<&str> {
    let key = match scan.agent {
        AgentId::ClaudeCode => "defaultMode",
        AgentId::GeminiCli => "defaultApprovalMode",
        AgentId::Codex | AgentId::OpenCode => return None,
    };
    scan.settings.get(key).map(String::as_str)
}

fn unknown_mode(scan: &AgentScan) -> bool {
    !matches!(
        mode(scan),
        None | Some(
            "default"
                | "plan"
                | "dontAsk"
                | "acceptEdits"
                | "auto_edit"
                | "auto"
                | "bypassPermissions"
                | "yolo"
        )
    )
}

/// What Codex's sandbox is set to, if anything says.
fn sandbox(scan: &AgentScan) -> Option<&str> {
    match scan.settings.get("default_permissions") {
        // It decides, even when it is one allowctl doesn't know.
        Some(profile) => profile_sandbox(profile),
        None => scan.settings.get("sandbox_mode").map(String::as_str),
    }
}

fn is_read(rule: &PermissionRule) -> bool {
    rule.risk.category == RiskCategory::FileRead
}

fn reads_any(scan: &AgentScan) -> bool {
    scan.grants()
        .any(|rule| rule.effect == Effect::Allow && is_read(rule) && is_high(rule.risk.level))
}

/// Commands that run by themselves around an agent's work. They are set up on
/// purpose, so they are a fact and not a problem, but never left out.
fn has_hooks(scan: &AgentScan) -> bool {
    scan.settings.contains_key("hooks")
        || scan
            .coverage
            .unknown_access
            .iter()
            .any(|unknown| unknown.reason.starts_with("hooks "))
}

fn mode_allows_edits(scan: &AgentScan) -> bool {
    matches!(mode(scan), Some("acceptEdits" | "auto_edit"))
}

fn facts(scan: &AgentScan, access: &Access) -> Vec<Fact> {
    let mut facts = Vec::new();
    let mut add = |label: &'static str, text: String| facts.push(Fact { label, text });
    let unread = access.has("unreadable");
    // What an agent does where nothing is set. Only said where it is known, and
    // not under a mode that changes it.
    let by_mode = access.has("anything") || access.has("auto mode") || unknown_mode(scan);
    let unset = match scan.agent {
        _ if unread || by_mode => None,
        AgentId::ClaudeCode => match mode(scan) {
            None | Some("default" | "acceptEdits") => Some("asks first"),
            Some("dontAsk") => Some("blocked"),
            _ => None,
        },
        AgentId::GeminiCli => Some("asks first"),
        AgentId::Codex | AgentId::OpenCode => None,
    };
    let mut say = |label, reach: &Reach, any: &str, some: String| {
        match reach {
            Reach::Any => add(label, any.to_string()),
            Reach::Some => add(label, some),
            Reach::Blocked => add(label, "blocked".to_string()),
            Reach::Unset => {
                if let Some(text) = unset {
                    add(label, text.to_string());
                }
            }
        };
    };

    let commands: Vec<String> = commands(scan, Effect::Allow)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    say("Commands", &access.shell, "any", names(&commands));
    if scan.agent != AgentId::Codex {
        say(
            "Files",
            &access.files,
            "changes them without asking",
            "changes some without asking".to_string(),
        );
    }
    let sites: Vec<String> = scan
        .grants()
        .filter(|rule| rule.effect == Effect::Allow && is_fetch(rule))
        .filter_map(target)
        .map(|site| site.trim_start_matches("domain:").to_string())
        .collect();
    let some = match (sites.is_empty(), scan.agent) {
        (false, _) => names(&sites),
        (true, AgentId::Codex) => "from its commands".to_string(),
        (true, _) => "search only".to_string(),
    };
    say("Web", &access.web, "any website", some);

    if let Some(sandbox) = sandbox(scan) {
        let text = match sandbox {
            "danger-full-access" => "none",
            "workspace-write" => "can change files in the project",
            "read-only" => "can't change files",
            _ => "",
        };
        if !text.is_empty() {
            add("Sandbox", text.to_string());
        }
    }
    let here = access.trusted - access.gone;
    if here > 0 {
        let folders = if here == 1 { "folder" } else { "folders" };
        add("Trusts", format!("{here} {folders}"));
    }
    let servers: Vec<String> = scan
        .grants()
        .filter(|rule| rule.pool == "mcp_server")
        .filter_map(|rule| inner(&rule.display))
        .map(str::to_string)
        .collect();
    if !servers.is_empty() {
        add("Tools", names(&servers));
    }
    if has_hooks(scan) {
        add(
            "Hooks",
            "run their own commands, which allowctl doesn't check".to_string(),
        );
    }
    facts
}

/// Names from settings files, made safe and kept short. `…` is one that can't
/// be named.
fn names(all: &[String]) -> String {
    let mut named: Vec<String> = Vec::new();
    for name in all.iter().filter(|name| *name != "…") {
        let name = server_name(name);
        if !named.contains(&name) {
            named.push(name);
        }
    }
    let hidden = all.iter().filter(|name| *name == "…").count();
    let more = named.len().saturating_sub(MAX_NAMES);
    named.truncate(MAX_NAMES);
    if more > 0 {
        named.push(format!("{more} more"));
    }
    if hidden > 0 {
        named.push(match hidden {
            1 => "one allowctl can't name".to_string(),
            many => format!("{many} allowctl can't name"),
        });
    }
    match named.as_slice() {
        [rest @ .., last] if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => named.concat(),
    }
}
