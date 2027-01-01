/// Shadows the standard `println!`, which panics when the reader has gone away
/// (`allowctl scan | head`). Must stay above `mod output`.
macro_rules! println {
    () => {
        crate::write_stdout("\n")
    };
    ($($arg:tt)*) => {
        crate::write_stdout(&format!("{}\n", format_args!($($arg)*)))
    };
}

/// `println!` for prose: wraps at whole words to fit the terminal.
macro_rules! say {
    () => {
        crate::write_stdout("\n")
    };
    ($($arg:tt)*) => {
        crate::write_stdout(&format!("{}\n", crate::wrapped(&format!($($arg)*))))
    };
}

mod card;
mod output;
mod plain;
mod reason;
mod serve;
mod setup;

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use allowctl_core::discovery::DiscoveryContext;
use allowctl_core::models::{AgentId, Profile, ScanReport, Selection};
use allowctl_core::state::Store;
use allowctl_core::{diff_scans, Error, Result};
use allowctl_policy::{ApplyOutcome, PreparedPlan, VerifyReport};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use output::{
    mcp_json, plan_json, print_diff_human, print_mcp_human, print_plan_human, print_restore_human,
    print_scan_human, print_status_human, print_verify_human, restore_json, verify_json,
};

#[derive(Parser)]
#[command(
    name = "allowctl",
    version,
    about = "See what your AI coding agents can do, and make them ask first or read-only",
    // The rest work the same, but one list of ten hides the two that matter.
    after_help = "Run allowctl on its own to get started.\n\n\
More commands: scan, readonly, off, revoke, tidy, verify, setup, completions.\n\
What each one does: allowctl help <command>, or\n\
https://github.com/Magithar/allowctl/blob/main/docs/reference.md#commands",
    long_about = "See what your AI coding agents can do without asking you, and make them ask first or \
read-only. \
allowctl shows each change first and can undo it. It edits settings files only: it does not sign \
you out, stop running sessions, or act as a sandbox."
)]
struct Cli {
    #[arg(long, global = true, help = "Emit machine-readable JSON")]
    json: bool,
    #[arg(long, global = true, help = "Show rules, file paths, and every check")]
    details: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    #[command(hide = true, about = "Show what your agents can do")]
    Scan {
        #[arg(long, help = "Scan every supported agent")]
        all: bool,
        #[arg(long, value_parser = parse_agent, help = "Scan one agent")]
        agent: Option<AgentId>,
    },
    #[command(hide = true, about = "Show a compact risk table")]
    Status {
        #[arg(
            long,
            help = "Print one line for a status bar or dashboard, without saving the scan"
        )]
        line: bool,
        #[arg(
            long,
            requires = "line",
            help = "With --line, also name the connected tools (MCP servers)"
        )]
        names: bool,
        #[arg(
            long,
            requires = "line",
            conflicts_with = "names",
            help = "With --line, add a second line of JSON for a dashboard: each problem and its fix, and names of commands, websites, and tools"
        )]
        card: bool,
    },
    #[command(hide = true, about = "List connected tools (MCP servers)")]
    Mcp {
        #[arg(long, value_parser = parse_agent, help = "Inspect one agent")]
        agent: Option<AgentId>,
    },
    #[command(hide = true, about = "Like readonly, and also no web access")]
    Off {
        #[arg(long, help = "Restrict every installed supported agent (the default)")]
        all: bool,
        #[arg(long, value_parser = parse_agent, help = "Restrict one agent")]
        agent: Option<AgentId>,
        #[arg(long = "grant", help = "Revoke one grant by id (repeatable)")]
        grants: Vec<String>,
        #[arg(long, help = "Show the plan without changing anything")]
        dry_run: bool,
        #[arg(long, help = "Apply without an interactive confirmation")]
        yes: bool,
    },
    #[command(
        hide = true,
        about = "Let agents look but not touch: no commands or file changes",
        alias = "read-only"
    )]
    Readonly {
        #[arg(long, help = "Restrict every installed supported agent (the default)")]
        all: bool,
        #[arg(long, value_parser = parse_agent, help = "Restrict one agent")]
        agent: Option<AgentId>,
        #[arg(long = "grant", help = "Revoke one grant by id (repeatable)")]
        grants: Vec<String>,
        #[arg(long, help = "Show the plan without changing anything")]
        dry_run: bool,
        #[arg(long, help = "Apply without an interactive confirmation")]
        yes: bool,
    },
    #[command(
        hide = true,
        about = "Pick what your agents must ask about first, or never do"
    )]
    Revoke {
        #[arg(
            long = "grant",
            help = "Grant id to revoke, instead of picking from a list (repeatable)"
        )]
        grants: Vec<String>,
        #[arg(
            long,
            help = "Ask before each use instead of blocking it (Claude Code's allow rules)"
        )]
        ask: bool,
        #[arg(long, help = "Show the plan without changing anything")]
        dry_run: bool,
        #[arg(long, help = "Apply without an interactive confirmation")]
        yes: bool,
    },
    #[command(
        hide = true,
        about = "Stop Codex trusting folders that no longer exist"
    )]
    Tidy {
        #[arg(long, help = "Show the plan without changing anything")]
        dry_run: bool,
        #[arg(long, help = "Apply without an interactive confirmation")]
        yes: bool,
    },
    #[command(hide = true, about = "Check that restrictions are still in place")]
    Verify {
        #[arg(long, value_parser = parse_agent, help = "Verify one targeted agent")]
        agent: Option<AgentId>,
    },
    #[command(name = "undo", about = "Undo the last change", alias = "restore")]
    Restore {
        #[arg(
            long,
            help = "Snapshot id (defaults to the latest one not yet restored)"
        )]
        snapshot: Option<String>,
        #[arg(
            long,
            help = "Overwrite files that changed since the policy was applied"
        )]
        force: bool,
        #[arg(long, help = "Restore without an interactive confirmation")]
        yes: bool,
    },
    #[command(hide = true, about = "Show what changed since the previous scan")]
    Diff,
    #[command(
        hide = true,
        about = "Connect allowctl to Claude Code, Codex, and OpenCode, to approve changes there"
    )]
    Setup {
        #[arg(long, value_parser = parse_agent, help = "Connect one agent: claude, codex, or opencode")]
        agent: Option<AgentId>,
        #[arg(long, help = "Connect without an interactive confirmation")]
        yes: bool,
    },
    #[command(
        hide = true,
        about = "Run a local MCP server so an agent can ask to reduce permissions",
        long_about = "Run a local MCP server on stdin and stdout. An agent can scan, preview, \
restrict, and verify; restricting needs your approval in the agent. It cannot restore access: use \
`allowctl undo` in a terminal. Your agent starts this command itself, once \
`allowctl setup` has connected it."
    )]
    Serve,
    #[command(hide = true, about = "Generate a shell completion script")]
    Completions {
        #[arg(value_enum, help = "Shell to generate completions for")]
        shell: Shell,
    },
}

/// A closed pipe only means nobody is reading: the command still finishes, so an
/// apply is verified and the exit code stays correct. Any other write error, such
/// as a full disk, means lost output and is fatal.
fn write_stdout(text: &str) {
    let mut stdout = std::io::stdout().lock();
    let written = stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush());
    if let Err(error) = written {
        if error.kind() != std::io::ErrorKind::BrokenPipe {
            eprintln!("error: cannot write output: {error}");
            std::process::exit(1);
        }
    }
}

/// `text` wrapped to the terminal, or unchanged when output is not a terminal.
fn wrapped(text: &str) -> String {
    match terminal_size::terminal_size_of(std::io::stdout()) {
        Some((width, _)) => wrap(text, usize::from(width.0)),
        None => text.to_string(),
    }
}

fn wrap(text: &str, width: usize) -> String {
    text.split('\n')
        .map(|line| wrap_line(line, width.max(20)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Continuation lines are indented past the line's own indent and marker.
fn wrap_line(line: &str, width: usize) -> String {
    let body = line.trim_start_matches(' ');
    let indent = line.len() - body.len();
    let hanging = if indent > 0 { indent + 2 } else { 0 };
    let mut out = " ".repeat(indent);
    let mut column = indent;
    for (index, word) in body.split(' ').enumerate() {
        let length = word.chars().count();
        if index > 0 && column + 1 + length > width {
            out.push('\n');
            out.push_str(&" ".repeat(hanging));
            column = hanging;
        } else if index > 0 {
            out.push(' ');
            column += 1;
        }
        out.push_str(word);
        column += length;
    }
    out
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    if let Some(Command::Completions { shell }) = &cli.command {
        let mut command = Cli::command();
        let mut script = Vec::new();
        clap_complete::generate(*shell, &mut command, "allowctl", &mut script);
        write_stdout(&String::from_utf8_lossy(&script));
        return Ok(ExitCode::SUCCESS);
    }

    if let Some(Command::Serve) = &cli.command {
        serve::run()?;
        return Ok(ExitCode::SUCCESS);
    }

    let ctx = DiscoveryContext::from_env()?;
    // Before the store opens: something may run this every few seconds, and a saved
    // scan would replace the one `diff` compares against.
    if let Some(Command::Status {
        line: true,
        names,
        card,
    }) = &cli.command
    {
        if cli.json || cli.details {
            return Err(Error::policy(
                "--line cannot be combined with --json or --details",
            ));
        }
        let report = allowctl_policy::scan(&ctx, None)?;
        println!("{}", plain::line(&report, *names));
        if *card {
            println!("{}", card::card(&report));
        }
        return Ok(ExitCode::SUCCESS);
    }
    let store = Store::open(&ctx.allowctl_home)?;

    let view = View {
        json: cli.json,
        details: cli.details,
    };
    let Some(command) = cli.command else {
        return start(&ctx, &store, view);
    };

    match command {
        Command::Scan { all, agent } => {
            if all && agent.is_some() {
                return Err(Error::policy("use either --all or --agent, not both"));
            }
            let report = allowctl_policy::scan(&ctx, agent)?;
            store.save_scan(&report)?;
            if cli.json {
                output::print_json(&report)?;
            } else if cli.details {
                print_scan_human(&report);
            } else {
                let locked = locked(&ctx, &report);
                plain::print_scan(&report, &locked);
                // Nothing to suggest to agents that are all restricted.
                if locked.len() < report.installed_agents().count() {
                    println!();
                    print_next(&report);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Status { .. } => {
            let report = allowctl_policy::scan(&ctx, None)?;
            store.save_scan(&report)?;
            if cli.json {
                output::print_json(&report)?;
            } else {
                print_status_human(&report);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Mcp { agent } => {
            let report = allowctl_policy::scan(&ctx, agent)?;
            if cli.json {
                output::print_json(&mcp_json(&report))?;
            } else {
                print_mcp_human(&report);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Off {
            all,
            agent,
            grants,
            dry_run,
            yes,
        } => {
            let (profile, selection, scan_agent) =
                policy_target(all, agent, &grants, Profile::Off)?;
            apply_policy(
                &ctx, &store, profile, selection, scan_agent, dry_run, yes, view,
            )
        }
        Command::Readonly {
            all,
            agent,
            grants,
            dry_run,
            yes,
        } => {
            let (profile, selection, scan_agent) =
                policy_target(all, agent, &grants, Profile::ReadOnly)?;
            apply_policy(
                &ctx, &store, profile, selection, scan_agent, dry_run, yes, view,
            )
        }
        Command::Revoke {
            grants,
            ask,
            dry_run,
            yes,
        } => {
            let (grants, ask) = if grants.is_empty() {
                match pick(&ctx, ask, view)? {
                    Some(picked) => picked,
                    None => {
                        println!("Nothing was changed.");
                        return Ok(ExitCode::SUCCESS);
                    }
                }
            } else {
                (grants, ask)
            };
            apply_policy(
                &ctx,
                &store,
                Profile::Off,
                if ask {
                    Selection::AskFirst(grants)
                } else {
                    Selection::Grants(grants)
                },
                None,
                dry_run,
                yes,
                view,
            )
        }
        Command::Tidy { dry_run, yes } => {
            let report = allowctl_policy::scan(&ctx, Some(AgentId::Codex))?;
            let gone: Vec<String> = report
                .agents
                .iter()
                .flat_map(card::gone_folders)
                .filter(|rule| rule.controllable)
                .map(|rule| rule.id.clone())
                .collect();
            if gone.is_empty() {
                if cli.json {
                    output::print_json(
                        &serde_json::json!({ "grant_ids": [], "snapshot_id": null }),
                    )?;
                } else {
                    println!("Nothing to tidy: no folder Codex trusts is gone.");
                }
                return Ok(ExitCode::SUCCESS);
            }
            let prepared =
                allowctl_policy::build_plan(&ctx, &report, Profile::Off, &Selection::Forget(gone))?;
            apply_prepared(&ctx, &store, &prepared, dry_run, yes, view)
        }
        Command::Verify { agent } => {
            let report = allowctl_policy::verify(&ctx, &store, agent)?;
            if cli.json {
                output::print_json(&verify_json(&report))?;
            } else {
                print_verify(&report, view);
            }
            Ok(if report.passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            })
        }
        Command::Restore {
            snapshot,
            force,
            yes,
        } => {
            // Named before the question, so nobody undoes the wrong thing.
            let target = allowctl_policy::undo_target(&store, snapshot.as_deref())?;
            if !yes && !cli.json {
                let agents: Vec<&str> = target.agents.iter().map(|a| a.display_name()).collect();
                let when = allowctl_core::id::ago(&target.created_at)
                    .map_or(String::new(), |ago| format!(", {ago}"));
                say!(
                    "This undoes one change, for {}{when}: {}.",
                    plain::and(&agents),
                    output::safe(&store.change_name(&target)?)
                );
            }
            if !confirm(
                if force {
                    "Undo it? Edits and changes made to the same files since then will be lost."
                } else {
                    "Undo it? Your agents get back the access they had before."
                },
                yes,
            )? {
                println!("Nothing was changed.");
                return Ok(ExitCode::SUCCESS);
            }
            let outcome = allowctl_policy::restore(&ctx, &store, Some(&target.id), force)?;
            if cli.json {
                output::print_json(&restore_json(&outcome))?;
            } else if cli.details {
                print_restore_human(&outcome);
            } else {
                say!(
                    "Undone ({}). Your earlier settings are back{}. {}",
                    output::safe(&outcome.undone_name),
                    if outcome.merged.is_empty() {
                        ""
                    } else {
                        ", and the edits made since then were kept"
                    },
                    plain::when_active(&outcome.snapshot.agents)
                );
                if !outcome.kept.is_empty() {
                    say!(
                        "Left alone, because they were changed since: {}.",
                        output::safe(&outcome.kept.join(", "))
                    );
                }
                if !outcome.overwritten.is_empty() {
                    say!(
                        "This also overwrote a later change ({}). See what still holds: allowctl verify",
                        output::safe(&outcome.overwritten.join("; "))
                    );
                }
                if let Some(other) = &outcome.remaining_name {
                    say!(
                        "Another change ({}) is still in place. Run allowctl undo again to undo it.",
                        output::safe(other)
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Setup { agent, yes } => Ok(if setup::run(&ctx, &store, agent, yes, cli.json)? {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }),
        Command::Completions { .. } | Command::Serve => {
            unreachable!("handled before discovery")
        }
        Command::Diff => {
            let scans = store.recent_scans(2)?;
            if scans.len() < 2 {
                return Err(Error::not_found(
                    "at least two saved scans are required for diff",
                ));
            }
            let diff = diff_scans(&scans[1], &scans[0]);
            if cli.json {
                output::print_json(&diff)?;
            } else {
                print_diff_human(&diff);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn policy_target(
    all: bool,
    agent: Option<AgentId>,
    grants: &[String],
    profile: Profile,
) -> Result<(Profile, Selection, Option<AgentId>)> {
    let has_grants = !grants.is_empty();
    if has_grants && (all || agent.is_some()) {
        return Err(Error::policy(
            "use either --grant, --agent, or --all, not a combination",
        ));
    }
    if all && agent.is_some() {
        return Err(Error::policy("use either --all or --agent, not both"));
    }
    if has_grants {
        Ok((profile, Selection::Grants(grants.to_vec()), None))
    } else {
        Ok((profile, Selection::All, agent))
    }
}

/// How to print results.
#[derive(Clone, Copy)]
struct View {
    json: bool,
    details: bool,
}

/// `allowctl` on its own: show what agents can do and offer to restrict them.
fn start(ctx: &DiscoveryContext, store: &Store, view: View) -> Result<ExitCode> {
    let report = allowctl_policy::scan(ctx, None)?;
    store.save_scan(&report)?;
    if view.json {
        output::print_json(&report)?;
        return Ok(ExitCode::SUCCESS);
    }
    let locked = locked(ctx, &report);
    if view.details {
        print_scan_human(&report);
    } else {
        plain::print_first(&report, &locked);
    }
    if report.installed_agents().next().is_none() {
        return Ok(ExitCode::SUCCESS);
    }
    say!();

    let prepared =
        match allowctl_policy::build_plan(ctx, &report, Profile::ReadOnly, &Selection::All) {
            Err(_) if plain::has_unreadable_settings(&report) => return Err(Error::not_found(
                "fix the settings file named above, then run allowctl again; nothing was changed",
            )),
            other => other?,
        };
    if locked.len() == report.installed_agents().count() {
        if store.latest_unrestored_snapshot()?.is_some() {
            say!("To undo: allowctl undo");
        }
        return Ok(ExitCode::SUCCESS);
    }
    if allowctl_policy::drops_denials(ctx, &prepared) {
        // Offering read-only here would loosen what `off` put in place.
        say!("Your agents are already restricted. To undo that: allowctl undo");
        return Ok(ExitCode::SUCCESS);
    }
    if prepared.edit.actions.is_empty() {
        plain::print_plan(&prepared);
        if store.latest_unrestored_snapshot()?.is_some() {
            say!("To undo: allowctl undo");
        }
        return Ok(ExitCode::SUCCESS);
    }
    let offer = worth_asking(&report);
    if offer.as_ref().is_none_or(|offer| offer.ids.is_empty()) {
        if let Some(asking) = asking_first(ctx, store)? {
            return finish(&report, offer.and_then(|offer| offer.except), &asking);
        }
    }
    // Nobody needs to be sold a fix for a problem they don't have.
    if plain::in_good_shape(&report) {
        say!("Nothing risky found in your saved permissions. To lock your agents down anyway: allowctl readonly");
        return Ok(ExitCode::SUCCESS);
    }
    if plain::nothing_urgent(&report) {
        say!("Nothing here is urgent. To take any of it back: allowctl revoke");
        return Ok(ExitCode::SUCCESS);
    }
    if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        print_next(&report);
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(card::WorthAsking { ids, except }) = offer {
        if ids.is_empty() {
            // Where its mode allows anything, one command is not the point.
            let free = !plain::skips_prompts(&report).is_empty();
            if let Some((names, why)) = except.filter(|_| !free) {
                say!("{}\n", output::safe(&cannot_ask(&names, why)));
            }
            say!("Want them to look but not touch? allowctl can make them read-only until you undo it.\n");
            return apply_prepared(ctx, store, &prepared, false, false, view);
        }
        return match choose(&report)? {
            Choice::Nothing => {
                println!("Nothing was changed.");
                Ok(ExitCode::SUCCESS)
            }
            Choice::ReadOnly => apply_prepared(ctx, store, &prepared, false, false, view),
            Choice::AskFirst => {
                let selection = Selection::AskFirst(ids);
                let ask = allowctl_policy::build_plan(ctx, &report, Profile::Off, &selection)?;
                apply_prepared(ctx, store, &ask, false, false, view)
            }
        };
    }
    say!("Want them to look but not touch? allowctl can make them read-only until you undo it.\n");
    apply_prepared(ctx, store, &prepared, false, false, view)
}

/// The "Ask me first" changes that are still in place, by name.
fn asking_first(ctx: &DiscoveryContext, store: &Store) -> Result<Option<Vec<String>>> {
    let mut names = Vec::new();
    for change in store.changes_in_force()? {
        let Some(what) = change.what.as_ref() else {
            continue;
        };
        if what.starts_with(plain::ASK_FIRST)
            && allowctl_policy::verify_applied(ctx, store, &change)?.passed()
        {
            names.push(what.clone());
        }
    }
    Ok((!names.is_empty()).then_some(names))
}

/// For someone who chose "Ask me first" and has nothing left to choose: what that
/// does for them, and no new offer.
fn finish(
    report: &ScanReport,
    except: Option<(String, &'static str)>,
    asking: &[String],
) -> Result<ExitCode> {
    let claude = report
        .installed_agents()
        .find(|scan| scan.agent == AgentId::ClaudeCode);
    // Its mode or sandbox, or a rule that came later, can answer for the person.
    let asks = except.is_none()
        && claude.is_some_and(|scan| {
            matches!(
                scan.settings.get("defaultMode").map(String::as_str),
                None | Some("default" | "plan")
            ) && scan
                .settings
                .get("sandbox.autoAllowBashIfSandboxed")
                .map(String::as_str)
                != Some("true")
        });
    if let Some(names) = plain::asks_about(asking).filter(|_| asks) {
        say!(
            "{}",
            output::safe(&format!("Claude Code now asks you first about {names}."))
        );
    }
    if let Some((names, why)) = except {
        say!("{}", output::safe(&cannot_ask(&names, why)));
    }
    if plain::nothing_urgent(report) {
        say!("Nothing else here is urgent, so you're done. To undo: allowctl undo");
    } else {
        say!("To make your agents read-only too: allowctl readonly\nTo undo: allowctl undo");
    }
    Ok(ExitCode::SUCCESS)
}

/// What Claude Code can be told to ask about.
fn worth_asking(report: &ScanReport) -> Option<card::WorthAsking> {
    report
        .installed_agents()
        .find(|scan| scan.agent == AgentId::ClaudeCode)
        .map(card::worth_asking)
}

fn cannot_ask(names: &str, why: &str) -> String {
    format!("Claude Code can't be told to ask about {names}: {why}.")
}

/// The agents that are restricted already, by allowctl or by hand.
fn locked(ctx: &DiscoveryContext, report: &ScanReport) -> Vec<(AgentId, Profile)> {
    let holds = |agent: AgentId, profile: Profile| {
        let mut alone = report.clone();
        alone.agents.retain(|scan| scan.agent == agent);
        allowctl_policy::build_plan(ctx, &alone, profile, &Selection::All)
            .is_ok_and(|plan| plan.edit.already_compliant && plan.edit.actions.is_empty())
    };
    report
        .installed_agents()
        .filter_map(|scan| {
            [Profile::Off, Profile::ReadOnly]
                .into_iter()
                .find(|profile| holds(scan.agent, *profile))
                .map(|profile| (scan.agent, profile))
        })
        .collect()
}

/// What to run next. Asking first comes before read-only: the agent stays useful.
fn print_next(report: &ScanReport) {
    if worth_asking(report).is_some_and(|offer| !offer.ids.is_empty()) {
        say!("To pick what Claude Code must ask you about first: allowctl revoke");
    }
    say!("To make your agents read-only: allowctl readonly");
}

enum Choice {
    AskFirst,
    ReadOnly,
    Nothing,
}

fn choose(report: &ScanReport) -> Result<Choice> {
    say!(
        "  1. Ask me first{}",
        if report.installed_agents().count() == 1 {
            ""
        } else {
            " (Claude Code only)"
        }
    );
    say!("  2. Read-only: look, but don't touch\n");
    loop {
        let line = prompt("Type 1 or 2, or press Enter to leave it as it is:")?;
        match line.trim() {
            "" => return Ok(Choice::Nothing),
            "1" => break,
            "2" => {
                println!();
                return Ok(Choice::ReadOnly);
            }
            _ => say!("Type 1 or 2."),
        }
    }
    println!();
    Ok(Choice::AskFirst)
}

fn print_verify(report: &VerifyReport, view: View) {
    if view.details {
        print_verify_human(report);
    } else {
        plain::print_verify(report);
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_policy(
    ctx: &DiscoveryContext,
    store: &Store,
    profile: Profile,
    selection: Selection,
    scan_agent: Option<AgentId>,
    dry_run: bool,
    yes: bool,
    view: View,
) -> Result<ExitCode> {
    let report = allowctl_policy::scan(ctx, scan_agent)?;
    store.save_scan(&report)?;
    if report.installed_agents().next().is_none() {
        return Err(Error::not_found(
            "nothing to restrict: no installed supported agent was found (Claude Code, Codex, Gemini CLI, or OpenCode)",
        ));
    }
    let prepared = allowctl_policy::build_plan(ctx, &report, profile, &selection)?;
    apply_prepared(ctx, store, &prepared, dry_run, yes, view)
}

fn apply_prepared(
    ctx: &DiscoveryContext,
    store: &Store,
    prepared: &PreparedPlan,
    dry_run: bool,
    yes: bool,
    view: View,
) -> Result<ExitCode> {
    let json = view.json;
    let plain = !view.details;
    let prepared = &PreparedPlan {
        what: plain::what(prepared),
        ..prepared.clone()
    };

    // Said before the change and after it: asking first does not cover these.
    let except = if prepared.edit.label == Some("ask first") && !json {
        worth_asking(&allowctl_policy::scan(ctx, None)?)
            .and_then(|offer| offer.except)
            .map(|(names, why)| format!("It still won't ask about {names}: {why}."))
    } else {
        None
    };

    if json {
        if dry_run {
            output::print_json(&plan_json(prepared, true))?;
            return Ok(ExitCode::SUCCESS);
        }
    } else if plain {
        plain::print_plan(prepared);
        if let Some(except) = &except {
            say!("{}", output::safe(except));
        }
        if dry_run && !prepared.edit.actions.is_empty() {
            if prepared.edit.grant_ids.is_some() {
                println!("\nDry run only: nothing was changed. To see every edit, add --details");
            } else {
                println!(
                    "\nDry run only: nothing was changed. See every edit with: allowctl {} --dry-run --details",
                    prepared.edit.profile
                );
            }
        }
    } else {
        print_plan_human(prepared, dry_run);
    }

    if prepared.edit.actions.is_empty() {
        if !json && !plain {
            if prepared.edit.already_compliant {
                println!("\nAlready compliant; no configuration changes are needed.");
            } else {
                println!("\nNo configuration changes are proposed.");
            }
        }
        if dry_run {
            return Ok(ExitCode::SUCCESS);
        }
        let outcome = allowctl_policy::apply(ctx, store, prepared)?;
        let verify = maybe_verify(ctx, store, &outcome)?;
        if json && !dry_run {
            output::print_json(&apply_json(prepared, &outcome, verify.as_ref()))?;
        } else if let Some(report) = &verify {
            print_verify(report, view);
        }
        return Ok(exit_for_apply(verify.as_ref()));
    }

    if !dry_run {
        if !json {
            println!();
        }
        if !confirm(
            "Make this change? You can undo it anytime with allowctl undo.",
            yes,
        )? {
            println!("Nothing was changed.");
            return Ok(ExitCode::SUCCESS);
        }

        let outcome = allowctl_policy::apply(ctx, store, prepared)?;
        let verify = maybe_verify(ctx, store, &outcome);
        if !json {
            let agents = outcome
                .snapshot
                .as_ref()
                .map_or(&[][..], |snapshot| &snapshot.agents);
            let when = plain::when_active(agents);
            // Only a change that was checked gets to say what it did.
            if plain && matches!(&verify, Ok(Some(report)) if report.passed()) {
                match &plain::done(prepared)[..] {
                    [one] => say!("Done. {}", output::safe(one)),
                    all => {
                        say!("Done.");
                        for line in all {
                            say!("  {}", output::safe(line));
                        }
                    }
                }
                if let Some(except) = &except {
                    say!("{}", output::safe(except));
                }
                say!("\n{when} Changed your mind? allowctl undo");
                return Ok(ExitCode::SUCCESS);
            }
            println!("Done. {when}\nTo undo: allowctl undo\n");
            if let Some(snapshot) = outcome.snapshot.as_ref().filter(|_| view.details) {
                println!("Snapshot: {}", snapshot.id);
                println!(
                    "To undo exactly this change: allowctl undo --snapshot {}",
                    snapshot.id
                );
            }
        }
        let verify = verify?;
        if json {
            output::print_json(&apply_json(prepared, &outcome, verify.as_ref()))?;
        } else if let Some(report) = &verify {
            print_verify(report, view);
        }
        return Ok(exit_for_apply(verify.as_ref()));
    }

    Ok(ExitCode::SUCCESS)
}

fn maybe_verify(
    ctx: &DiscoveryContext,
    store: &Store,
    outcome: &ApplyOutcome,
) -> Result<Option<VerifyReport>> {
    let Some(receipt) = &outcome.receipt else {
        return Ok(None);
    };
    allowctl_policy::verify_applied(ctx, store, receipt)
        .map(Some)
        .map_err(|error| match &outcome.snapshot {
            Some(snapshot) => {
                allowctl_policy::applied_but("they could not be verified", &snapshot.id, &error)
            }
            None => error,
        })
}

fn exit_for_apply(verify: Option<&VerifyReport>) -> ExitCode {
    match verify {
        Some(report) if report.control_failures() > 0 => ExitCode::from(2),
        _ => ExitCode::SUCCESS,
    }
}

/// How many permissions the list starts with.
const FIRST_CHOICES: usize = 15;

/// Asks which permissions to take away, and whether to block them or have the
/// agent ask. `None` if the person picks nothing.
fn pick(ctx: &DiscoveryContext, ask: bool, view: View) -> Result<Option<(Vec<String>, bool)>> {
    if view.json || !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        return Err(Error::policy(
            "provide at least one --grant id, from allowctl scan --details; picking from a list needs a terminal",
        ));
    }
    let report = allowctl_policy::scan(ctx, None)?;
    let choices: Vec<_> = plain::choices(&report)
        .into_iter()
        // Only Claude Code can be told to ask.
        .filter(|(_, rules)| {
            !ask || rules
                .iter()
                .all(|rule| rule.agent == AgentId::ClaudeCode && rule.pool == "allow")
        })
        .collect();
    let free = plain::skips_prompts(&report);
    if !free.is_empty() {
        say!(
            "{} can do anything without asking, because of its mode, not only what is listed here. To stop that: allowctl readonly\n",
            plain::and(&free)
        );
    }
    if choices.is_empty() {
        say!("There is no permission here that allowctl can take away.");
        return Ok(None);
    }
    let risky: Vec<usize> = choices
        .iter()
        .enumerate()
        .filter(|(_, (_, rules))| rules.iter().any(|rule| plain::needs_asking(rule)))
        .map(|(place, _)| place)
        .collect();
    let show = |places: std::ops::Range<usize>| {
        for place in places {
            let mark = if risky.contains(&place) { '!' } else { ' ' };
            say!(
                "  {mark} {:>2}. {}",
                place + 1,
                output::safe(&choices[place].0)
            );
        }
        say!();
    };
    say!("Your agents can do this without asking you, riskiest first:\n");
    let mut shown = choices.len().min(FIRST_CHOICES);
    show(0..shown);
    let places = loop {
        let mut question = "Which ones? For example 1 or 2-4".to_string();
        if !risky.is_empty() {
            question += ", or risky for every one marked !";
        }
        if shown < choices.len() {
            question += &format!(", or more to see the other {}", choices.len() - shown);
        }
        let line = prompt(&format!("{question}. Enter to stop:"))?;
        match line.trim().to_ascii_lowercase().as_str() {
            "risky" if !risky.is_empty() => break risky.clone(),
            "more" if shown < choices.len() => {
                println!();
                show(shown..choices.len());
                shown = choices.len();
                continue;
            }
            _ => {}
        }
        match plain::picked(&line, choices.len()) {
            Some(places) if places.is_empty() => return Ok(None),
            Some(places) => break places,
            None => say!("Type numbers from 1 to {}.", choices.len()),
        }
    };
    let rules: Vec<_> = places
        .iter()
        .flat_map(|place| choices[*place].1.iter().copied())
        .collect();
    let ids: Vec<String> = rules.iter().map(|rule| rule.id.clone()).collect();
    if !rules
        .iter()
        .all(|rule| rule.agent == AgentId::ClaudeCode && rule.pool == "allow")
    {
        if rules
            .iter()
            .any(|rule| rule.agent == AgentId::ClaudeCode && rule.pool == "allow")
        {
            say!("Only Claude Code's own rules can be set to ask first. To do that, stop here and pick only those.\n");
        }
        return Ok(Some((ids, false)));
    }
    let claude = report
        .agents
        .iter()
        .find(|scan| scan.agent == AgentId::ClaudeCode);
    let can_ask = claude.map_or_else(Vec::new, |scan| {
        allowctl_policy::claude_would_ask(scan, &ids)
    });
    if can_ask.is_empty() && !ask {
        if let Some(reason) =
            claude.and_then(|scan| allowctl_policy::why_claude_would_not_ask(scan, &ids))
        {
            say!("Claude Code can only be blocked from this, not told to ask. {reason}.\n");
        }
        return Ok(Some((ids, false)));
    }
    if can_ask.is_empty() {
        // The refusal says why.
        return Ok(Some((ids, true)));
    }
    let left: Vec<_> = rules
        .iter()
        .copied()
        .filter(|rule| !can_ask.contains(&rule.id))
        .collect();
    if let Some((names, why)) = claude.and_then(|scan| card::why_not(scan, &left)) {
        say!(
            "{} It can ask about the rest.\n",
            output::safe(&cannot_ask(&names, why))
        );
    }
    if ask {
        return Ok(Some((can_ask, true)));
    }
    loop {
        let line = prompt("Should Claude Code ask you each time, or never do it? [ASK/never]")?;
        match line.trim().to_ascii_lowercase().as_str() {
            "" | "a" | "ask" => return Ok(Some((can_ask, true))),
            "n" | "never" => return Ok(Some((ids, false))),
            _ => say!("Type ask or never."),
        }
    }
}

/// One line from the terminal. The end of input counts as an empty line.
fn prompt(question: &str) -> Result<String> {
    print!("{} ", wrapped(question));
    std::io::stdout()
        .flush()
        .map_err(|error| Error::io(PathBuf::from("<stdout>"), error))?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|error| Error::io(PathBuf::from("<stdin>"), error))?;
    Ok(line)
}

fn confirm(question: &str, yes: bool) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        return Err(Error::policy(
            "refusing to modify configuration without --yes in a non-interactive session",
        ));
    }
    let line = prompt(&format!("{question} [y/N]"))?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn apply_json(
    prepared: &PreparedPlan,
    outcome: &ApplyOutcome,
    verify: Option<&VerifyReport>,
) -> serde_json::Value {
    serde_json::json!({
        "operation_id": &outcome.operation_id,
        "profile": prepared.edit.profile.as_str(),
        "grant_ids": &prepared.edit.grant_ids,
        "already_compliant": outcome.already_compliant,
        "snapshot_id": outcome.snapshot.as_ref().map(|snapshot| &snapshot.id),
        "files": prepared.edit.actions.iter().map(|action| serde_json::json!({
            "path": &action.path,
            "scope": action.scope.as_str(),
            "changes": &action.summary,
        })).collect::<Vec<_>>(),
        "warnings": &prepared.edit.warnings,
        "skipped": prepared.edit.skipped.iter().map(|skipped| serde_json::json!({
            "description": &skipped.description,
            "source": &skipped.source,
            "reason": &skipped.reason,
        })).collect::<Vec<_>>(),
        "verify": verify.map(verify_json),
    })
}

fn parse_agent(value: &str) -> std::result::Result<AgentId, String> {
    value.parse()
}

#[cfg(test)]
mod tests {
    use super::wrap;

    #[test]
    fn wrapping_keeps_words_whole_and_lines_within_the_width() {
        let text = "  - Claude Code: can still read files, but can't run commands\nshort";
        let wrapped = wrap(text, 30);
        assert!(wrapped.lines().all(|line| line.chars().count() <= 30));
        assert!(wrapped.lines().nth(1).unwrap().starts_with("    "));
        assert!(wrapped.ends_with("\nshort"));
        let words = |text: &str| {
            text.split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>()
        };
        assert_eq!(words(&wrapped), words(text));
        assert_eq!(wrap(text, 200), text);
    }
}
