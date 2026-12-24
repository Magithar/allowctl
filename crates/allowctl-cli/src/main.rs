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

mod output;

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use allowctl_core::discovery::DiscoveryContext;
use allowctl_core::models::{AgentId, Profile, Selection};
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
    about = "Discover and restrict the permissions granted to AI coding agents",
    long_about = "allowctl scans local AI agent configuration, reports persistent permissions and \
risk, and can safely restrict them with snapshots and verification. It does not revoke OAuth \
credentials, sessions, or access outside the configuration files it manages."
)]
struct Cli {
    #[arg(long, global = true, help = "Emit machine-readable JSON")]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Discover permissions across installed agents")]
    Scan {
        #[arg(long, help = "Scan every supported agent")]
        all: bool,
        #[arg(long, value_parser = parse_agent, help = "Scan one agent")]
        agent: Option<AgentId>,
    },
    #[command(about = "Show a summarized access and risk report")]
    Status,
    #[command(about = "Inventory MCP servers and their enforcement status")]
    Mcp {
        #[arg(long, value_parser = parse_agent, help = "Inspect one agent")]
        agent: Option<AgentId>,
    },
    #[command(about = "Restrict supported permissions")]
    Off {
        #[arg(long, help = "Restrict every installed supported agent")]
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
    #[command(about = "Preserve reads and restrict writes and execution")]
    Readonly {
        #[arg(long, help = "Apply to every installed supported agent")]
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
    #[command(about = "Revoke selected grants")]
    Revoke {
        #[arg(
            long = "grant",
            required = true,
            help = "Grant id to revoke (repeatable)"
        )]
        grants: Vec<String>,
        #[arg(long, help = "Show the plan without changing anything")]
        dry_run: bool,
        #[arg(long, help = "Apply without an interactive confirmation")]
        yes: bool,
    },
    #[command(about = "Verify the last applied policy and report remaining access")]
    Verify {
        #[arg(long, value_parser = parse_agent, help = "Verify one targeted agent")]
        agent: Option<AgentId>,
    },
    #[command(about = "Restore configuration from a snapshot")]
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
    #[command(about = "Compare the two most recent scans")]
    Diff,
    #[command(about = "Generate a shell completion script")]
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
    if let Command::Completions { shell } = &cli.command {
        let mut command = Cli::command();
        let mut script = Vec::new();
        clap_complete::generate(*shell, &mut command, "allowctl", &mut script);
        write_stdout(&String::from_utf8_lossy(&script));
        return Ok(ExitCode::SUCCESS);
    }

    let ctx = DiscoveryContext::from_env()?;
    let store = Store::open(&ctx.allowctl_home)?;

    match cli.command {
        Command::Scan { all, agent } => {
            if all && agent.is_some() {
                return Err(Error::policy("use either --all or --agent, not both"));
            }
            let report = allowctl_policy::scan(&ctx, agent)?;
            store.save_scan(&report)?;
            if cli.json {
                output::print_json(&report)?;
            } else {
                print_scan_human(&report);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Status => {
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
                &ctx, &store, profile, selection, scan_agent, dry_run, yes, cli.json,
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
                &ctx, &store, profile, selection, scan_agent, dry_run, yes, cli.json,
            )
        }
        Command::Revoke {
            grants,
            dry_run,
            yes,
        } => {
            if grants.is_empty() {
                return Err(Error::policy("provide at least one --grant id"));
            }
            apply_policy(
                &ctx,
                &store,
                Profile::Off,
                Selection::Grants(grants),
                None,
                dry_run,
                yes,
                cli.json,
            )
        }
        Command::Verify { agent } => {
            let report = allowctl_policy::verify(&ctx, &store, agent)?;
            if cli.json {
                output::print_json(&verify_json(&report))?;
            } else {
                print_verify_human(&report);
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
            if !confirm(
                &format!(
                    "Restore {}? Current files that conflict with the snapshot will {}.",
                    snapshot
                        .as_deref()
                        .map(|id| format!("snapshot {id}"))
                        .unwrap_or_else(|| "the latest snapshot not yet restored".to_string()),
                    if force {
                        "be overwritten"
                    } else {
                        "block the restore"
                    }
                ),
                yes,
            )? {
                println!("Aborted.");
                return Ok(ExitCode::SUCCESS);
            }
            let outcome = allowctl_policy::restore(&ctx, &store, snapshot.as_deref(), force)?;
            if cli.json {
                output::print_json(&restore_json(&outcome))?;
            } else {
                print_restore_human(&outcome);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Completions { .. } => unreachable!("completions are handled before discovery"),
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
    if !has_grants && !all && agent.is_none() {
        return Err(Error::policy(
            "specify a target: --all, --agent <agent>, or --grant <id>",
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

#[allow(clippy::too_many_arguments)]
fn apply_policy(
    ctx: &DiscoveryContext,
    store: &Store,
    profile: Profile,
    selection: Selection,
    scan_agent: Option<AgentId>,
    dry_run: bool,
    yes: bool,
    json: bool,
) -> Result<ExitCode> {
    let report = allowctl_policy::scan(ctx, scan_agent)?;
    store.save_scan(&report)?;
    if report.installed_agents().next().is_none() {
        return Err(Error::not_found(
            "no installed supported agent configuration was detected",
        ));
    }
    let prepared = allowctl_policy::build_plan(ctx, &report, profile, &selection)?;

    if json {
        if dry_run {
            output::print_json(&plan_json(&prepared, true))?;
            return Ok(ExitCode::SUCCESS);
        }
    } else {
        print_plan_human(&prepared, dry_run);
    }

    if prepared.edit.actions.is_empty() {
        if !json {
            if prepared.edit.already_compliant {
                println!("\nAlready compliant; no configuration changes are needed.");
            } else {
                println!("\nNo configuration changes are proposed.");
            }
        }
        if dry_run {
            return Ok(ExitCode::SUCCESS);
        }
        let outcome = allowctl_policy::apply(ctx, store, &prepared)?;
        let verify = maybe_verify(ctx, store, &outcome)?;
        if json && !dry_run {
            output::print_json(&apply_json(&prepared, &outcome, verify.as_ref()))?;
        } else if let Some(report) = &verify {
            print_verify_human(report);
        }
        return Ok(exit_for_apply(verify.as_ref()));
    }

    if !dry_run {
        let paths = prepared.edit.actions.len();
        if !confirm(
            &format!(
                "Apply {} edit(s) to {} file(s)? A snapshot will be created first.",
                prepared
                    .edit
                    .actions
                    .iter()
                    .map(|action| action.summary.len())
                    .sum::<usize>(),
                paths
            ),
            yes,
        )? {
            println!("Aborted.");
            return Ok(ExitCode::SUCCESS);
        }

        let outcome = allowctl_policy::apply(ctx, store, &prepared)?;
        if !json {
            println!("\nApplied changes.");
            if let Some(snapshot) = &outcome.snapshot {
                println!("Snapshot: {}", snapshot.id);
                println!("Restore with: allowctl restore --snapshot {}", snapshot.id);
            }
        }
        let verify = maybe_verify(ctx, store, &outcome)?;
        if json {
            output::print_json(&apply_json(&prepared, &outcome, verify.as_ref()))?;
        } else if let Some(report) = &verify {
            print_verify_human(report);
        }
        return Ok(exit_for_apply(verify.as_ref()));
    }

    Ok(ExitCode::SUCCESS)
}

fn maybe_verify(
    ctx: &DiscoveryContext,
    store: &Store,
    _outcome: &ApplyOutcome,
) -> Result<Option<VerifyReport>> {
    if store.latest_receipt()?.is_none() {
        return Ok(None);
    }
    allowctl_policy::verify(ctx, store, None).map(Some)
}

fn exit_for_apply(verify: Option<&VerifyReport>) -> ExitCode {
    match verify {
        Some(report) if report.control_failures() > 0 => ExitCode::from(2),
        _ => ExitCode::SUCCESS,
    }
}

fn confirm(prompt: &str, yes: bool) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        return Err(Error::policy(
            "refusing to modify configuration without --yes in a non-interactive session",
        ));
    }
    print!("{prompt} [y/N] ");
    std::io::stdout()
        .flush()
        .map_err(|error| Error::io(PathBuf::from("<stdout>"), error))?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|error| Error::io(PathBuf::from("<stdin>"), error))?;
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
