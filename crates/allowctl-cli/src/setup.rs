//! `allowctl setup`: connect `allowctl serve` to the agents on this machine.
//!
//! Claude Code keeps its MCP servers in a file it rewrites itself, so its own
//! CLI makes that change. Codex reads `config.toml`, which allowctl already edits.

use std::path::{Path, PathBuf};
use std::process::Command;

use allowctl_adapters::{codex, opencode};
use allowctl_core::discovery::DiscoveryContext;
use allowctl_core::fsutil;
use allowctl_core::models::{AgentId, Effect};
use allowctl_core::state::Store;
use allowctl_core::{Error, Result};
use serde_json::{json, Value};

/// Codex passes MCP servers only the variables it is told to.
const LOCATION_VARIABLES: &[&str] = &[
    "ALLOWCTL_HOME",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "GEMINI_CLI_HOME",
    "OPENCODE_CONFIG_DIR",
    "XDG_CONFIG_HOME",
];

enum Outcome {
    Connected,
    AlreadyConnected,
    /// Why it was not connected, and what to do about it.
    NotConnected(String),
}

pub fn run(
    ctx: &DiscoveryContext,
    store: &Store,
    agent: Option<AgentId>,
    yes: bool,
    json: bool,
) -> Result<bool> {
    if agent == Some(AgentId::GeminiCli) {
        return Err(Error::policy(
            "setup supports Claude Code, Codex, and OpenCode, not Gemini CLI yet",
        ));
    }
    let program =
        std::env::current_exe().map_err(|error| Error::io(PathBuf::from("allowctl"), error))?;
    if program.components().any(|part| part.as_os_str() == "_npx") {
        return Err(Error::policy(
            "npx keeps allowctl in a temporary folder, so an agent could lose it; run `npm install --global allowctl`, then `allowctl setup`",
        ));
    }
    let program = program
        .to_str()
        .ok_or_else(|| Error::unsafe_path(&program, "the path to allowctl is not valid Unicode"))?;

    let agents: Vec<AgentId> = [
        (AgentId::ClaudeCode, &ctx.claude_dir),
        (AgentId::Codex, &ctx.codex_home),
        (AgentId::OpenCode, &ctx.opencode_dir),
    ]
    .into_iter()
    .filter(|(id, dir)| agent == Some(*id) || (agent.is_none() && dir.is_dir()))
    .map(|(id, _)| id)
    .collect();
    if agents.is_empty() {
        return Err(Error::not_found(
            "allowctl found no Claude Code, Codex, or OpenCode settings on this computer",
        ));
    }

    let names: Vec<&str> = agents.iter().map(|agent| agent.display_name()).collect();
    if !crate::confirm(
        &format!(
            "Connect allowctl to {}, so you can ask for changes there and approve them with a click?",
            crate::plain::and(&names)
        ),
        yes,
    )? {
        println!("Nothing was changed.");
        return Ok(true);
    }

    let mut results = Vec::new();
    for agent in agents {
        // One agent failing must not hide what happened to the other.
        let outcome = match agent {
            AgentId::ClaudeCode => connect_claude(ctx, program),
            AgentId::OpenCode => connect_opencode(ctx, store, program),
            _ => connect_codex(ctx, store, program),
        }
        .unwrap_or_else(|error| Outcome::NotConnected(error.to_string()));
        results.push((agent, outcome));
    }

    let failed = results
        .iter()
        .filter(|(_, outcome)| matches!(outcome, Outcome::NotConnected(_)))
        .count();
    if json {
        crate::output::print_json(&json!({
            "agents": results.iter().map(|(agent, outcome)| {
                let (status, reason) = match outcome {
                    Outcome::Connected => ("connected", None),
                    Outcome::AlreadyConnected => ("already_connected", None),
                    Outcome::NotConnected(reason) => ("not_connected", Some(reason)),
                };
                json!({ "agent": agent.as_str(), "status": status, "reason": reason })
            }).collect::<Vec<_>>(),
        }))?;
        return Ok(failed == 0);
    }
    for (agent, outcome) in &results {
        let name = agent.display_name();
        match outcome {
            Outcome::Connected => println!("{name}: connected"),
            Outcome::AlreadyConnected => println!("{name}: already connected"),
            Outcome::NotConnected(reason) => println!("{name}: not connected. {reason}"),
        }
    }
    if failed < results.len() {
        println!(
            "\nStart a new chat in your agent and say:\n  Use allowctl to make you read-only."
        );
        // OpenCode offers "Allow always" first, which stops it asking again.
        if results.iter().any(|(agent, outcome)| {
            *agent == AgentId::OpenCode && !matches!(outcome, Outcome::NotConnected(_))
        }) {
            println!(
                "\nWhen OpenCode asks for permission, choose \"Allow once\". In the app, it is under the\nsmall arrow next to \"Allow always\". After \"Allow always\", it won't ask you again."
            );
        }
    }
    Ok(failed == 0)
}

fn connect_claude(ctx: &DiscoveryContext, program: &str) -> Result<Outcome> {
    let scan = allowctl_policy::scan(ctx, Some(AgentId::ClaudeCode))?;
    if scan
        .agents
        .iter()
        .flat_map(|scan| &scan.permissions)
        .any(|rule| rule.effect == Effect::Deny && rule.raw == "mcp__*")
    {
        return Ok(restricted());
    }

    let existing = claude_server(ctx)?;
    if let Some(server) = &existing {
        if server["command"] == program && server["args"] == json!(["serve"]) {
            return Ok(Outcome::AlreadyConnected);
        }
        claude(&["mcp", "remove", "allowctl", "--scope", "user"])?;
    }
    let added = claude(&[
        "mcp", "add", "--scope", "user", "allowctl", "--", program, "serve",
    ]);
    match (added, existing) {
        (Ok(()), _) => Ok(Outcome::Connected),
        (Err(error), None) => Err(error),
        // Put the removed entry back rather than leave the agent disconnected.
        (Err(error), Some(server)) => {
            let server = server.to_string();
            let kept = claude(&["mcp", "add-json", "--scope", "user", "allowctl", &server]);
            Err(Error::state(match kept {
                Ok(()) => format!("{error}. Your previous allowctl entry was kept."),
                Err(_) => format!(
                    "{error}. Your previous allowctl entry was removed; run allowctl setup again."
                ),
            }))
        }
    }
}

/// The user-scope `allowctl` server, if Claude Code already has one.
fn claude_server(ctx: &DiscoveryContext) -> Result<Option<Value>> {
    // Claude Code moves this file along with a custom configuration directory.
    let path = if std::env::var_os("CLAUDE_CONFIG_DIR").is_some() {
        ctx.claude_dir.join(".claude.json")
    } else {
        ctx.claude_json.clone()
    };
    let Some(content) = fsutil::read_optional_string(&path)? else {
        return Ok(None);
    };
    let value: Value = serde_json::from_str(&content).map_err(|error| Error::json(&path, error))?;
    Ok(value.pointer("/mcpServers/allowctl").cloned())
}

fn claude(args: &[&str]) -> Result<()> {
    let run = |program: &str| {
        Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
    };
    let output = run("claude")
        // npm installs a `claude.cmd` on Windows, which needs its full name.
        .or_else(|error| {
            if cfg!(windows) {
                run("claude.cmd")
            } else {
                Err(error)
            }
        })
        .map_err(|_| {
            Error::not_found(
                "The `claude` command was not found. Install the Claude Code CLI, then run: allowctl setup --agent claude",
            )
        })?;
    if output.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&output.stderr);
    Err(Error::state(format!(
        "`claude mcp {}` failed: {}",
        args[1],
        crate::output::safe(detail.trim())
    )))
}

fn connect_codex(ctx: &DiscoveryContext, store: &Store, program: &str) -> Result<Outcome> {
    let path = ctx.codex_user_config();
    if awaits_restore(store, &path)? {
        return Ok(restricted());
    }
    let variables: Vec<&str> = LOCATION_VARIABLES
        .iter()
        .copied()
        .filter(|name| std::env::var_os(name).is_some())
        .collect();
    let before = fsutil::read_optional_string(&path)?.unwrap_or_default();
    let after = codex::connect_server(&path, &before, program, &variables)?;
    if after == before {
        return Ok(Outcome::AlreadyConnected);
    }
    write_config(&path, &after)?;
    Ok(Outcome::Connected)
}

/// Editing a file that a restore still has to undo would block that restore.
fn awaits_restore(store: &Store, path: &Path) -> Result<bool> {
    Ok(store
        .unrestored_snapshots()?
        .iter()
        .flat_map(|snapshot| &snapshot.files)
        .any(|file| fsutil::same_file(&file.path, path)))
}

fn connect_opencode(ctx: &DiscoveryContext, store: &Store, program: &str) -> Result<Outcome> {
    let path = opencode::config_file(ctx);
    if awaits_restore(store, &path)? {
        return Ok(restricted());
    }
    let before = fsutil::read_optional_string(&path)?.unwrap_or_default();
    let Some(after) = opencode::connect_server(&path, &before, program)? else {
        return Ok(restricted());
    };
    if after == before {
        return Ok(Outcome::AlreadyConnected);
    }
    write_config(&path, &after)?;
    Ok(Outcome::Connected)
}

fn write_config(path: &Path, contents: &str) -> Result<()> {
    let mode = if path.exists() { None } else { Some(0o600) };
    fsutil::atomic_write(path, contents.as_bytes(), mode)
}

fn restricted() -> Outcome {
    Outcome::NotConnected(
        "allowctl restrictions are in place, and they block connected tools. Run `allowctl undo` first, then `allowctl setup`.".to_string(),
    )
}
