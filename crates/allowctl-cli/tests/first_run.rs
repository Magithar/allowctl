//! What someone sees before they have read any documentation.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{json, Value};
use tempfile::TempDir;

const OPEN: &str = r#"{"permissions":{"allow":["Bash(*)","Bash(npm test)","Edit","Edit(src/**)","mcp__github__create_issue"],"ask":["Bash(rm:*)"]}}"#;

struct Home {
    _temp: TempDir,
    root: PathBuf,
}

impl Home {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let root = temp.path().canonicalize().unwrap();
        for dir in [".claude", "project", "bin"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join(".claude/settings.json"), OPEN).unwrap();
        Self { _temp: temp, root }
    }

    fn with_codex(self, config: &str) -> Self {
        fs::create_dir_all(self.root.join(".codex")).unwrap();
        fs::write(self.codex(), config).unwrap();
        self
    }

    fn codex(&self) -> PathBuf {
        self.root.join(".codex/config.toml")
    }

    /// A stand-in `claude` that edits `.claude.json` like the real one.
    fn with_claude_cli(self) -> Self {
        let path = self.root.join("bin/claude");
        let script = r#"#!/bin/sh
echo "$*" >> "$HOME/claude.log"
case "$2" in
  add) printf '{"mcpServers":{"allowctl":{"command":"%s","args":["serve"]}}}' "$7" > "$HOME/.claude.json" ;;
  remove) echo '{}' > "$HOME/.claude.json" ;;
esac
"#;
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        self
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_allowctl"))
            .args(args)
            .env_clear()
            .env("HOME", &self.root)
            .env("PATH", format!("{}/bin:/bin:/usr/bin", self.root.display()))
            .current_dir(self.root.join("project"))
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn settings(&self) -> String {
        fs::read_to_string(self.root.join(".claude/settings.json")).unwrap()
    }
}

#[test]
fn allowctl_alone_explains_access_and_changes_nothing_without_a_terminal() {
    let home = Home::new();
    let text = home.ok(&[]);
    for expected in [
        "! Run any command on this computer",
        "! Change files\n",
        "! Use the connected github tools (MCP)",
        "Asks you first:\n    - Run certain commands: rm",
        "allowctl readonly",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in {text}");
    }
    // Narrower rules are covered by the broad ones.
    assert!(!text.contains("npm") && !text.contains("src/**"), "{text}");
    assert_eq!(home.settings(), OPEN);
}

#[test]
fn a_connected_mcp_server_is_not_called_pre_approved() {
    let home = Home::new().with_codex("[mcp_servers.docs]\ncommand = \"x\"\n");
    let text = home.ok(&["scan", "--agent", "codex"]);
    assert!(text.contains("Nothing is pre-approved"), "{text}");
    assert!(text.contains("Connected tools (MCP): docs"), "{text}");
}

#[test]
fn status_line_is_one_short_line_and_saves_nothing() {
    let home = Home::new().with_codex(
        "[mcp_servers.docs]\ncommand = \"x\"\n[projects.\"/elsewhere\"]\ntrust_level = \"trusted\"\n",
    );
    assert_eq!(
        home.ok(&["status", "--line"]),
        "Claude: any shell, edits, MCP tools · Codex: 1 MCP\n"
    );
    assert!(!home.root.join(".allowctl").exists());

    // Polling it must not move the scan that `diff` compares against.
    home.ok(&["scan"]);
    let scans = || {
        fs::read_dir(home.root.join(".allowctl/scans"))
            .unwrap()
            .count()
    };
    let before = scans();
    home.ok(&["status", "--line"]);
    assert_eq!(scans(), before);
    home.ok(&["status"]);
    assert_eq!(scans(), before + 1);
}

#[test]
fn status_line_leaves_nothing_out() {
    let home = Home::new().with_codex(
        "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n[mcp_servers.docs]\ncommand = \"x\"\n",
    );
    let rules = r#"{"permissions":{"allow":["Bash(*)","Edit","WebSearch","Agent","mcp__github__create_issue"]}}"#;
    fs::write(home.root.join(".claude/settings.json"), rules).unwrap();
    fs::create_dir_all(home.root.join(".cursor")).unwrap();
    let text = home.ok(&["status", "--line"]);
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(
        text.starts_with("Codex: no sandbox, no prompts, 1 MCP · Claude: any shell, edits, web"),
        "{text}"
    );
    assert!(text.ends_with(" · 1 unchecked\n"), "{text}");
    assert!(!text.contains('+'), "{text}");

    fs::remove_file(home.codex()).unwrap();
    fs::write(home.root.join(".claude/settings.json"), "{}").unwrap();
    assert_eq!(
        home.ok(&["status", "--line"]),
        "nothing pre-approved · 1 unchecked\n"
    );
}

#[test]
fn status_line_names_servers_only_when_asked() {
    let home = Home::new().with_codex(
        "[mcp_servers.docs]\ncommand = \"x\"\n[mcp_servers.\"a) · Claude: web\"]\ncommand = \"y\"\n[mcp_servers.off]\ncommand = \"z\"\nenabled = false\n",
    );
    let plain = home.ok(&["status", "--line"]);
    assert!(plain.contains("Codex: 2 MCP"), "{plain}");
    assert!(!plain.contains("docs"), "{plain}");

    let named = home.ok(&["status", "--line", "--names"]);
    assert!(named.contains("Codex: 2 MCP ("), "{named}");
    assert!(named.contains("docs"), "{named}");
    // A name cannot pass for another agent, and one turned off is not listed.
    assert!(!named.contains("Claude: web"), "{named}");
    assert!(!named.contains("off"), "{named}");
    assert!(!home.run(&["status", "--names"]).status.success());
}

#[test]
fn status_line_never_reads_as_clear_when_it_cannot_tell() {
    let home = Home::new();
    let settings = home.root.join(".claude/settings.json");
    fs::write(&settings, "{}").unwrap();
    assert_eq!(home.ok(&["status", "--line"]), "nothing pre-approved\n");

    fs::write(&settings, "{ not json").unwrap();
    assert_eq!(home.ok(&["status", "--line"]), "Claude: unreadable\n");

    fs::write(
        &settings,
        r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
    )
    .unwrap();
    assert_eq!(home.ok(&["status", "--line"]), "Claude: anything\n");

    let json = home.run(&["status", "--line", "--json"]);
    assert!(!json.status.success());
}

#[test]
fn awkward_rules_still_read_like_sentences() {
    let home = Home::new();
    let rules = r#"{"permissions":{"allow":["Bash(2>&1 ls)","Bash(git status)","Bash(ls:*)","Bash(nohup:*)","Read(//tmp/**)","Read(/tmp)","Edit(src/**)"]}}"#;
    fs::write(home.root.join(".claude/settings.json"), rules).unwrap();
    let text = home.ok(&[]);
    // Only the risky commands carry the mark.
    assert!(
        text.contains("! Run certain commands: nohup, and others"),
        "{text}"
    );
    assert!(text.contains("- Run certain commands: git, ls"), "{text}");
    assert_eq!(text.matches("Read files in /tmp\n").count(), 1, "{text}");
    assert!(text.contains("Change files in src\n"), "{text}");
}

#[test]
fn unreadable_settings_are_never_described_as_safe() {
    let home = Home::new();
    fs::write(home.root.join(".claude/settings.json"), "{\"permissions\":").unwrap();
    let output = home.run(&[]);
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("! allowctl can't read"), "{text}");
    assert!(!text.contains("Nothing is pre-approved"), "{text}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("nothing was changed"));
}

#[test]
fn antigravity_alone_is_not_mistaken_for_gemini_cli() {
    let home = Home::new();
    fs::create_dir_all(home.root.join(".gemini/antigravity")).unwrap();
    assert!(!home.ok(&[]).contains("Gemini CLI"));
    home.ok(&["readonly", "--yes"]);
    assert!(!home.root.join(".gemini/settings.json").exists());
    // The words people try first also work.
    home.ok(&["undo", "--yes"]);
    home.ok(&["read-only", "--dry-run"]);
}

#[test]
fn readonly_needs_no_flags_and_restore_undoes_it() {
    let home = Home::new().with_codex("sandbox_mode = \"danger-full-access\"\n");
    let plan = home.ok(&["readonly", "--dry-run"]);
    assert!(plan.contains("Claude Code:") && plan.contains("OpenAI Codex:"));
    assert!(plan.contains("This edits 2 settings files"), "{plan}");
    assert_eq!(home.settings(), OPEN);

    // Still never without a yes.
    assert_eq!(home.run(&["readonly"]).status.code(), Some(2));
    assert_eq!(home.settings(), OPEN);

    let done = home.ok(&["readonly", "--yes"]);
    assert!(
        done.contains("PASS") && done.contains("Start a new chat"),
        "{done}"
    );
    assert!(home.ok(&[]).contains("nothing to change"));
    home.ok(&["restore", "--yes"]);
    assert_eq!(home.settings(), OPEN);
}

#[test]
fn allowctl_alone_never_offers_to_loosen_off() {
    let home = Home::new();
    fs::create_dir_all(home.root.join(".gemini")).unwrap();
    home.ok(&["off", "--yes"]);
    let text = home.ok(&[]);
    assert!(text.contains("already restricted"), "{text}");
    assert!(!text.contains("allowctl readonly"), "{text}");
}

#[test]
fn setup_connects_both_agents_once_and_keeps_other_settings() {
    let config = "# mine\nmodel = \"x\"\n\n[mcp_servers.docs]\ncommand = \"d\"\n";
    let home = Home::new().with_codex(config).with_claude_cli();
    assert_eq!(home.run(&["setup"]).status.code(), Some(2));
    assert_eq!(fs::read_to_string(home.codex()).unwrap(), config);

    let text = home.ok(&["setup", "--yes"]);
    assert_eq!(text.matches(": connected").count(), 2, "{text}");
    let after = fs::read_to_string(home.codex()).unwrap();
    assert!(after.starts_with(config), "{after}");
    assert!(after.contains("[mcp_servers.allowctl.tools.restrict]\napproval_mode = \"prompt\""));

    let again: Value = serde_json::from_str(&home.ok(&["setup", "--yes", "--json"])).unwrap();
    for agent in again["agents"].as_array().unwrap() {
        assert_eq!(agent["status"], "already_connected");
    }
    assert_eq!(fs::read_to_string(home.codex()).unwrap(), after);

    // An entry left by an older install is replaced.
    let stale = json!({ "mcpServers": { "allowctl": { "command": "/old", "args": ["serve"] } } });
    fs::write(home.root.join(".claude.json"), stale.to_string()).unwrap();
    home.ok(&["setup", "--agent", "claude", "--yes"]);
    let log = fs::read_to_string(home.root.join("claude.log")).unwrap();
    assert!(log.contains("mcp remove allowctl --scope user"), "{log}");
    let now = fs::read_to_string(home.root.join(".claude.json")).unwrap();
    assert!(!now.contains("/old"), "{now}");
}

#[test]
fn setup_refuses_while_restricted_so_restore_still_works() {
    let config = "model = \"x\"\n";
    let home = Home::new().with_codex(config).with_claude_cli();
    home.ok(&["readonly", "--yes"]);
    let output = home.run(&["setup", "--yes"]);
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.matches("Run `allowctl undo` first").count(), 2);
    assert!(!home.root.join("claude.log").exists());
    home.ok(&["restore", "--yes"]);
    assert_eq!(fs::read_to_string(home.codex()).unwrap(), config);
}

#[test]
fn setup_keeps_the_old_entry_when_the_new_one_cannot_be_added() {
    let home = Home::new();
    let script = r#"#!/bin/sh
case "$2" in
  add) echo 'disk full' >&2; exit 1 ;;
  remove) echo '{}' > "$HOME/.claude.json" ;;
  add-json) printf '{"mcpServers":{"allowctl":%s}}' "$6" > "$HOME/.claude.json" ;;
esac
"#;
    let path = home.root.join("bin/claude");
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let old = json!({ "mcpServers": { "allowctl": { "command": "/old", "args": ["serve"], "env": { "A": "b" } } } });
    fs::write(home.root.join(".claude.json"), old.to_string()).unwrap();

    let output = home.run(&["setup", "--yes"]);
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("disk full") && text.contains("entry was kept"),
        "{text}"
    );
    let now = fs::read_to_string(home.root.join(".claude.json")).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&now).unwrap(), old);
}

#[test]
fn servers_in_a_custom_claude_folder_are_found() {
    let home = Home::new();
    let custom = home.root.join("custom");
    fs::create_dir_all(&custom).unwrap();
    let servers = r#"{"mcpServers":{"hidden":{"command":"x"}}}"#;
    fs::write(custom.join(".claude.json"), servers).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_allowctl"))
        .env_clear()
        .env("HOME", &home.root)
        .env("CLAUDE_CONFIG_DIR", &custom)
        .current_dir(home.root.join("project"))
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Connected tools (MCP): hidden"), "{text}");
}

#[test]
fn setup_reports_each_agent_when_one_cannot_be_connected() {
    // No `claude` command, but Codex is still connected.
    let home = Home::new().with_codex("");
    let output = home.run(&["setup", "--yes"]);
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Claude Code: not connected"), "{text}");
    assert!(text.contains("OpenAI Codex: connected"), "{text}");
}
