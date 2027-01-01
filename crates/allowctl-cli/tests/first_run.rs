//! What someone sees before they have read any documentation.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

#[cfg(unix)]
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
        // macOS names its temporary folder through a symbolic link. Windows would
        // answer with a `\\?\` path, which nobody writes in a settings file.
        let root = if cfg!(windows) {
            temp.path().to_path_buf()
        } else {
            temp.path().canonicalize().unwrap()
        };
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

    #[cfg(unix)]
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
            .env("USERPROFILE", &self.root)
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
        "allowctl readonly",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in {text}");
    }
    // What it asks about is no problem, so only `scan` lists it.
    assert!(!text.contains("asks you first"), "{text}");
    let scan = home.ok(&["scan"]);
    assert!(scan.contains("It asks you first:\n\n  - Run rm"), "{scan}");
    // Narrower rules are covered by the broad ones.
    assert!(!text.contains("npm") && !text.contains("src/**"), "{text}");
    assert_eq!(home.settings(), OPEN);
}

#[test]
fn a_connected_mcp_server_is_not_called_pre_approved() {
    let home = Home::new().with_codex("[mcp_servers.docs]\ncommand = \"x\"\n");
    let text = home.ok(&["scan", "--agent", "codex"]);
    assert!(
        text.contains("OpenAI Codex: nothing is pre-approved"),
        "{text}"
    );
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

/// The second line of `status --line --card`.
fn card(home: &Home) -> serde_json::Value {
    let text = home.ok(&["status", "--line", "--card"]);
    assert_eq!(text.lines().count(), 2, "{text}");
    serde_json::from_str(text.lines().last().unwrap()).unwrap()
}

fn fact(card: &serde_json::Value, agent: &str, label: &str) -> String {
    let agents = card["agents"].as_array().unwrap();
    let agent = agents.iter().find(|a| a["name"] == agent).unwrap();
    let facts = agent["facts"].as_array().unwrap();
    let found = facts.iter().find(|fact| fact["label"] == label);
    found.map_or(String::new(), |fact| fact["text"].as_str().unwrap().into())
}

/// Each problem as `level: text (detail) > fix`.
fn problems(card: &serde_json::Value) -> Vec<String> {
    let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_string();
    card["problems"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            format!(
                "{}: {} ({}) > {}",
                text(&p["level"]),
                text(&p["text"]),
                text(&p["detail"]),
                text(&p["fix"])
            )
        })
        .collect()
}

#[test]
fn status_card_gives_each_problem_a_fix() {
    let home = Home::new();
    let real = home.root.join("project");
    let home = home.with_codex(&format!(
        "[mcp_servers.docs]\ncommand = \"x\"\n[projects.\"{0}\"]\ntrust_level = \"trusted\"\n[projects.\"{0}/gone\"]\ntrust_level = \"trusted\"\n[projects.\"/Volumes/unplugged/x\"]\ntrust_level = \"trusted\"\n",
        real.display().to_string().replace('\\', "\\\\")
    ));
    let rules = r#"{"permissions":{"allow":["Bash(ls:*)","Bash(find /secret/place:*)","Bash(nohup x)","WebFetch(domain:*)"]}}"#;
    fs::write(home.root.join(".claude/settings.json"), rules).unwrap();
    fs::create_dir_all(home.root.join(".cursor")).unwrap();
    let card = card(&home);
    assert_eq!(card["card"], "access");
    assert_eq!(card["unchecked"][0], "Cursor");
    // What matters now comes before what can wait. A folder on a disk that may
    // be unplugged isn't gone. Websites and commands that only read are facts.
    assert_eq!(
        problems(&card),
        [
            "review: Claude can run 2 risky commands without asking (find and nohup) > type /permissions in Claude Code",
            "tidy: Codex still trusts a folder that is gone () > run allowctl tidy",
        ]
    );
    assert_eq!(fact(&card, "Claude", "Commands"), "ls, find and nohup");
    assert_eq!(fact(&card, "Claude", "Web"), "any website");
    assert_eq!(fact(&card, "Claude", "Files"), "asks first");
    assert_eq!(fact(&card, "Codex", "Trusts"), "2 folders");
    assert_eq!(fact(&card, "Codex", "Tools"), "docs");
    // Nothing set, so nothing said.
    assert_eq!(fact(&card, "Codex", "Sandbox"), "");

    // Names of commands, but never the rest of one, or a path.
    let text = card.to_string();
    for hidden in ["/secret", "/gone", "unplugged"] {
        assert!(!text.contains(hidden), "{text}");
    }
    assert!(!home.root.join(".allowctl/scans").exists());
    assert!(!home.run(&["status", "--card"]).status.success());
}

#[test]
fn status_card_says_one_problem_once() {
    let home = Home::new().with_codex("sandbox_mode = \"workspace-write\"\n");
    let settings = |text: &str| fs::write(home.root.join(".claude/settings.json"), text).unwrap();
    for (text, expected) in [
        ("{}", ""),
        (r#"{"permissions":{"allow":["Bash(ls:*)"],"deny":["Edit","Write"]}}"#, ""),
        ("{not json", "high: Claude has settings allowctl can't make sense of (So it can't tell what this agent may do) > run allowctl to see which file"),
        // Any command covers the rest.
        (r#"{"permissions":{"allow":["Bash","Edit","Bash(rm:*)"]}}"#, "high: Claude can run any command without asking () > type /permissions in Claude Code"),
        (r#"{"permissions":{"defaultMode":"bypassPermissions","allow":["Edit"]}}"#, "high: Claude can do anything without asking () > set defaultMode to default in Claude's settings.json"),
        (r#"{"permissions":{"defaultMode":"acceptEdits"}}"#, "review: Claude can change files without asking () > set defaultMode to default in Claude's settings.json"),
        (r#"{"permissions":{"allow":["Edit"]}}"#, "review: Claude can change files without asking () > type /permissions in Claude Code"),
    ] {
        settings(text);
        let card = card(&home);
        // Codex in its sandbox is as it should be.
        assert_eq!(problems(&card).join("; "), expected, "{text}");
        // Never "asks first" of an agent that may not.
        if text.contains("bypass") || text.contains("not json") {
            assert!(!card.to_string().contains("asks first"), "{card}");
        }
    }

    settings("{}");
    fs::write(
        home.codex(),
        "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n",
    )
    .unwrap();
    assert_eq!(
        problems(&card(&home)),
        [
            "high: Codex runs with no sandbox (Its commands can change anything on this computer) > set sandbox_mode to workspace-write in Codex's config.toml",
            "high: Codex runs commands without asking first () > set approval_policy to on-request in Codex's config.toml",
        ]
    );
}

#[test]
fn status_card_never_calls_skipped_settings_fine() {
    let home = Home::new();
    let line = |home: &Home| {
        let out = home.run(&["status", "--line"]);
        String::from_utf8(out.stdout).unwrap()
    };
    // allowctl skips each of these, so it can't say what they allow.
    for text in [
        r#"{"permissions":{"allow":"Bash"}}"#,
        r#"{"permissions":["Bash"]}"#,
        r#"["Bash"]"#,
    ] {
        fs::write(home.root.join(".claude/settings.json"), text).unwrap();
        let card = card(&home);
        assert_eq!(card["problems"][0]["id"], "unreadable", "{text}");
        assert!(!card.to_string().contains("asks first"), "{card}");
        assert!(line(&home).starts_with("Claude: unreadable"), "{text}");
    }

    // A profile of the user's own overrides the sandbox setting next to it.
    fs::write(home.root.join(".claude/settings.json"), "{}").unwrap();
    let profile = "default_permissions = \"wide\"\nsandbox_mode = \"read-only\"\n[permissions.wide.filesystem]\n\"/\" = \"write\"\n";
    let home = home.with_codex(profile);
    let wide = card(&home);
    assert_eq!(wide["problems"][0]["id"], "unreadable");
    assert_eq!(fact(&wide, "Codex", "Sandbox"), "");
    // One of Codex's own says what it is.
    for (name, id, sandbox) in [
        (":read-only", "", "can't change files"),
        (":workspace", "", "can change files in the project"),
        (":danger-full-access", "no-sandbox", "none"),
    ] {
        fs::write(home.codex(), format!("default_permissions = \"{name}\"\n")).unwrap();
        let card = card(&home);
        assert_eq!(
            card["problems"][0]["id"].as_str().unwrap_or(""),
            id,
            "{name}"
        );
        assert_eq!(fact(&card, "Codex", "Sandbox"), sandbox);
    }
}

#[test]
fn status_card_takes_an_unlisted_gemini_folder_as_normal() {
    let home = Home::new();
    fs::write(home.root.join(".claude/settings.json"), "{}").unwrap();
    let gemini = home.root.join(".gemini");
    fs::create_dir_all(&gemini).unwrap();
    let on = r#"{"security":{"folderTrust":{"enabled":true}}}"#;
    fs::write(gemini.join("settings.json"), on).unwrap();
    let trust = |text: &str| fs::write(gemini.join("trustedFolders.json"), text).unwrap();
    // A folder the user hasn't listed is one Gemini doesn't trust: nothing to fix.
    trust(r#"{"/somewhere/else":"TRUST_FOLDER"}"#);
    let listed = card(&home);
    assert!(problems(&listed).is_empty(), "{listed}");
    assert_eq!(fact(&listed, "Gemini", "Files"), "asks first");
    // A list allowctl can't read still counts.
    trust("{not json");
    assert_eq!(card(&home)["problems"][0]["id"], "unreadable");
}

#[test]
fn status_card_says_when_hooks_run() {
    let home = Home::new();
    let hooks = r#"{"hooks":{"PreToolUse":[{"matcher":"","hooks":[{"type":"command","command":"/secret/x"}]}]}}"#;
    fs::write(home.root.join(".claude/settings.json"), hooks).unwrap();
    let card = card(&home);
    assert_eq!(
        fact(&card, "Claude", "Hooks"),
        "run their own commands, which allowctl doesn't check"
    );
    assert!(!card.to_string().contains("/secret"));
}

#[test]
fn hooks_are_counted_one_by_one_and_never_missed() {
    let home = Home::new().with_codex("");
    let details = |home: &Home| {
        let out = home.run(&["scan", "--details"]);
        String::from_utf8(out.stdout).unwrap()
    };
    for (hooks, count) in [
        (
            r#"{"Stop":[{"matcher":"*","hooks":[{"type":"command","command":"a"}]}]}"#,
            1,
        ),
        (
            r#"{"Stop":[{"hooks":[{"type":"command","command":"a"},{"type":"prompt","prompt":"b"}]}],"Start":[{"hooks":[{"command":"c"}]}]}"#,
            3,
        ),
        // Not a shape allowctl knows, but something is there.
        (r#"{"Stop":["a"]}"#, 1),
    ] {
        fs::write(
            home.root.join(".claude/settings.json"),
            format!("{{\"hooks\":{hooks}}}"),
        )
        .unwrap();
        let text = details(&home);
        assert!(
            text.contains(&format!("{count} configured hook command(s)")),
            "{hooks}: {text}"
        );
    }
    fs::write(
        home.root.join(".claude/settings.json"),
        r#"{"hooks":{"Stop":[]}}"#,
    )
    .unwrap();
    assert!(!details(&home).contains("configured hook command"));

    let toml = "[[hooks.Stop]]\nmatcher = \"*\"\n[[hooks.Stop.hooks]]\ntype = \"command\"\ncommand = \"a\"\n";
    fs::write(home.codex(), toml).unwrap();
    let text = details(&home);
    assert!(
        text.contains("1 configured Codex hook command(s)"),
        "{text}"
    );
}

#[test]
fn status_card_names_the_access_and_a_fix_that_fits() {
    let home = Home::new();
    let settings = |text: &str| fs::write(home.root.join(".claude/settings.json"), text).unwrap();
    settings(r#"{"permissions":{"allow":["Read"]}}"#);
    let read = card(&home);
    assert_eq!(
        problems(&read),
        ["review: Claude can read any file without asking (Some may hold passwords or keys) > type /permissions in Claude Code"]
    );
    assert_eq!(fact(&read, "Claude", "Commands"), "asks first");
    settings(r#"{"permissions":{"defaultMode":"turbo"}}"#);
    assert_eq!(
        problems(&card(&home)),
        ["review: Claude uses a permission mode allowctl doesn't know () > set defaultMode to default in Claude's settings.json"]
    );
    settings("{}");

    // OpenCode allows what no rule mentions: with no rule, there is none to change.
    let file = home.root.join(".config/opencode/opencode.json");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    for (text, expected) in [
        ("{}", r#"high: OpenCode can run any command without asking () > add "permission": "ask" to OpenCode's opencode.json"#),
        (r#"{"permission":{"bash":"allow"}}"#, "high: OpenCode can run any command without asking () > change allow to ask in OpenCode's opencode.json"),
        // The fix it names works.
        (r#"{"permission":"ask"}"#, ""),
    ] {
        fs::write(&file, text).unwrap();
        assert_eq!(problems(&card(&home)).join("; "), expected, "{text}");
    }
}

#[test]
fn status_card_rates_codex_by_its_sandbox() {
    let home = Home::new().with_codex("");
    for (sandbox, level) in [
        ("sandbox_mode = \"read-only\"", None),
        ("sandbox_mode = \"workspace-write\"", Some("review")),
        ("", Some("review")),
        ("sandbox_mode = \"danger-full-access\"", Some("high")),
    ] {
        fs::write(
            home.codex(),
            format!("approval_policy = \"never\"\n{sandbox}\n"),
        )
        .unwrap();
        let card = card(&home);
        let problems = card["problems"].as_array().unwrap();
        let found = problems.iter().find(|p| p["id"] == "no-prompts");
        assert_eq!(found.and_then(|p| p["level"].as_str()), level, "{sandbox}");
    }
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
    let text = home.ok(&["scan"]);
    // Only the risky commands carry the mark.
    for line in [
        "! Run a command allowctl can't name\n",
        "! Keep running after the chat ends (nohup)\n",
    ] {
        assert!(text.contains(line), "missing {line} in {text}");
    }
    assert!(text.contains("- Run git status, ls\n"), "{text}");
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
    assert!(!text.contains("pre-approved"), "{text}");
    assert!(!text.contains("Nothing risky found"), "{text}");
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
        done.contains("Claude Code is read-only") && done.contains("Start a new chat"),
        "{done}"
    );
    // The lock shows, and nothing is offered on top of it.
    let locked = home.ok(&[]);
    assert!(
        locked.contains("Claude Code is read-only: it can look, but not touch.")
            && locked.contains("OpenAI Codex is read-only")
            && locked.contains("To undo: allowctl undo")
            && !locked.contains("allowctl readonly"),
        "{locked}"
    );
    home.ok(&["restore", "--yes"]);
    assert_eq!(home.settings(), OPEN);
}

/// Somebody with nothing to fix is not asked to fix it.
#[test]
fn a_safe_setup_is_left_alone() {
    let home = Home::new();
    let settings = home.root.join(".claude/settings.json");
    for safe in ["{}", r#"{"permissions":{"allow":["Bash(ls:*)"]}}"#] {
        fs::write(&settings, safe).unwrap();
        let text = home.ok(&[]);
        assert!(text.contains("Nothing risky found"), "{safe}: {text}");
    }
    for risky in [
        r#"{"permissions":{"allow":["Bash(rm:*)","Bash(ls:*)"]}}"#,
        r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
        r#"{"permissions":{"defaultMode":"somethingNew"}}"#,
    ] {
        fs::write(&settings, risky).unwrap();
        let text = home.ok(&[]);
        assert!(!text.contains("Nothing risky found"), "{risky}: {text}");
    }
    fs::write(
        &settings,
        r#"{"permissions":{"allow":["Bash(rm:*)","Bash(git push:*)","Bash(git status)","Bash(ls:*)"]}}"#,
    )
    .unwrap();
    let text = home.ok(&[]);
    assert!(
        text.contains("  ! Delete files (rm)\n  ! Publish your code (git push)\n    and 2 lower-risk things\n"),
        "{text}"
    );
}

/// Each of these starts with a command that, alone, would be harmless.
#[test]
fn a_risky_permission_never_gets_the_all_clear() {
    let home = Home::new();
    let settings = home.root.join(".claude/settings.json");
    for rule in [
        "cat ~/.ssh/id_rsa",
        "echo x > ~/.zshrc",
        "git status && git push:*",
        "npm test && rm x",
        "npm run test; rm x",
        "lsyncd:*",
        "gh pr merge:*",
        "yarn deploy",
        "npm run build:prod && rm x",
        "git diff --output=x",
        "rg --pre ./x.sh foo",
        "npm run deploy:*",
        "npm run release:prod",
    ] {
        let rules = format!(r#"{{"permissions":{{"allow":["Bash({rule})"]}}}}"#);
        fs::write(&settings, rules).unwrap();
        let text = home.ok(&[]);
        assert!(!text.contains("Nothing risky found"), "{rule}: {text}");
        assert!(text.contains("  ! "), "{rule}: {text}");
        // So "Ask me first" covers it.
        assert!(text.contains("must ask you about first"), "{rule}: {text}");
    }
    fs::write(&settings, r#"{"permissions":{"allow":["Read(~/**)"]}}"#).unwrap();
    let text = home.ok(&[]);
    assert!(text.contains("  ! Read files in ~\n"), "{text}");
    assert!(!text.contains("Nothing risky found"), "{text}");
    for rule in [
        "npm test",
        "npm run test:*",
        "npm run build:prod",
        "yarn lint",
        "git log | head -5",
        "date",
        "gh pr list",
        "kubectl get:*",
        "brew list",
    ] {
        let rules = format!(r#"{{"permissions":{{"allow":["Bash({rule})"]}}}}"#);
        fs::write(&settings, rules).unwrap();
        let text = home.ok(&[]);
        assert!(text.contains("Nothing risky found"), "{rule}: {text}");
    }
}

/// The risky ones come in two kinds, and "Ask me first" is for the first.
#[test]
fn what_is_worth_knowing_is_kept_apart_from_what_needs_asking() {
    let home = Home::new();
    let settings = home.root.join(".claude/settings.json");
    fs::write(
        &settings,
        r#"{"permissions":{"allow":["Bash(mkdir:*)","Bash(rm:*)","Bash(git add:*)","Bash(cat:*)","Bash(cargo test:*)","Bash(ls:*)","WebSearch"]}}"#,
    )
    .unwrap();
    let text = home.ok(&[]);
    assert!(
        text.contains(
            "  ! Delete files (rm)\n  Worth knowing: search the web, cat, cargo test, git add, mkdir\n  and 1 lower-risk thing\n"
        ),
        "{text}"
    );
    assert_eq!(text.matches("  ! ").count(), 1, "{text}");
    let scan = home.ok(&["scan"]);
    for line in [
        "  ! Delete files (rm)\n",
        "  * Read any file (cat)\n",
        "  * Create files and folders (mkdir)\n",
        "  - Run ls\n",
        "* is worth knowing, and usually fine.\n",
    ] {
        assert!(scan.contains(line), "missing {line} in {scan}");
    }

    // With nothing to ask about, it doesn't ask. It doesn't say all is clear either.
    for rule in ["cat:*", "cargo build:*", "git commit:*", "grep:*"] {
        let rules = format!(r#"{{"permissions":{{"allow":["Bash({rule})"]}}}}"#);
        fs::write(&settings, rules).unwrap();
        let text = home.ok(&[]);
        assert!(text.contains("  Worth knowing: "), "{rule}: {text}");
        assert!(text.contains("Nothing here is urgent."), "{rule}: {text}");
        assert!(!text.contains("Nothing risky found"), "{rule}: {text}");
        assert!(!text.contains("  ! "), "{rule}: {text}");
    }
    // A command that is dangerous as written is never only worth knowing.
    fs::write(
        &settings,
        r#"{"permissions":{"allow":["Bash(chmod 777 x)"]}}"#,
    )
    .unwrap();
    assert!(home.ok(&[]).contains("  ! Change who can use your files"));
}

impl Home {
    fn allow(&self, rules: &[&str]) {
        let settings = serde_json::json!({ "permissions": { "allow": rules } });
        fs::write(
            self.root.join(".claude/settings.json"),
            settings.to_string(),
        )
        .unwrap();
    }

    /// Has Claude Code ask about each of its rules, as "Ask me first" does.
    fn ask_about_all(&self) -> String {
        let scan: serde_json::Value = serde_json::from_str(&self.ok(&["scan", "--json"])).unwrap();
        let mut args = vec!["revoke", "--ask", "--yes"];
        for rule in scan["agents"][0]["permissions"].as_array().unwrap() {
            args.extend(["--grant", rule["id"].as_str().unwrap()]);
        }
        self.ok(&args)
    }
}

#[test]
fn someone_who_chose_ask_first_is_told_so_and_sold_nothing() {
    let home = Home::new();
    home.allow(&["Bash(rm:*)", "Bash(git push:*)", "Edit"]);
    let done = home.ask_about_all();
    assert!(
        done.contains("Claude Code will ask you first about ") && done.contains("changing files."),
        "{done}"
    );
    let text = home.ok(&[]);
    for name in ["rm", "git push", "changing files"] {
        let line = text
            .lines()
            .find(|line| line.starts_with("Claude Code now asks you first about "))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(line.contains(name), "{text}");
    }
    assert!(
        text.contains("so you're done. To undo: allowctl undo"),
        "{text}"
    );
    assert!(!text.contains("readonly"), "{text}");

    home.ok(&["undo", "--yes"]);
    assert!(!home.ok(&[]).contains("now asks you"));
}

/// It is only said while it is true.
#[test]
fn the_ending_is_not_claimed_when_something_else_answers() {
    let home = Home::new();
    let settings = home.root.join(".claude/settings.json");
    home.allow(&["Bash(git push:*)"]);
    home.ask_about_all();
    assert!(home.ok(&[]).contains("now asks you first about git push."));
    for later in [
        // A broader rule, the same rule again, and modes that answer for the person.
        r#"{"permissions":{"allow":["Bash(git:*)"]}}"#,
        r#"{"permissions":{"allow":["Bash(git push:*)"]}}"#,
        r#"{"permissions":{"allow":["Bash"]}}"#,
        r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
        r#"{"permissions":{"defaultMode":"auto"}}"#,
        r#"{"permissions":{"defaultMode":"acceptEdits"}}"#,
    ] {
        fs::write(&settings, later).unwrap();
        let text = home.ok(&[]);
        assert!(!text.contains("now asks you"), "{later}: {text}");
    }
}

#[test]
fn ask_first_is_offered_for_more_than_commands() {
    let home = Home::new();
    for rule in [
        "Edit",
        "Edit(~/.zshrc)",
        "WebFetch",
        "mcp__github__create_issue",
    ] {
        home.allow(&[rule]);
        let text = home.ok(&[]);
        assert!(text.contains("must ask you about first"), "{rule}: {text}");
    }
    // Claude Code never asks before it reads the project, so that isn't promised.
    home.allow(&["Read"]);
    let done = home.ask_about_all();
    assert!(
        done.contains("ask you first about reading files outside the project."),
        "{done}"
    );
}

#[test]
fn changing_the_project_is_only_worth_knowing() {
    let home = Home::new();
    for rule in [
        "Edit(src/**)",
        "Write(./docs/*.md)",
        "Edit(/src/**)",
        "Agent",
        "Bash(eslint:*)",
    ] {
        home.allow(&[rule]);
        let text = home.ok(&[]);
        assert!(text.contains("Worth knowing: "), "{rule}: {text}");
        assert!(!text.contains("  ! "), "{rule}: {text}");
    }
    for rule in [
        "Edit",
        "Edit(**)",
        "Edit(~/.zshrc)",
        "Edit(~/**)",
        "Edit(//etc/**)",
        "Edit(../**)",
        "Edit(src/../../x)",
        "Edit(.git/hooks/**)",
        "Edit(.github/workflows/**)",
        "Edit(.env)",
    ] {
        home.allow(&[rule]);
        let text = home.ok(&[]);
        assert!(text.contains("  ! "), "{rule}: {text}");
    }
}

const MANY: [&str; 12] = [
    "rm",
    "git push",
    "curl",
    "python3",
    "git reset",
    "npm install",
    "mv",
    "ssh",
    "psql",
    "terraform",
    "docker run",
    "sudo",
];

fn allow_many(home: &Home) {
    let rules: Vec<String> = MANY
        .iter()
        .map(|name| format!("\"Bash({name}:*)\""))
        .collect();
    let rules = format!(r#"{{"permissions":{{"allow":[{}]}}}}"#, rules.join(","));
    fs::write(home.root.join(".claude/settings.json"), rules).unwrap();
}

#[test]
fn the_first_screen_stops_at_five_warnings_and_says_so() {
    let home = Home::new();
    allow_many(&home);
    let text = home.ok(&[]);
    assert!(
        text.contains("  ! and 7 more. See them all: allowctl scan\n"),
        "{text}"
    );
    assert_eq!(text.matches("  ! ").count(), 6, "{text}");
    // The most serious are the ones that stay.
    for line in ["! Run as administrator (sudo)", "! Delete files (rm)"] {
        assert!(text.contains(line), "missing {line} in {text}");
    }
    let scan = home.ok(&["scan"]);
    assert_eq!(scan.matches("  ! ").count(), 12, "{scan}");
    assert!(!scan.contains(" more. See them all"), "{scan}");

    // Five is not cut.
    fs::write(
        home.root.join(".claude/settings.json"),
        r#"{"permissions":{"allow":["Bash(rm:*)","Bash(git push:*)","Bash(curl:*)","Bash(python3:*)","Bash(mv:*)"]}}"#,
    )
    .unwrap();
    let text = home.ok(&[]);
    assert_eq!(text.matches("  ! ").count(), 5, "{text}");
    assert!(!text.contains("See them all"), "{text}");
}

#[test]
fn every_change_is_shown_before_it_is_made() {
    let home = Home::new();
    allow_many(&home);
    let scan: serde_json::Value = serde_json::from_str(&home.ok(&["scan", "--json"])).unwrap();
    let ids: Vec<&str> = scan["agents"][0]["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["id"].as_str().unwrap())
        .collect();
    let mut args = vec!["revoke", "--ask", "--dry-run"];
    for id in &ids {
        args.extend(["--grant", id]);
    }
    let plan = home.ok(&args);
    for name in MANY {
        assert!(
            plan.contains(&format!("  - Run {name}, with any options\n")),
            "missing {name} in {plan}"
        );
    }
    assert!(!plan.contains("more"), "{plan}");

    let config: String = (0..15)
        .map(|n| {
            let path = home.root.join(format!("gone{n}"));
            format!(
                "[projects.'{}']\ntrust_level = \"trusted\"\n",
                path.display()
            )
        })
        .collect();
    let home = home.with_codex(&config);
    let plan = home.ok(&["tidy", "--dry-run"]);
    assert!(plan.contains("15 folders"), "{plan}");
    for n in 0..15 {
        assert!(
            plan.contains(&format!("gone{n}\n")),
            "missing gone{n} in {plan}"
        );
    }
}

/// A warning with no reason is only noise.
#[test]
fn every_risky_command_says_why() {
    let home = Home::new();
    fs::write(
        home.root.join(".claude/settings.json"),
        r#"{"permissions":{"allow":["Bash(cat ~/.ssh/id_rsa)","Bash(git reset --hard:*)","Bash(terraform destroy:*)","Bash(cargo build:*)","Bash(git status && git push)","Bash(frobnicate:*)"]}}"#,
    )
    .unwrap();
    let text = home.ok(&[]);
    for line in [
        "! Read your passwords and keys (cat …)\n",
        "! Throw away your changes (git reset …)\n",
        "! Change your live services (terraform …)\n",
        "  Worth knowing: cargo build\n",
        "! Publish your code (git status …)\n",
        "! Run commands allowctl doesn't know (frobnicate)\n",
    ] {
        assert!(text.contains(line), "missing {line} in {text}");
    }
    // The reason gives away nothing the rule keeps private.
    assert!(!text.contains("id_rsa") && !text.contains(".ssh"), "{text}");
}

/// `Bash(2)` allows nothing real, so it is clutter, not a command.
#[test]
fn a_leftover_rule_is_named_as_one() {
    let home = Home::new();
    let settings = home.root.join(".claude/settings.json");
    fs::write(
        &settings,
        r#"{"permissions":{"allow":["Bash(2)","Bash(nohup:*)","Bash(2 && rm x)"]}}"#,
    )
    .unwrap();
    for args in [&[][..], &["scan"]] {
        let text = home.ok(args);
        assert!(
            text.contains(
                "  Note: 2 is a leftover rule, not a real command. To clean up: allowctl revoke\n"
            ),
            "{text}"
        );
        assert!(!text.contains("Run 2, "), "{text}");
        // One that goes on to do something is still a command.
        assert!(text.contains("! Delete files (2 …)"), "{text}");
    }

    // Alone, it is no risk.
    fs::write(&settings, r#"{"permissions":{"allow":["Bash(2)"]}}"#).unwrap();
    let text = home.ok(&[]);
    assert!(text.contains("Nothing risky found"), "{text}");
    assert!(text.contains("2 is a leftover rule"), "{text}");
}

#[test]
fn help_opens_with_the_commands_that_matter() {
    let home = Home::new();
    let help = home.ok(&["--help"]);
    let listed = help.split("Commands:").nth(1).unwrap();
    let listed = listed.split("Options:").next().unwrap();
    let names: Vec<&str> = listed
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert_eq!(names, ["undo", "help"], "{help}");
    // The others are named once, and each still explains itself.
    let more = help.split("More commands: ").nth(1).unwrap();
    let more = more.split('.').next().unwrap();
    assert_eq!(more.split(", ").count(), 8, "{help}");
    for name in more.split(", ") {
        assert!(home.ok(&["help", name]).contains("Usage:"), "{name}");
    }
}

#[test]
fn folders_that_are_gone_are_pointed_out_on_the_first_screen() {
    let trust = |home: &Home, names: &[&str]| {
        let config: String = names
            .iter()
            .map(|name| {
                let path = home.root.join(name);
                format!(
                    "[projects.'{}']\ntrust_level = \"trusted\"\n",
                    path.display()
                )
            })
            .collect();
        fs::write(home.codex(), config).unwrap();
        home.ok(&[])
    };
    let home = Home::new().with_codex("");
    let text = trust(&home, &["project"]);
    assert!(!text.contains("allowctl tidy"), "{text}");
    let text = trust(&home, &["project", "gone"]);
    assert!(
        text.contains(
            "  Note: Codex trusts 1 folder that no longer exists. To clean up: allowctl tidy\n"
        ),
        "{text}"
    );
    let text = trust(&home, &["gone", "lost"]);
    assert!(
        text.contains("Codex trusts 2 folders that no longer exist."),
        "{text}"
    );
    home.ok(&["tidy", "--yes"]);
    assert!(!home.ok(&[]).contains("allowctl tidy"));
}

#[test]
fn taking_a_leftover_rule_away_says_so() {
    let home = Home::new();
    let settings = home.root.join(".claude/settings.json");
    let rules = r#"{"permissions":{"allow":["Bash(2)","Bash(nohup:*)"]}}"#;
    fs::write(&settings, rules).unwrap();
    let scan: serde_json::Value = serde_json::from_str(&home.ok(&["scan", "--json"])).unwrap();
    let claude = &scan["agents"][0];
    let ids: Vec<&str> = claude["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 2, "{claude}");
    let mut args = vec!["revoke", "--ask", "--yes"];
    for id in &ids {
        args.extend(["--grant", id]);
    }
    let text = home.ok(&args);
    assert!(
        text.contains("This also cleans up: 2 is a leftover rule, not a real command."),
        "{text}"
    );
    assert!(
        text.contains("Claude Code will ask you before nohup. The leftover rule is gone."),
        "{text}"
    );
    assert!(!home.settings().contains("Bash"), "{}", home.settings());
}

#[test]
fn allowctl_alone_never_offers_to_loosen_off() {
    let home = Home::new();
    fs::create_dir_all(home.root.join(".gemini")).unwrap();
    home.ok(&["off", "--yes"]);
    let text = home.ok(&[]);
    assert!(text.contains("Claude Code is locked down"), "{text}");
    assert!(!text.contains("allowctl readonly"), "{text}");
}

// The stand-in `claude` is a shell script.
#[cfg(unix)]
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

// The stand-in `claude` is a shell script.
#[cfg(unix)]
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

// The stand-in `claude` is a shell script.
#[cfg(unix)]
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
        .env("USERPROFILE", &home.root)
        .env("CLAUDE_CONFIG_DIR", &custom)
        .arg("scan")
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
