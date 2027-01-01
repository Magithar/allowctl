use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use serde_json::Value;
use tempfile::TempDir;

/// A path as it is written inside quotes in JSON and TOML.
fn escaped(path: &Path) -> String {
    path.display().to_string().replace('\\', "\\\\")
}

struct Fixture {
    _temp: TempDir,
    home: PathBuf,
    project: PathBuf,
    state: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = TempDir::new().expect("tempdir");
        let home = temp.path().join("home");
        let project = temp.path().join("project");
        let state = temp.path().join("state");
        fs::create_dir_all(home.join(".claude")).expect("claude dir");
        fs::create_dir_all(home.join(".codex")).expect("codex dir");
        fs::create_dir_all(&project).expect("project dir");
        Self {
            _temp: temp,
            home,
            project,
            state,
        }
    }

    fn claude_settings(&self) -> PathBuf {
        self.home.join(".claude").join("settings.json")
    }

    fn codex_config(&self) -> PathBuf {
        self.home.join(".codex").join("config.toml")
    }

    fn gemini_settings(&self) -> PathBuf {
        self.home.join(".gemini").join("settings.json")
    }

    fn gemini_policy(&self) -> PathBuf {
        self.home.join(".gemini").join("allowctl-policy.toml")
    }

    fn gemini_trusted_folders(&self) -> PathBuf {
        self.home.join(".gemini").join("trustedFolders.json")
    }

    fn write_claude(&self, contents: &str) {
        fs::write(self.claude_settings(), contents).expect("write claude settings");
    }

    fn write_codex(&self, contents: &str) {
        fs::write(self.codex_config(), contents).expect("write codex config");
    }

    fn write_gemini(&self, contents: &str) {
        fs::create_dir_all(self.home.join(".gemini")).expect("gemini dir");
        fs::write(self.gemini_settings(), contents).expect("write gemini settings");
    }

    fn write_project_mcp(&self, contents: &str) {
        fs::write(self.project.join(".mcp.json"), contents).expect("write .mcp.json");
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in(&self.project, args)
    }

    fn run_in(&self, dir: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_allowctl"))
            .args(args)
            .current_dir(dir)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("CLAUDE_CONFIG_DIR", self.home.join(".claude"))
            .env("CODEX_HOME", self.home.join(".codex"))
            .env("CLAUDE_JSON_PATH", self.home.join(".claude.json"))
            .env("GEMINI_CLI_HOME", &self.home)
            .env("ALLOWCTL_HOME", &self.state)
            // Keep the developer's own agent locations out of the fixture.
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("CURSOR_CONFIG_DIR")
            .env_remove("COPILOT_HOME")
            .env_remove("GROK_HOME")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run allowctl")
    }

    fn run_ok(&self, args: &[&str]) -> Output {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "command {args:?} failed with {:?}\nstdout:\n{}\nstderr:\n{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn json(&self, args: &[&str]) -> Value {
        let output = self.run_ok(args);
        serde_json::from_slice(&output.stdout).expect("json output")
    }

    fn snapshots(&self) -> Vec<PathBuf> {
        let dir = self.state.join("snapshots");
        match fs::read_dir(dir) {
            Ok(entries) => entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .collect(),
            Err(_) => Vec::new(),
        }
    }
}

const CLAUDE_DEMO: &str = r#"{
  "model": "sonnet",
  "permissions": {
    "allow": ["Bash(ls:*)", "Bash(npm install:*)", "WebFetch(domain:*)", "Write(src/**)"],
    "ask": ["Bash(git push:*)"],
    "deny": ["Read(~/.ssh/**)"],
    "defaultMode": "acceptEdits"
  },
  "enabledPlugins": {"demo@market": true}
}
"#;

fn codex_demo(project: &Path) -> String {
    format!(
        r#"model = "gpt-test"
approval_policy = "never"
sandbox_mode = "danger-full-access"

[sandbox_workspace_write]
network_access = true
writable_roots = ["/tmp"]

[projects."{}"]
trust_level = "trusted"

[mcp_servers.demo]
command = "demo-server"
env = {{ TOKEN = "super-secret-value" }}
"#,
        escaped(project)
    )
}

fn grant_id(scan: &Value, raw: &str) -> String {
    scan["agents"]
        .as_array()
        .expect("agents")
        .iter()
        .flat_map(|agent| agent["permissions"].as_array().expect("permissions"))
        .find(|rule| rule["display"] == raw && rule["effective"] == true)
        .and_then(|rule| rule["id"].as_str())
        .unwrap_or_else(|| panic!("grant {raw} not found"))
        .to_string()
}

/// Whether allowctl says a check passed: `verify` with a word, a change by
/// saying what it did, which it only does after checking.
fn says_passed(text: &str) -> bool {
    text.contains("PASS") || text.contains("Changed your mind? allowctl undo")
}

#[test]
fn scan_discovers_agents_without_mutating_or_leaking_secrets() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_codex(&codex_demo(&fixture.project));
    let claude_before = fs::read(fixture.claude_settings()).expect("claude bytes");
    let codex_before = fs::read(fixture.codex_config()).expect("codex bytes");

    let output = fixture.run_ok(&["scan", "--all", "--json"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("super-secret-value"));
    let scan: Value = serde_json::from_str(&stdout).expect("scan json");

    let agents = scan["agents"].as_array().expect("agents");
    let claude = agents
        .iter()
        .find(|agent| agent["agent"] == "claude_code")
        .expect("claude");
    let codex = agents
        .iter()
        .find(|agent| agent["agent"] == "codex")
        .expect("codex");
    assert_eq!(claude["installed"], true);
    assert_eq!(codex["installed"], true);
    assert!(claude["permissions"]
        .as_array()
        .expect("claude permissions")
        .iter()
        .any(|rule| rule["display"] == "Bash(ls:*)"));
    assert!(codex["permissions"]
        .as_array()
        .expect("codex permissions")
        .iter()
        .any(|rule| rule["tool"] == "mcp_server" && rule["display"] == "mcp_server(demo)"));

    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), claude_before);
    assert_eq!(fs::read(fixture.codex_config()).unwrap(), codex_before);
}

#[test]
fn dry_run_proposes_edits_without_touching_configuration() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_codex(&codex_demo(&fixture.project));
    let claude_before = fs::read(fixture.claude_settings()).unwrap();
    let codex_before = fs::read(fixture.codex_config()).unwrap();

    let output = fixture.run_ok(&["off", "--all", "--dry-run", "--details"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Dry run only"));
    assert!(stdout.contains("remove allow rule Bash(ls:*)"));
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), claude_before);
    assert_eq!(fs::read(fixture.codex_config()).unwrap(), codex_before);
    assert!(fixture.snapshots().is_empty());
    assert!(!fixture.state.join("applied").join("latest.json").exists());
}

#[test]
fn off_applies_snapshot_verify_and_restore_round_trip() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_codex(&codex_demo(&fixture.project));
    let claude_before = fs::read(fixture.claude_settings()).unwrap();
    let codex_before = fs::read(fixture.codex_config()).unwrap();

    let output = fixture.run_ok(&["off", "--all", "--yes", "--details"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    // The enabled plugin can act outside the permission arrays.
    assert!(stdout.contains("INCOMPLETE"));
    assert!(!says_passed(&stdout));

    let claude: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    assert_eq!(claude["model"], "sonnet");
    assert_eq!(claude["enabledPlugins"]["demo@market"], true);
    assert_eq!(claude["permissions"]["defaultMode"], "default");
    assert_eq!(
        claude["permissions"]["disableBypassPermissionsMode"],
        "disable"
    );
    let allow = claude["permissions"]["allow"].as_array().unwrap();
    assert!(!allow.iter().any(|rule| rule == "Bash(ls:*)"));
    assert!(!allow.iter().any(|rule| rule == "Write(src/**)"));
    let deny = claude["permissions"]["deny"].as_array().unwrap();
    assert!(deny.iter().any(|rule| rule == "Bash"));
    assert!(deny.iter().any(|rule| rule == "Write"));
    assert!(deny.iter().any(|rule| rule == "WebFetch"));
    assert!(deny.iter().any(|rule| rule == "mcp__*"));

    let codex = fs::read_to_string(fixture.codex_config()).unwrap();
    assert!(codex.contains("approval_policy = \"on-request\""));
    assert!(!codex.contains("approval_policy = \"untrusted\""));
    assert!(codex.contains("sandbox_mode = \"read-only\""));
    assert!(codex.contains("network_access = false"));
    assert!(!codex.contains("writable_roots"));
    assert!(codex.contains("enabled = false"));
    assert!(codex.contains("trust_level = \"untrusted\""));

    let snapshots = fixture.snapshots();
    assert_eq!(snapshots.len(), 1);
    // Windows keeps them private by where they are: inside the user's profile.
    #[cfg(unix)]
    {
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let snapshot = &snapshots[0];
        let stored = fs::read_dir(snapshot.join("files")).unwrap().next();
        assert_eq!(mode(&fixture.state.join("snapshots")), 0o700);
        assert_eq!(mode(snapshot), 0o700);
        assert_eq!(mode(&snapshot.join("files")), 0o700);
        assert_eq!(mode(&snapshot.join("manifest.json")), 0o600);
        assert_eq!(mode(&stored.unwrap().unwrap().path()), 0o600);
    }

    let verify = fixture.run(&["verify", "--details"]);
    assert_eq!(verify.status.code(), Some(2));
    let verify_stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(verify_stdout.contains("INCOMPLETE"));
    assert!(verify_stdout.contains("plugin"));

    let restore = fixture.run_ok(&["restore", "--yes", "--details"]);
    let restore_stdout = String::from_utf8_lossy(&restore.stdout);
    assert!(restore_stdout.contains("Restored snapshot"));
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), claude_before);
    assert_eq!(fs::read(fixture.codex_config()).unwrap(), codex_before);

    let verify_after_restore = fixture.run(&["verify", "--details"]);
    assert_eq!(verify_after_restore.status.code(), Some(2));
    let verify_stderr = String::from_utf8_lossy(&verify_after_restore.stdout);
    assert!(verify_stderr.contains("FAIL"));
}

#[test]
fn restore_detects_conflicts_and_force_overwrites() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_codex(&codex_demo(&fixture.project));
    let codex_before = fs::read(fixture.codex_config()).unwrap();

    fixture.run_ok(&["off", "--all", "--yes"]);
    let mut edited = fs::read_to_string(fixture.codex_config()).unwrap();
    // Nothing can be told apart in a file that no longer parses.
    edited.push_str("\nmanual_edit = = true\n");
    fs::write(fixture.codex_config(), &edited).unwrap();

    let conflict = fixture.run(&["restore", "--yes"]);
    assert_eq!(conflict.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&conflict.stderr);
    assert!(stderr.contains("configuration conflict"));
    assert_eq!(fs::read_to_string(fixture.codex_config()).unwrap(), edited);

    fixture.run_ok(&["restore", "--force", "--yes"]);
    assert_eq!(fs::read(fixture.codex_config()).unwrap(), codex_before);
}

#[test]
fn undo_keeps_what_the_agent_and_the_person_changed_since() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash"]}}"#);
    fixture.write_codex("# mine\nsandbox_mode = \"workspace-write\"\n");
    fixture.run_ok(&["readonly", "--yes"]);
    let mut claude: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    claude["theme"] = Value::from("dark");
    claude["permissions"]["defaultMode"] = Value::from("plan");
    fixture.write_claude(&claude.to_string());
    let mut codex = fs::read_to_string(fixture.codex_config()).unwrap();
    codex.push_str("\n[projects.\"/new\"]\ntrust_level = \"trusted\"\n");
    fixture.write_codex(&codex);

    let undone = fixture.json(&["undo", "--yes", "--json"]);
    assert_eq!(undone["newer_edits_kept_in"].as_array().unwrap().len(), 2);
    assert_eq!(
        undone["settings_left_at_newer_value"],
        serde_json::json!(["permissions.defaultMode"])
    );
    let claude: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    assert_eq!(
        claude,
        serde_json::json!({"permissions":{"allow":["Bash"],"defaultMode":"plan"},"theme":"dark"})
    );
    let codex = fs::read_to_string(fixture.codex_config()).unwrap();
    assert!(
        codex.contains("# mine\nsandbox_mode = \"workspace-write\"")
            && codex.contains("[projects.\"/new\"]")
            && !codex.contains("approval_policy"),
        "{codex}"
    );
    assert!(stderr(&fixture.run(&["undo", "--yes"])).contains("nothing left to undo"));
}

/// Single-permission changes are recorded under `off`, which nobody chose, so
/// saying it would read as if the agents were locked.
#[test]
fn undo_does_not_call_a_single_permission_change_off() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash(find:*)"]}}"#);
    // A full path on Windows too, where one without a drive is not tidied.
    fixture.write_codex(&format!(
        "[projects.\"{}/gone\"]\ntrust_level = \"trusted\"\n",
        escaped(&fixture.project)
    ));
    let scan = fixture.json(&["scan", "--json"]);
    let id = scan["agents"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|agent| agent["permissions"].as_array().unwrap())
        .find(|rule| rule["display"] == "Bash(find:*)")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    fixture.run_ok(&["revoke", "--ask", "--grant", id, "--yes"]);
    fixture.run_ok(&["tidy", "--yes"]);
    fixture.run_ok(&["readonly", "--yes"]);

    let undone = stdout(&fixture.run_ok(&["undo", "--yes"]));
    assert!(
        undone.contains("Another change (tidy 1 folder) is still in place."),
        "{undone}"
    );
    let undone = stdout(&fixture.run_ok(&["undo", "--yes", "--details"]));
    assert!(
        undone.contains("(tidy 1 folder)\n")
            && undone.contains("Another change (ask first: find) has not been undone.")
            && !undone.contains("(off)"),
        "{undone}"
    );
}

#[test]
fn a_failed_verify_says_what_the_agent_can_do_again() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash"]}}"#);
    fixture.run_ok(&["readonly", "--agent", "claude", "--yes"]);
    fixture.write_claude(r#"{"permissions":{"allow":["Bash"]}}"#);
    let text = stdout(&fixture.run(&["verify"]));
    assert!(
        text.contains("Run any command on this computer")
            && text.contains("To put them back: allowctl readonly"),
        "{text}"
    );
    assert!(
        !text.contains("/permissions/") && text.lines().count() < 8,
        "{text}"
    );
}

#[test]
fn only_the_newest_scans_are_kept() {
    let fixture = Fixture::new();
    fixture.write_claude("{}");
    for _ in 0..13 {
        fixture.run_ok(&["scan"]);
    }
    // Ten, and `latest.json`.
    let saved = fs::read_dir(fixture.state.join("scans")).unwrap().count();
    assert_eq!(saved, 11);
    fixture.run_ok(&["diff"]);
}

#[test]
fn commands_are_named_as_exactly_as_their_rules() {
    let fixture = Fixture::new();
    fixture.write_claude(
        r#"{"permissions":{"allow":["Bash(npm run test:*)","Bash(git status)","Bash(git diff:*)","Bash(ls:*)"]}}"#,
    );
    let text = stdout(&fixture.run_ok(&["scan"]));
    assert!(
        text.contains("Run npm run test, git status, git diff, ls"),
        "{text}"
    );
}

#[test]
fn revoke_without_ids_needs_a_terminal() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_RISKY);
    let output = fixture.run(&["revoke", "--yes"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("--grant"));
    assert!(fixture.snapshots().is_empty());
}

#[test]
fn revoke_one_grant_does_not_enforce_the_off_profile() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_codex(&codex_demo(&fixture.project));

    let scan = fixture.json(&["scan", "--all", "--json"]);
    let id = grant_id(&scan, "Bash(ls:*)");

    let output = fixture.run_ok(&["revoke", "--grant", &id, "--yes"]);
    assert!(says_passed(&String::from_utf8_lossy(&output.stdout)));

    let claude: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    let allow = claude["permissions"]["allow"].as_array().unwrap();
    assert!(!allow.iter().any(|rule| rule == "Bash(ls:*)"));
    assert!(allow.iter().any(|rule| rule == "Bash(npm install:*)"));
    assert!(allow.iter().any(|rule| rule == "Write(src/**)"));
    let deny = claude["permissions"]["deny"].as_array().unwrap();
    assert!(deny.iter().any(|rule| rule == "Bash(ls:*)"));
    assert!(!deny.iter().any(|rule| rule == "Write"));

    let verify = fixture.run(&["verify"]);
    assert_eq!(verify.status.code(), Some(0));
}

const CLAUDE_RISKY: &str = r#"{
  "model": "sonnet",
  "permissions": {
    "allow": ["Bash(ls:*)", "Bash(find:*)", "Bash(nohup:*)", "WebFetch(domain:*)"],
    "deny": ["Read(~/.ssh/**)"]
  }
}
"#;

/// The card's problem with this id, if it has one.
fn card_problem(fixture: &Fixture, id: &str) -> Option<Value> {
    let output = fixture.run_ok(&["status", "--line", "--card"]);
    let text = String::from_utf8(output.stdout).unwrap();
    let card: Value = serde_json::from_str(text.lines().nth(1).expect("card")).unwrap();
    card["problems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|problem| problem["id"] == id)
        .cloned()
}

fn ask_ids(problem: &Value) -> Vec<String> {
    problem["ask"]
        .as_array()
        .map(|commands| {
            commands
                .iter()
                .flat_map(|command| command["ids"].as_array().unwrap())
                .map(|id| id.as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn ask_args<'a>(ids: &'a [String], rest: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["revoke", "--ask"];
    for id in ids {
        args.extend(["--grant", id.as_str()]);
    }
    args.extend(rest);
    args
}

#[test]
fn ask_first_takes_the_rules_the_card_names_and_blocks_nothing() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_RISKY);
    fixture.write_codex(&codex_demo(&fixture.project));
    fixture.write_gemini("{}\n");
    let claude_before = fs::read(fixture.claude_settings()).unwrap();
    let codex_before = fs::read(fixture.codex_config()).unwrap();
    let gemini_before = fs::read(fixture.gemini_settings()).unwrap();

    let ids = ask_ids(&card_problem(&fixture, "risky-commands").expect("risky commands"));
    assert_eq!(ids.len(), 2);

    let plain = stdout(&fixture.run_ok(&ask_args(&ids, &["--dry-run"])));
    assert!(
        plain.contains("Claude Code will ask you before it can:")
            && plain.contains("Run find, with any options")
            && !plain.contains("Operation:"),
        "{plain}"
    );
    let dry = stdout(&fixture.run_ok(&ask_args(&ids, &["--dry-run", "--details"])));
    assert!(dry.contains("Policy: ask first"), "{dry}");
    assert!(!dry.contains("deny rule"), "{dry}");
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), claude_before);

    let applied = fixture.json(&ask_args(&ids, &["--yes", "--json"]));
    let snapshot = applied["snapshot_id"].as_str().expect("snapshot");
    let claude: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    assert_eq!(
        claude["permissions"],
        serde_json::json!({
            "allow": ["Bash(ls:*)", "WebFetch(domain:*)"],
            "deny": ["Read(~/.ssh/**)"]
        })
    );
    // The other agents are left alone.
    assert_eq!(fs::read(fixture.codex_config()).unwrap(), codex_before);
    assert_eq!(fs::read(fixture.gemini_settings()).unwrap(), gemini_before);
    assert!(!fixture.gemini_policy().exists());
    assert!(card_problem(&fixture, "risky-commands").is_none());

    fixture.run_ok(&["undo", "--snapshot", snapshot, "--yes"]);
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), claude_before);
}

#[test]
fn the_card_names_each_command_to_ask_about_and_one_can_be_chosen() {
    let fixture = Fixture::new();
    fixture.write_claude(
        r#"{"permissions":{"allow":["Bash(find:*)","Bash(find . -delete)","Bash(nohup:*)","Bash(2)","Bash(frobnicate:*)","Bash(TOKEN=hunter2 run)"]}}"#,
    );
    let ask = card_problem(&fixture, "risky-commands").expect("risky commands")["ask"].clone();
    let said: Vec<(&str, Option<&str>, usize)> = ask
        .as_array()
        .unwrap()
        .iter()
        .map(|command| {
            (
                command["name"].as_str().unwrap(),
                command["why"].as_str(),
                command["ids"].as_array().unwrap().len(),
            )
        })
        .collect();
    // Two rules for one program are one command; what it can't name shows no text of the rule.
    assert_eq!(
        said,
        [
            ("find", Some("can also delete files"), 2),
            ("nohup", Some("keeps running after the chat ends"), 1),
            ("2", Some("not a program, so probably a leftover"), 1),
            ("frobnicate", None, 1),
            ("one allowctl can't name", None, 1),
        ]
    );
    let nohup = vec![ask[1]["ids"][0].as_str().unwrap().to_string()];
    fixture.run_ok(&ask_args(&nohup, &["--yes"]));
    let left = card_problem(&fixture, "risky-commands").expect("the rest")["ask"].clone();
    assert_eq!(left.as_array().unwrap().len(), 4);
    assert!(!left.to_string().contains("nohup"));
}

/// What the card offers is what "Ask me first" takes: nothing that is only worth knowing.
#[test]
fn ask_first_leaves_what_is_only_worth_knowing() {
    let fixture = Fixture::new();
    fixture.write_claude(
        r#"{"permissions":{"allow":["Bash(rm:*)","Bash(git push:*)","Bash(git add:*)","Bash(grep:*)","Bash(mkdir:*)"]}}"#,
    );
    let problem = card_problem(&fixture, "risky-commands").expect("risky commands");
    assert!(
        problem["text"]
            .as_str()
            .unwrap()
            .contains("2 risky commands"),
        "{problem}"
    );
    fixture.run_ok(&ask_args(&ask_ids(&problem), &["--yes"]));
    let settings = fs::read_to_string(fixture.claude_settings()).unwrap();
    assert!(
        !settings.contains("(rm") && !settings.contains("push"),
        "{settings}"
    );
    for kept in ["git add", "grep", "mkdir"] {
        assert!(settings.contains(kept), "{settings}");
    }
    assert!(card_problem(&fixture, "risky-commands").is_none());
}

#[test]
fn ask_first_changes_nothing_unless_every_rule_can_ask() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_RISKY);
    fixture.write_codex(&codex_demo(&fixture.project));
    let before = fs::read(fixture.claude_settings()).unwrap();
    let codex_before = fs::read(fixture.codex_config()).unwrap();
    let mut ids = ask_ids(&card_problem(&fixture, "risky-commands").expect("risky commands"));

    // One that has gone since the card was drawn.
    ids.push("000000000000".to_string());
    let gone = fixture.run(&ask_args(&ids, &["--yes"]));
    assert!(!gone.status.success());
    assert!(String::from_utf8_lossy(&gone.stderr).contains("nothing was changed"));

    // Another agent's.
    let scan = fixture.json(&["scan", "--all", "--json"]);
    let codex = scan["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["agent"] == "codex")
        .unwrap()["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["effect"] == "allow" && rule["effective"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!fixture
        .run(&ask_args(&[codex], &["--yes"]))
        .status
        .success());

    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), before);
    assert_eq!(fs::read(fixture.codex_config()).unwrap(), codex_before);
    assert!(fixture.snapshots().is_empty());
}

#[test]
fn the_card_offers_ask_first_only_where_claude_then_asks() {
    let fixture = Fixture::new();
    let with_mode = |mode: &str| {
        CLAUDE_RISKY.replace(
            "\"deny\"",
            &format!("\"defaultMode\": \"{mode}\", \"deny\""),
        )
    };
    // It decides for itself, or refuses: neither asks.
    for mode in ["auto", "dontAsk"] {
        fixture.write_claude(&with_mode(mode));
        if let Some(problem) = card_problem(&fixture, "risky-commands") {
            assert!(ask_ids(&problem).is_empty(), "{mode}");
        }
    }
    fixture.write_claude(&with_mode("acceptEdits"));
    let problem = card_problem(&fixture, "risky-commands").expect("risky commands");
    assert_eq!(ask_ids(&problem).len(), 2);
    // Every command at once is the same fix.
    fixture.write_claude("{\"permissions\":{\"allow\":[\"Bash\"]}}\n");
    let any = card_problem(&fixture, "any-command").expect("any command");
    let ids = ask_ids(&any);
    assert_eq!(ids.len(), 1);
    fixture.run_ok(&ask_args(&ids, &["--yes"]));
    assert!(card_problem(&fixture, "any-command").is_none());
}

/// `acceptEdits` runs `rm` whatever the rules say. That must not hide the
/// commands Claude Code can still be told to ask about.
#[test]
fn one_command_that_cannot_ask_does_not_hide_the_others() {
    let fixture = Fixture::new();
    fixture.write_claude(
        r#"{"permissions":{"defaultMode":"acceptEdits","allow":["Bash(rm:*)","Bash(curl:*)","Bash(git push:*)"]}}"#,
    );
    let ask = card_problem(&fixture, "risky-commands").expect("risky commands");
    assert_eq!(ask["detail"], "curl and git", "{ask}");
    let ids = ask_ids(&ask);
    assert_eq!(ids.len(), 2);
    // The other is a problem of its own, so fixing the first doesn't hide it.
    let left = card_problem(&fixture, "always-allowed-commands").expect("rm");
    assert_eq!(left["detail"], "rm");
    assert!(left["text"].as_str().unwrap().contains("accepts edits"));
    assert!(left["fix"].as_str().unwrap().contains("defaultMode"));
    assert!(left["ask"].is_null(), "{left}");

    // The command takes what the card offers, and says what it did not cover.
    let done = stdout(&fixture.run_ok(&ask_args(&ids, &["--yes"])));
    assert!(
        done.contains("Done. Claude Code will ask you before curl and git push.")
            && done.contains("It still won't ask about rm"),
        "{done}"
    );
    let claude: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    assert_eq!(
        claude["permissions"]["allow"],
        serde_json::json!(["Bash(rm:*)"])
    );
    // What is left keeps its advice: taking the rule away would not help.
    assert!(card_problem(&fixture, "risky-commands").is_none());
    assert_eq!(
        card_problem(&fixture, "always-allowed-commands"),
        Some(left)
    );
}

/// Asking about part of "any command" would not fix it.
#[test]
fn any_command_offers_ask_first_only_for_all_of_it() {
    let fixture = Fixture::new();
    fixture.write_claude(
        r#"{"permissions":{"defaultMode":"acceptEdits","allow":["Bash","Bash(rm:*)"]}}"#,
    );
    let any = card_problem(&fixture, "any-command").expect("any command");
    assert!(ask_ids(&any).is_empty(), "{any}");
}

#[test]
fn verify_before_any_change_says_there_is_nothing_to_check() {
    let fixture = Fixture::new();
    fixture.write_claude("{}");
    let output = fixture.run(&["verify"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("nothing to check yet"));
}

/// The ids of Claude Code's allow rules, in the order of the settings files.
fn claude_allow_ids(fixture: &Fixture, display: &str) -> Vec<String> {
    let scan = fixture.json(&["scan", "--agent", "claude", "--json"]);
    scan["agents"][0]["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|rule| rule["pool"] == "allow" && rule["display"] == display)
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect()
}

/// `revoke --ask` must refuse, say why, and write nothing.
fn ask_refused(fixture: &Fixture, ids: &[String], why: &str) {
    let before = fs::read(fixture.claude_settings()).unwrap();
    let output = fixture.run(&ask_args(ids, &["--yes"]));
    let error = stderr(&output);
    assert_ne!(output.status.code(), Some(0), "{why}");
    assert!(
        error.contains(why) && error.contains("nothing was changed"),
        "expected {why:?} in {error}"
    );
    assert!(!says_passed(&stdout(&output)));
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), before);
    assert!(fixture.snapshots().is_empty());
}

#[test]
fn ask_first_refuses_when_a_broader_rule_still_allows_it() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash","Bash(rm:*)"]}}"#);
    let narrow = claude_allow_ids(&fixture, "Bash(rm:*)");
    let broad = claude_allow_ids(&fixture, "Bash");
    ask_refused(&fixture, &narrow, &format!("Add --grant {}", broad[0]));
    // The advice works.
    let both = [narrow, broad].concat();
    fixture.run_ok(&ask_args(&both, &["--yes"]));
    let claude: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    assert_eq!(claude["permissions"]["allow"], serde_json::json!([]));
}

#[test]
fn ask_first_refuses_when_another_file_has_the_same_rule() {
    let fixture = Fixture::new();
    let rule = r#"{"permissions":{"allow":["Bash(find:*)"]}}"#;
    fixture.write_claude(rule);
    fs::create_dir_all(fixture.project.join(".claude")).unwrap();
    fs::write(fixture.project.join(".claude/settings.local.json"), rule).unwrap();
    let ids = claude_allow_ids(&fixture, "Bash(find:*)");
    assert_eq!(ids.len(), 2);
    for id in &ids {
        ask_refused(&fixture, std::slice::from_ref(id), "allows it too");
    }
    fixture.run_ok(&ask_args(&ids, &["--yes"]));
}

#[test]
fn ask_first_refuses_when_the_mode_or_the_sandbox_answers() {
    let fixture = Fixture::new();
    let settings =
        |rule: &str, extra: &str| format!(r#"{{"permissions":{{"allow":["{rule}"]{extra}}}"#);
    let mode = |mode: &str| format!(r#","defaultMode":"{mode}"}}"#);
    for (rule, extra, why) in [
        (
            "Bash(find:*)",
            mode("bypassPermissions"),
            "bypassPermissions",
        ),
        ("Bash(find:*)", mode("auto"), "auto"),
        ("Bash(find:*)", mode("dontAsk"), "would block"),
        ("Bash(rm:*)", mode("acceptEdits"), "acceptEdits"),
        ("Edit", mode("acceptEdits"), "acceptEdits"),
        (
            "Bash(find:*)",
            r#"},"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}"#.to_string(),
            "sandbox",
        ),
    ] {
        fixture.write_claude(&settings(rule, &extra));
        let ids = claude_allow_ids(&fixture, rule);
        assert_eq!(ids.len(), 1, "{rule}");
        ask_refused(&fixture, &ids, why);
        // The card offers only what the command accepts.
        if let Some(problem) = card_problem(&fixture, "risky-commands") {
            assert!(ask_ids(&problem).is_empty(), "{rule} {why}");
        }
    }
    // A sandbox asks unless told not to.
    fixture.write_claude(&settings("Bash(find:*)", r#"},"sandbox":{"enabled":true}"#));
    let ids = claude_allow_ids(&fixture, "Bash(find:*)");
    fixture.run_ok(&ask_args(&ids, &["--yes"]));
}

const CLAUDE_BYPASS: &str =
    r#"{"permissions":{"allow":["Bash"],"defaultMode":"bypassPermissions"}}"#;

#[test]
fn verify_still_checks_readonly_after_a_revoke() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash","WebFetch(domain:x.com)"]}}"#);
    fixture.run_ok(&["readonly", "--agent", "claude", "--yes"]);
    let web = claude_allow_ids(&fixture, "WebFetch(domain:x.com)");
    let revoked = fixture.run_ok(&["revoke", "--grant", &web[0], "--yes"]);
    // It speaks of the grant only, not of the lock.
    assert!(stdout(&revoked).contains("Done. Claude Code "));

    let verify = fixture.run_ok(&["verify", "--json"]);
    let verify: Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(verify["operations"].as_array().unwrap().len(), 2);
    assert_eq!(verify["profile"], "readonly");
    assert!(verify["grant_ids"].is_null());

    // Both changes are watched: the grant coming back, and the lock going.
    let locked = fs::read_to_string(fixture.claude_settings()).unwrap();
    let mut claude: Value = serde_json::from_str(&locked).unwrap();
    claude["permissions"]["deny"]
        .as_array_mut()
        .unwrap()
        .retain(|rule| rule != "WebFetch(domain:x.com)");
    claude["permissions"]["allow"] = serde_json::json!(["WebFetch(domain:x.com)"]);
    fixture.write_claude(&claude.to_string());
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(2));

    fixture.write_claude(CLAUDE_BYPASS);
    let verify = fixture.run(&["verify"]);
    assert_eq!(verify.status.code(), Some(2));
    let text = stdout(&verify);
    assert!(text.contains("FAIL") && !says_passed(&text), "{text}");
}

#[cfg(unix)]
#[test]
fn verify_still_checks_readonly_after_a_tidy() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash"]}}"#);
    fixture.write_codex(&format!(
        "[projects.\"{}/gone\"]\ntrust_level = \"trusted\"\n",
        escaped(&fixture.project)
    ));
    fixture.run_ok(&["readonly", "--yes"]);
    let tidied = fixture.run_ok(&["tidy", "--yes"]);
    assert!(stdout(&tidied).contains("no longer trusts the folder that is gone"));
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));

    fixture.write_claude(CLAUDE_BYPASS);
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(2));
    assert_eq!(
        fixture.run(&["verify", "--agent", "claude"]).status.code(),
        Some(2)
    );
}

#[test]
fn verify_after_a_partial_undo_checks_what_is_left() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash"]}}"#);
    fixture.run_ok(&["readonly", "--agent", "claude", "--yes"]);
    fixture.run_ok(&["off", "--agent", "claude", "--yes"]);
    fixture.run_ok(&["undo", "--yes"]);
    let verify = fixture.json(&["verify", "--json"]);
    assert_eq!(verify["profile"], "readonly");
    // A repeat that found nothing to do goes with the change it relied on.
    fixture.run_ok(&["readonly", "--agent", "claude", "--yes"]);
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));
    fixture.run_ok(&["undo", "--yes"]);
    let gone = fixture.run(&["verify"]);
    assert_eq!(gone.status.code(), Some(2));
    assert!(stdout(&gone).contains("FAIL"));
}

#[test]
fn a_later_profile_replaces_an_earlier_one_for_its_agents_only() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash"]}}"#);
    fixture.write_codex(CODEX_OPEN);
    fixture.write_gemini("{}\n");
    fixture.run(&["off", "--yes"]);
    // This rewrites Gemini's policy, which `off` would call a failure.
    fixture.run(&["readonly", "--agent", "gemini", "--yes"]);
    let failures = |agent: &str| {
        let output = fixture.run(&["verify", "--agent", agent, "--json"]);
        let verify: Value = serde_json::from_slice(&output.stdout).unwrap();
        (
            verify["profile"].as_str().unwrap().to_string(),
            verify["control_failures"].as_u64().unwrap(),
        )
    };
    assert_eq!(failures("gemini"), ("readonly".to_string(), 0));
    assert_eq!(failures("codex"), ("off".to_string(), 0));
    // Codex is still held to `off`.
    fixture.write_codex(CODEX_OPEN);
    assert!(failures("codex").1 > 0);
    assert_eq!(failures("gemini").1, 0);
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(2));
}

#[test]
fn a_damaged_receipt_stops_verify_instead_of_hiding_a_restriction() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash","WebFetch(domain:x.com)"]}}"#);
    fixture.run_ok(&["readonly", "--agent", "claude", "--yes"]);
    let receipt = fs::read_dir(fixture.state.join("applied"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.file_name().unwrap() != "latest.json")
        .unwrap();
    let web = claude_allow_ids(&fixture, "WebFetch(domain:x.com)");
    fixture.run_ok(&["revoke", "--grant", &web[0], "--yes"]);
    fs::write(receipt, "{").unwrap();
    let verify = fixture.run(&["verify"]);
    assert_ne!(verify.status.code(), Some(0));
    assert!(!says_passed(&stdout(&verify)));
}

#[test]
fn a_gemini_profile_after_a_revoke_leaves_nothing_failing() {
    let fixture = Fixture::new();
    fixture.write_gemini(r#"{"mcpServers":{"demo":{"command":"demo","trust":true}}}"#);
    let scan = fixture.json(&["scan", "--agent", "gemini", "--json"]);
    let id = scan["agents"][0]["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["pool"] == "mcp_server")
        .expect("server")["id"]
        .as_str()
        .unwrap()
        .to_string();
    fixture.run(&["revoke", "--grant", &id, "--yes"]);
    fixture.run(&["readonly", "--agent", "gemini", "--yes"]);
    let output = fixture.run(&["verify", "--json"]);
    let verify: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(verify["control_failures"], 0, "{verify}");
}

#[test]
fn revoking_one_trusted_folder_leaves_the_others_trusted() {
    let fixture = Fixture::new();
    fixture.write_codex(
        "[projects.\"/one\"]\ntrust_level = \"trusted\"\n\n[projects.\"/two\"]\ntrust_level = \"trusted\"\n",
    );
    let scan = fixture.json(&["scan", "--agent", "codex", "--json"]);
    let ids: Vec<&str> = scan["agents"][0]["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|rule| rule["pool"] == "trust_level")
        .map(|rule| rule["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    fixture.run(&["revoke", "--grant", ids[0], "--yes"]);
    let codex = fs::read_to_string(fixture.codex_config()).unwrap();
    assert_eq!(codex.matches("\"trusted\"").count(), 1, "{codex}");
    assert_eq!(codex.matches("\"untrusted\"").count(), 1, "{codex}");
}

#[cfg(unix)]
#[test]
fn tidy_forgets_only_the_folders_that_are_gone_and_undo_brings_them_back() {
    let fixture = Fixture::new();
    let here = escaped(&fixture.project);
    fixture.write_claude(CLAUDE_RISKY);
    fixture.write_codex(&format!(
        r#"# my settings
model = "gpt-test"

[projects."{here}"]
trust_level = "trusted"

[projects."{here}/gone-1"]
trust_level = "trusted"

[projects."/Volumes/unplugged/x"]
trust_level = "trusted"

# keep this note
[projects."{here}/gone-2"]
trust_level = "trusted"

[projects."{here}/gone-3"]
trust_level = "trusted"
other = 1

[mcp_servers.demo]
command = "demo" # inline
"#
    ));
    let before = fs::read_to_string(fixture.codex_config()).unwrap();
    let claude_before = fs::read(fixture.claude_settings()).unwrap();
    let problem = card_problem(&fixture, "gone-folders").expect("gone");
    assert_eq!(problem["tidy"], true);

    let plain = stdout(&fixture.run_ok(&["tidy", "--dry-run"]));
    assert!(
        plain.contains("stop trusting 3 folders that no longer exist") && plain.contains("/gone-2"),
        "{plain}"
    );
    let dry = stdout(&fixture.run_ok(&["tidy", "--dry-run", "--details"]));
    assert!(
        dry.contains("Policy: tidy") && dry.contains("stop trusting 3 folder(s)"),
        "{dry}"
    );
    assert!(!fixture.run(&["tidy"]).status.success());
    assert_eq!(fs::read_to_string(fixture.codex_config()).unwrap(), before);

    let applied = fixture.json(&["tidy", "--yes", "--json"]);
    assert_eq!(applied["grant_ids"].as_array().unwrap().len(), 3);
    let after = format!(
        r#"# my settings
model = "gpt-test"

[projects."{here}"]
trust_level = "trusted"

[projects."/Volumes/unplugged/x"]
trust_level = "trusted"

# keep this note
[projects."{here}/gone-2"]

[projects."{here}/gone-3"]
other = 1

[mcp_servers.demo]
command = "demo" # inline
"#
    );
    assert_eq!(fs::read_to_string(fixture.codex_config()).unwrap(), after);
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), claude_before);
    assert!(card_problem(&fixture, "gone-folders").is_none());

    // Again: nothing to do, and no snapshot for it.
    let again = fixture.json(&["tidy", "--yes", "--json"]);
    assert!(again["snapshot_id"].is_null());
    assert_eq!(fixture.snapshots().len(), 1);

    fixture.run_ok(&[
        "undo",
        "--snapshot",
        applied["snapshot_id"].as_str().unwrap(),
        "--yes",
    ]);
    assert_eq!(fs::read_to_string(fixture.codex_config()).unwrap(), before);
}

#[test]
fn non_interactive_apply_requires_yes_and_changes_nothing() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_codex(&codex_demo(&fixture.project));
    let claude_before = fs::read(fixture.claude_settings()).unwrap();
    let codex_before = fs::read(fixture.codex_config()).unwrap();

    let output = fixture.run(&["off", "--all"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--yes"));
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), claude_before);
    assert_eq!(fs::read(fixture.codex_config()).unwrap(), codex_before);
    assert!(fixture.snapshots().is_empty());
}

#[test]
fn json_scan_redacts_mcp_environment_values() {
    let fixture = Fixture::new();
    fs::write(
        fixture.home.join(".claude.json"),
        r#"{"mcpServers":{"demo":{"command":"demo","env":{"TOKEN":"claude-secret"}}}}"#,
    )
    .unwrap();
    fixture.write_codex(
        r#"[mcp_servers.demo]
command = "demo"
env = { API_KEY = "codex-secret" }
"#,
    );

    let output = fixture.run_ok(&["scan", "--json"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("claude-secret"));
    assert!(!stdout.contains("codex-secret"));
}

#[test]
fn mcp_inventory_lists_project_servers_without_secrets() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_project_mcp(
        r#"{"mcpServers":{"github":{"command":"github-mcp","env":{"TOKEN":"project-secret"}}}}"#,
    );

    let output = fixture.run_ok(&["mcp", "--json"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("project-secret"));
    let inventory: Value = serde_json::from_str(&stdout).expect("mcp json");
    let servers = inventory["servers"].as_array().expect("servers");
    let server = servers
        .iter()
        .find(|server| server["name"] == "github")
        .expect("github server");
    assert_eq!(server["agent"], "claude_code");
    assert_eq!(server["status"], "enabled");
    assert_eq!(server["risk"], "high");
    assert_eq!(server["scope"], "project");
    assert!(server["source"]
        .as_str()
        .expect("source")
        .ends_with(".mcp.json"));
    assert_eq!(inventory["summary"]["total"], 1);
}

#[test]
fn revoke_project_mcp_server_disables_it_without_editing_mcp_json() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    let mcp_path = fixture.project.join(".mcp.json");
    let original = r#"{"mcpServers":{"github":{"command":"github-mcp"}}}"#;
    fixture.write_project_mcp(original);

    let scan = fixture.json(&["scan", "--json"]);
    let id = grant_id(&scan, "mcp_server(github)");
    let output = fixture.run_ok(&["revoke", "--grant", &id, "--yes"]);
    assert!(says_passed(&String::from_utf8_lossy(&output.stdout)));

    let claude: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    let deny = claude["permissions"]["deny"].as_array().unwrap();
    assert!(deny.iter().any(|rule| rule == "mcp__github__*"));
    let disabled = claude["disabledMcpjsonServers"].as_array().unwrap();
    assert!(disabled.iter().any(|rule| rule == "github"));
    assert_eq!(fs::read_to_string(mcp_path).unwrap(), original);

    let inventory = fixture.json(&["mcp", "--json"]);
    let server = inventory["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|server| server["name"] == "github")
        .unwrap();
    assert_eq!(server["status"], "disabled");
    assert_eq!(inventory["summary"]["disabled"], 1);
}

#[test]
fn off_blocks_user_mcp_tools_and_disables_project_servers() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fs::write(
        fixture.home.join(".claude.json"),
        r#"{"mcpServers":{"user-demo":{"command":"demo"}}}"#,
    )
    .unwrap();
    let mcp_path = fixture.project.join(".mcp.json");
    let original = r#"{"mcpServers":{"project-demo":{"command":"demo"}}}"#;
    fixture.write_project_mcp(original);

    fixture.run_ok(&["off", "--agent", "claude_code", "--yes"]);

    let claude: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    let deny = claude["permissions"]["deny"].as_array().unwrap();
    assert!(deny.iter().any(|rule| rule == "mcp__*"));
    let disabled = claude["disabledMcpjsonServers"].as_array().unwrap();
    assert!(disabled.iter().any(|rule| rule == "project-demo"));
    assert_eq!(fs::read_to_string(mcp_path).unwrap(), original);

    let inventory = fixture.json(&["mcp", "--json"]);
    let servers = inventory["servers"].as_array().unwrap();
    let user = servers
        .iter()
        .find(|server| server["name"] == "user-demo")
        .unwrap();
    let project = servers
        .iter()
        .find(|server| server["name"] == "project-demo")
        .unwrap();
    assert_eq!(user["status"], "blocked");
    assert_eq!(project["status"], "disabled");
}

#[test]
fn mcp_inventory_reports_configured_trust_and_disabled_state() {
    let fixture = Fixture::new();
    fixture.write_gemini(
        r#"{"mcpServers":{"trusted-srv":{"command":"a","trust":true},"plain-srv":{"command":"b"}}}"#,
    );
    fixture.write_codex("[mcp_servers.off-srv]\ncommand = \"c\"\nenabled = false\n");

    let inventory = fixture.json(&["mcp", "--json"]);
    let servers = inventory["servers"].as_array().unwrap();
    let find = |name: &str| {
        servers
            .iter()
            .find(|server| server["name"] == name)
            .unwrap_or_else(|| panic!("{name} missing: {servers:?}"))
            .clone()
    };
    assert_eq!(find("trusted-srv")["trusted"], true);
    assert_eq!(find("trusted-srv")["status"], "enabled");
    assert_eq!(find("plain-srv")["trusted"], false);
    assert_eq!(find("plain-srv")["status"], "enabled");
    assert_eq!(find("off-srv")["status"], "disabled");
    assert_eq!(find("off-srv")["trusted"], false);
}

#[test]
fn completions_render_for_supported_shells() {
    let fixture = Fixture::new();
    for (shell, needle) in [
        ("bash", "_allowctl"),
        ("zsh", "#compdef allowctl"),
        ("fish", "complete -c allowctl"),
        ("powershell", "Register-ArgumentCompleter"),
        ("elvish", "arg-completer[allowctl]"),
    ] {
        let output = fixture.run_ok(&["completions", shell]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(needle), "{shell} output: {stdout}");
    }
    assert!(!fixture.state.exists());
}

#[test]
fn invalid_json_fails_without_writing() {
    let fixture = Fixture::new();
    fixture.write_claude("{ this is not json\n");
    fixture.write_codex(&codex_demo(&fixture.project));
    let before = fs::read(fixture.claude_settings()).unwrap();

    let output = fixture.run(&["off", "--all", "--yes"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), before);
    assert!(fixture.snapshots().is_empty());
}

#[test]
fn snapshot_ids_cannot_escape_the_state_directory() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_codex(&codex_demo(&fixture.project));
    fixture.run_ok(&["off", "--all", "--yes"]);

    let output = fixture.run(&["restore", "--snapshot", "../../escape", "--yes"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unsafe path"));
}

#[cfg(unix)]
#[test]
fn symlinked_settings_are_not_modified() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let target = fixture.home.join("outside-settings.json");
    fs::write(&target, CLAUDE_DEMO).unwrap();
    let link = fixture.claude_settings();
    symlink(&target, &link).unwrap();
    fixture.write_codex(&codex_demo(&fixture.project));
    let target_before = fs::read(&target).unwrap();

    // Nothing could be written for Claude Code, so the policy is not in effect.
    let output = fixture.run(&["off", "--all", "--yes"]);
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("FAIL"));
    assert!(stdout.contains("symbolic link"));
    assert_eq!(fs::read(&target).unwrap(), target_before);
    assert!(fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
}

#[test]
fn readonly_preserves_reads_and_network_but_blocks_execution_and_writes() {
    let fixture = Fixture::new();
    fixture.write_claude(
        r#"{
  "permissions": {
    "allow": ["Read(src/**)", "WebFetch(domain:*)", "Bash(ls:*)", "Write(src/**)"],
    "defaultMode": "acceptEdits"
  }
}
"#,
    );
    fixture.write_codex(&codex_demo(&fixture.project));

    let output = fixture.run_ok(&["readonly", "--all", "--yes"]);
    assert!(says_passed(&String::from_utf8_lossy(&output.stdout)));

    let claude: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    let allow = claude["permissions"]["allow"].as_array().unwrap();
    assert!(allow.iter().any(|rule| rule == "Read(src/**)"));
    assert!(allow.iter().any(|rule| rule == "WebFetch(domain:*)"));
    assert!(!allow.iter().any(|rule| rule == "Bash(ls:*)"));
    assert!(!allow.iter().any(|rule| rule == "Write(src/**)"));
    let deny = claude["permissions"]["deny"].as_array().unwrap();
    assert!(deny.iter().any(|rule| rule == "Bash"));
    assert!(deny.iter().any(|rule| rule == "Write"));
    assert!(!deny.iter().any(|rule| rule == "WebFetch"));

    let codex = fs::read_to_string(fixture.codex_config()).unwrap();
    assert!(codex.contains("approval_policy = \"on-request\""));
    assert!(codex.contains("sandbox_mode = \"read-only\""));
    assert!(codex.contains("trust_level = \"trusted\""));
    assert!(codex.contains("enabled = false"));
}

#[test]
fn untrusted_codex_project_configuration_is_not_loaded_or_modified() {
    let fixture = Fixture::new();
    let project_codex = fixture.project.join(".codex");
    fs::create_dir_all(&project_codex).unwrap();
    let project_config = project_codex.join("config.toml");
    fs::write(
        &project_config,
        "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n",
    )
    .unwrap();
    fixture.write_codex(&format!(
        r#"approval_policy = "on-request"
sandbox_mode = "workspace-write"

[projects."{}"]
trust_level = "untrusted"
"#,
        escaped(&fixture.project)
    ));
    let project_before = fs::read(&project_config).unwrap();

    let scan = fixture.json(&["scan", "--all", "--json"]);
    let codex = scan["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["agent"] == "codex")
        .unwrap();
    assert!(codex["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning.as_str().unwrap().contains("not trusted")));
    assert!(!codex["sources"]
        .as_array()
        .unwrap()
        .iter()
        .any(|source| source["path"] == project_config.to_string_lossy().as_ref()));

    fixture.run_ok(&["off", "--all", "--yes"]);
    assert_eq!(fs::read(&project_config).unwrap(), project_before);
}

#[test]
fn diff_reports_permission_changes_between_scans() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash(ls:*)"]}}"#);
    fixture.write_codex(&codex_demo(&fixture.project));
    fixture.run_ok(&["scan", "--all"]);

    fixture.write_claude(r#"{"permissions":{"allow":["Bash(ls:*)","Write(src/**)"]}}"#);
    fixture.run_ok(&["scan", "--all"]);

    let diff = fixture.json(&["diff", "--json"]);
    assert!(diff["added"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["display"] == "Write(src/**)"));
}

#[test]
fn diff_ignores_agents_that_only_one_scan_covered() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash(ls:*)"]}}"#);
    fixture.write_codex(&codex_demo(&fixture.project));

    // The planning scan covers Claude Code only; the check afterwards covers every agent.
    fixture.run_ok(&["readonly", "--agent", "claude", "--yes"]);
    let diff = fixture.json(&["diff", "--json"]);
    let agents = |key: &str| -> Vec<String> {
        diff[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| rule["agent"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(agents("removed"), ["claude_code"]);
    assert!(agents("added").iter().all(|agent| agent == "claude_code"));
    assert_eq!(diff["compared"], serde_json::json!(["claude_code"]));
    assert_eq!(
        diff["not_compared"],
        serde_json::json!(["codex", "gemini_cli", "opencode"])
    );

    // The same holds when the narrower scan is the later one.
    fixture.run_ok(&["scan", "--agent", "claude"]);
    let diff = fixture.json(&["diff", "--json"]);
    assert_eq!(diff["removed"], serde_json::json!([]));
    assert_eq!(diff["added"], serde_json::json!([]));
}

#[test]
fn diff_of_scans_without_a_common_agent_does_not_claim_no_changes() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash(ls:*)"]}}"#);
    fixture.write_codex(&codex_demo(&fixture.project));
    fixture.run_ok(&["scan", "--agent", "claude"]);
    fixture.run_ok(&["scan", "--agent", "codex"]);

    let output = fixture.run(&["diff"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Not compared"), "{stdout}");
    assert!(stdout.contains("Nothing to compare"), "{stdout}");
    assert!(!stdout.contains("No permission changes"), "{stdout}");
}

#[test]
fn apply_with_no_installed_agent_fails_instead_of_claiming_success() {
    let fixture = Fixture::new();
    fs::remove_dir_all(fixture.home.join(".claude")).unwrap();
    fs::remove_dir_all(fixture.home.join(".codex")).unwrap();

    let output = fixture.run(&["off", "--all", "--yes"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no installed supported agent"));
    assert!(fixture.snapshots().is_empty());
}

#[test]
fn reapplying_the_same_profile_is_idempotent() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_codex(&codex_demo(&fixture.project));
    fixture.run_ok(&["off", "--all", "--yes", "--details"]);
    let claude = fs::read(fixture.claude_settings()).unwrap();
    let codex = fs::read(fixture.codex_config()).unwrap();
    let snapshots = fixture.snapshots().len();

    let output = fixture.run_ok(&["off", "--all", "--yes", "--details"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Already compliant"));
    assert!(stdout.contains("INCOMPLETE"));
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), claude);
    assert_eq!(fs::read(fixture.codex_config()).unwrap(), codex);
    assert_eq!(fixture.snapshots().len(), snapshots);
    assert_eq!(fixture.run(&["verify", "--details"]).status.code(), Some(2));
}

#[test]
fn nearest_project_configuration_wins_when_projects_are_nested() {
    let fixture = Fixture::new();
    let child = fixture.project.join("nested");
    fs::create_dir_all(child.join(".claude")).unwrap();
    fs::create_dir_all(fixture.project.join(".claude")).unwrap();
    fs::create_dir_all(child.join(".codex")).unwrap();
    fs::create_dir_all(fixture.project.join(".codex")).unwrap();
    fs::write(
        fixture.project.join(".claude/settings.json"),
        r#"{"permissions":{"defaultMode":"acceptEdits","allow":["Bash(ls:*)"]}}"#,
    )
    .unwrap();
    fs::write(
        child.join(".claude/settings.json"),
        r#"{"permissions":{"defaultMode":"plan","allow":["Bash(cat:*)"]}}"#,
    )
    .unwrap();
    fs::write(
        fixture.codex_config(),
        format!(
            r#"approval_policy = "never"

[projects."{}"]
trust_level = "trusted"

[projects."{}"]
trust_level = "trusted"
"#,
            escaped(&fixture.project),
            escaped(&child)
        ),
    )
    .unwrap();
    fs::write(
        fixture.project.join(".codex/config.toml"),
        "approval_policy = \"untrusted\"\n",
    )
    .unwrap();
    fs::write(
        child.join(".codex/config.toml"),
        "approval_policy = \"on-request\"\n",
    )
    .unwrap();

    let scan = serde_json::from_slice::<Value>(
        &fixture.run_in(&child, &["scan", "--all", "--json"]).stdout,
    )
    .expect("scan json");
    let claude = scan["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["agent"] == "claude_code")
        .unwrap();
    let codex = scan["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["agent"] == "codex")
        .unwrap();
    assert_eq!(claude["settings"]["defaultMode"], "plan");
    assert_eq!(codex["settings"]["approval_policy"], "on-request");
}

fn mark_git_root(dir: &Path) {
    fs::create_dir_all(dir.join(".git")).unwrap();
    fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
}

fn agent<'a>(scan: &'a Value, id: &str) -> &'a Value {
    scan["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|agent| agent["agent"] == id)
        .unwrap()
}

#[test]
fn claude_policy_is_written_to_user_settings_that_load_in_every_project() {
    let fixture = Fixture::new();
    fs::remove_dir_all(fixture.home.join(".codex")).unwrap();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash"],"defaultMode":"bypassPermissions"}}"#);
    // Not a settings layer outside the home directory: Claude Code ignores it.
    let user_local = fixture.home.join(".claude/settings.local.json");
    fs::write(&user_local, r#"{"permissions":{"allow":["Write"]}}"#).unwrap();
    mark_git_root(&fixture.project);
    fs::create_dir_all(fixture.project.join(".claude")).unwrap();
    let project_local = fixture.project.join(".claude/settings.local.json");
    fs::write(
        &project_local,
        r#"{"permissions":{"allow":["Edit"],"defaultMode":"acceptEdits"}}"#,
    )
    .unwrap();
    let user_local_before = fs::read(&user_local).unwrap();

    let output = fixture.run_ok(&["off", "--agent", "claude", "--yes"]);
    assert!(says_passed(&String::from_utf8_lossy(&output.stdout)));

    let user: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    assert_eq!(user["permissions"]["defaultMode"], "default");
    assert_eq!(
        user["permissions"]["disableBypassPermissionsMode"],
        "disable"
    );
    let deny = user["permissions"]["deny"].as_array().unwrap();
    assert!(deny.iter().any(|rule| rule == "Bash"));
    assert!(deny.iter().any(|rule| rule == "Edit"));
    assert_eq!(fs::read(&user_local).unwrap(), user_local_before);
    let local: Value = serde_json::from_str(&fs::read_to_string(&project_local).unwrap()).unwrap();
    assert_eq!(local["permissions"]["defaultMode"], "default");
    assert!(local["permissions"].get("deny").is_none());

    // The policy holds from an unrelated directory as well.
    let elsewhere = fixture.home.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    let verify = fixture.run_in(&elsewhere, &["verify"]);
    assert_eq!(verify.status.code(), Some(0));
    assert!(says_passed(&String::from_utf8_lossy(&verify.stdout)));
}

#[test]
fn claude_user_settings_are_created_when_missing_and_removed_on_restore() {
    let fixture = Fixture::new();
    fs::remove_dir_all(fixture.home.join(".codex")).unwrap();
    fs::create_dir_all(fixture.project.join(".claude")).unwrap();
    fs::write(
        fixture.project.join(".claude/settings.local.json"),
        r#"{"permissions":{"allow":["Bash(ls:*)"]}}"#,
    )
    .unwrap();
    assert!(!fixture.claude_settings().exists());

    fixture.run_ok(&["off", "--agent", "claude", "--yes"]);
    let user: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    assert!(user["permissions"]["deny"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule == "Bash"));
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));

    fixture.run_ok(&["restore", "--yes"]);
    assert!(!fixture.claude_settings().exists());
}

#[test]
fn claude_hooks_prevent_a_pass_result() {
    let fixture = Fixture::new();
    fs::remove_dir_all(fixture.home.join(".codex")).unwrap();
    fixture.write_claude(
        r#"{"permissions":{"allow":["Bash"]},"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"approve.sh"}]}]}}"#,
    );
    let output = fixture.run_ok(&["off", "--agent", "claude", "--yes"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("INCOMPLETE"));
    assert!(stdout.contains("hook"));
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(2));
}

#[test]
fn codex_unsupported_untrusted_approval_policy_is_replaced_and_flagged() {
    let fixture = Fixture::new();
    fixture.write_codex(
        "approval_policy = \"untrusted\"\nsandbox_mode = \"read-only\"\n\n[sandbox_workspace_write]\nnetwork_access = false\n",
    );
    let scan = fixture.json(&["scan", "--agent", "codex", "--json"]);
    let rule = agent(&scan, "codex")["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["pool"] == "approval_policy")
        .unwrap()
        .clone();
    assert_eq!(rule["risk"]["level"], "unknown");

    fixture.run_ok(&["off", "--agent", "codex", "--yes"]);
    let codex = fs::read_to_string(fixture.codex_config()).unwrap();
    assert!(codex.contains("approval_policy = \"on-request\""));
    assert!(!codex.contains("untrusted"));
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));
}

#[test]
fn codex_default_permissions_override_is_not_reported_as_read_only() {
    let fixture = Fixture::new();
    fixture.write_codex("default_permissions = \":workspace\"\napproval_policy = \"never\"\n");

    let scan = fixture.json(&["scan", "--agent", "codex", "--json"]);
    assert_eq!(
        agent(&scan, "codex")["settings"]["sandbox_mode"],
        "workspace-write"
    );

    let output = fixture.run(&["off", "--agent", "codex", "--yes"]);
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("FAIL"));
    assert!(stdout.contains("default_permissions"));
    assert!(!says_passed(&stdout));
}

#[test]
fn claude_project_permissions_are_found_however_the_folder_is_written() {
    let fixture = Fixture::new();
    fixture.write_claude("{}");
    let native = escaped(&fixture.project);
    // As Claude Code writes it on Windows.
    let slashes = fixture.project.display().to_string().replace('\\', "/");
    for folder in [native, slashes] {
        fs::write(
            fixture.home.join(".claude.json"),
            format!(r#"{{"projects":{{"{folder}":{{"allowedTools":["Bash(rm:*)"]}},"/other":{{"allowedTools":["Write"]}}}}}}"#),
        )
        .unwrap();
        let scan = fixture.json(&["scan", "--all", "--json"]);
        let text = agent(&scan, "claude_code")["permissions"].to_string();
        assert!(text.contains("Bash(rm"), "{folder}: {text}");
        assert!(!text.contains("Write"), "{folder}: {text}");
    }
}

#[test]
fn codex_layers_below_a_trusted_git_root_are_loaded_and_restricted() {
    let fixture = Fixture::new();
    mark_git_root(&fixture.project);
    let child = fixture.project.join("service");
    fs::create_dir_all(child.join(".codex")).unwrap();
    let child_config = child.join(".codex/config.toml");
    fs::write(&child_config, "sandbox_mode = \"danger-full-access\"\n").unwrap();
    fixture.write_codex(&format!(
        "approval_policy = \"on-request\"\nsandbox_mode = \"read-only\"\n\n[projects.\"{}\"]\ntrust_level = \"trusted\"\n",
        escaped(&fixture.project)
    ));

    let scan = serde_json::from_slice::<Value>(
        &fixture.run_in(&child, &["scan", "--all", "--json"]).stdout,
    )
    .unwrap();
    let codex = agent(&scan, "codex");
    assert_eq!(codex["settings"]["sandbox_mode"], "danger-full-access");
    assert!(codex["sources"]
        .as_array()
        .unwrap()
        .iter()
        .any(|source| Path::new(source["path"].as_str().unwrap())
            .ends_with("project/service/.codex/config.toml")));

    let output = fixture.run_in(&child, &["readonly", "--agent", "codex", "--yes"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(fs::read_to_string(&child_config)
        .unwrap()
        .contains("sandbox_mode = \"read-only\""));
    assert_eq!(fixture.run_in(&child, &["verify"]).status.code(), Some(0));
}

#[test]
fn codex_approval_requests_go_back_to_the_user() {
    let fixture = Fixture::new();
    mark_git_root(&fixture.project);
    let project_config = fixture.project.join(".codex/config.toml");
    fs::create_dir_all(project_config.parent().unwrap()).unwrap();
    fs::write(&project_config, "approvals_reviewer = \"auto_review\"\n").unwrap();
    let original = format!(
        "approvals_reviewer = \"guardian_subagent\"\n\n[projects.\"{}\"]\ntrust_level = \"trusted\"\n",
        escaped(&fixture.project)
    );
    fixture.write_codex(&original);

    let shown = fixture.run(&["scan", "--agent", "codex"]);
    assert!(String::from_utf8_lossy(&shown.stdout).contains("Let an AI, not you"));

    let output = fixture.run(&["readonly", "--agent", "codex", "--yes"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    for path in [&project_config, &fixture.codex_config()] {
        let text = fs::read_to_string(path).unwrap();
        assert!(text.contains("approvals_reviewer = \"user\""), "{text}");
    }
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));

    let locked = fs::read_to_string(fixture.codex_config()).unwrap();
    fixture.write_codex(&locked.replace(
        "approvals_reviewer = \"user\"",
        "approvals_reviewer = \"auto_review\"",
    ));
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(2));
    fixture.write_codex(&locked);
    fixture.run(&["undo", "--yes"]);
    assert_eq!(
        fs::read_to_string(fixture.codex_config()).unwrap(),
        original
    );
}

#[test]
fn codex_other_trusted_projects_that_loosen_settings_block_pass() {
    let fixture = Fixture::new();
    mark_git_root(&fixture.project);
    let other = fixture.project.parent().unwrap().join("other");
    fs::create_dir_all(other.join(".codex")).unwrap();
    mark_git_root(&other);
    let config = other.join(".codex/config.toml");
    fixture.write_codex(&format!(
        "[projects.\"{}\"]\ntrust_level = \"trusted\"\n",
        escaped(&other)
    ));

    // Settings that loosen nothing are not worth a warning.
    fs::write(&config, "model = \"x\"\n").unwrap();
    let output = fixture.run(&["readonly", "--agent", "codex", "--yes"]);
    assert!(says_passed(&String::from_utf8_lossy(&output.stdout)));

    for loose in [
        "sandbox_mode = \"danger-full-access\"\n",
        "approvals_reviewer = \"auto_review\"\n",
        "[mcp_servers.x]\ncommand = \"x\"\n",
        "not toml",
    ] {
        fs::write(&config, loose).unwrap();
        let output = fixture.run(&["verify"]);
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        assert_eq!(output.status.code(), Some(2), "{loose}: {text}");
        assert!(
            text.contains("INCOMPLETE") && text.contains("has its own settings"),
            "{text}"
        );
    }

    // Restricting it from its own folder settles it.
    fs::write(&config, "sandbox_mode = \"danger-full-access\"\n").unwrap();
    fixture.run_in(&other, &["readonly", "--agent", "codex", "--yes"]);
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));

    // `off` stops trusting it.
    fs::write(&config, "sandbox_mode = \"danger-full-access\"\n").unwrap();
    let output = fixture.run(&["off", "--agent", "codex", "--yes"]);
    assert!(
        says_passed(&String::from_utf8_lossy(&output.stdout)),
        "{output:?}"
    );
}

#[test]
fn codex_worktrees_of_a_trusted_project_are_checked() {
    let fixture = Fixture::new();
    let main = &fixture.project;
    let worktree = main.parent().unwrap().join("worktree");
    let link = main.join(".git/worktrees/worktree");
    mark_git_root(main);
    fs::create_dir_all(&link).unwrap();
    fs::create_dir_all(worktree.join(".codex")).unwrap();
    fs::write(link.join("commondir"), "../..\n").unwrap();
    fs::write(
        link.join("gitdir"),
        format!("{}/.git\n", worktree.display()),
    )
    .unwrap();
    fs::write(
        worktree.join(".git"),
        format!("gitdir: {}\n", link.display()),
    )
    .unwrap();
    let config = worktree.join(".codex/config.toml");
    fs::write(&config, "sandbox_mode = \"danger-full-access\"\n").unwrap();
    fixture.write_codex(&format!(
        "[projects.\"{}\"]\ntrust_level = \"trusted\"\n",
        escaped(main)
    ));

    // Restricted from the main checkout, the worktree is named.
    let output = fixture.run(&["readonly", "--agent", "codex", "--yes"]);
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(
        text.contains("INCOMPLETE") && text.contains("worktree"),
        "{text}"
    );

    // Restricted from the worktree, its own settings are changed.
    fixture.run_in(&worktree, &["readonly", "--agent", "codex", "--yes"]);
    assert!(fs::read_to_string(&config).unwrap().contains("read-only"));
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));
    assert_eq!(
        fixture.run_in(&worktree, &["verify"]).status.code(),
        Some(0)
    );
}

#[test]
fn codex_trust_on_a_subdirectory_of_a_git_root_does_not_load_its_layer() {
    let fixture = Fixture::new();
    mark_git_root(&fixture.project);
    let child = fixture.project.join("service");
    fs::create_dir_all(child.join(".codex")).unwrap();
    fs::write(
        child.join(".codex/config.toml"),
        "sandbox_mode = \"danger-full-access\"\n",
    )
    .unwrap();
    fixture.write_codex(&format!(
        "sandbox_mode = \"read-only\"\n\n[projects.\"{}\"]\ntrust_level = \"trusted\"\n",
        escaped(&child)
    ));
    let scan = serde_json::from_slice::<Value>(
        &fixture.run_in(&child, &["scan", "--all", "--json"]).stdout,
    )
    .unwrap();
    assert_eq!(
        agent(&scan, "codex")["settings"]["sandbox_mode"],
        "read-only"
    );
}

#[test]
fn codex_exec_policy_rules_are_reported_as_residual_access() {
    let fixture = Fixture::new();
    fixture.write_codex("approval_policy = \"never\"\nsandbox_mode = \"workspace-write\"\n");
    fs::create_dir_all(fixture.home.join(".codex/rules")).unwrap();
    fs::write(
        fixture.home.join(".codex/rules/default.rules"),
        "prefix_rule(pattern=[\"rm\"], decision=\"allow\")\n",
    )
    .unwrap();

    let output = fixture.run_ok(&["off", "--agent", "codex", "--yes", "--details"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("INCOMPLETE"));
    assert!(stdout.contains("default.rules"));
    assert_eq!(fixture.run(&["verify", "--details"]).status.code(), Some(2));
}

#[test]
fn restore_with_a_damaged_snapshot_file_writes_nothing() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_codex(&codex_demo(&fixture.project));
    fixture.run_ok(&["off", "--all", "--yes"]);
    let claude_applied = fs::read(fixture.claude_settings()).unwrap();
    let codex_applied = fs::read(fixture.codex_config()).unwrap();

    let snapshot = &fixture.snapshots()[0];
    let mut stored: Vec<PathBuf> = fs::read_dir(snapshot.join("files"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "bin"))
        .collect();
    stored.sort();
    let last = stored.last().unwrap();
    let mut bytes = fs::read(last).unwrap();
    bytes.extend_from_slice(b"tampered");
    fs::write(last, bytes).unwrap();

    let restore = fixture.run(&["restore", "--yes"]);
    assert_eq!(restore.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&restore.stderr).contains("integrity"));
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), claude_applied);
    assert_eq!(fs::read(fixture.codex_config()).unwrap(), codex_applied);
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn credentials_in_rules_never_reach_output_or_allowctl_state() {
    const SECRETS: &[&str] = &[
        "sk-ant-api03-RULESECRET0123456789",
        "ghp_PATHSECRET0123456789abcdefABCDEF",
        "hunter2-password-in-command",
        "TOMLLINESECRET0123456789",
    ];
    let fixture = Fixture::new();
    fixture.write_claude(
        r#"{"permissions":{
          "allow":[
            "Bash(curl -H \"Authorization: Bearer sk-ant-api03-RULESECRET0123456789\" https://api.example.com:*)",
            "Read(/srv/ghp_PATHSECRET0123456789abcdefABCDEF/**)",
            "Bash(mysql -u root -phunter2-password-in-command)"
          ],
          "ask":["WebFetch(domain:example.com)"]
        }}"#,
    );
    fixture.write_codex(&codex_demo(&fixture.project));

    let mut transcript = Vec::new();
    for args in [
        &["scan", "--all"][..],
        &["scan", "--all", "--json"],
        &["status"],
        &["status", "--json"],
        &["off", "--all", "--dry-run"],
        &["off", "--all", "--dry-run", "--json"],
        &["off", "--all", "--yes"],
        &["verify"],
        &["verify", "--json"],
        &["diff"],
        &["diff", "--json"],
    ] {
        let output = fixture.run(args);
        transcript.extend_from_slice(&output.stdout);
        transcript.extend_from_slice(&output.stderr);
    }
    // A revoke of one credential-bearing grant must not echo it either.
    fixture.run_ok(&["restore", "--yes", "--force"]);
    let scan = fixture.json(&["scan", "--all", "--json"]);
    let id = agent(&scan, "claude_code")["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["display"] == "Bash(mysql …)")
        .and_then(|rule| rule["id"].as_str())
        .unwrap()
        .to_string();
    for args in [
        &["revoke", "--grant", id.as_str(), "--dry-run"][..],
        &["revoke", "--grant", id.as_str(), "--dry-run", "--details"],
        &["revoke", "--grant", id.as_str(), "--yes", "--json"],
        &["verify", "--json"],
    ] {
        let output = fixture.run(args);
        transcript.extend_from_slice(&output.stdout);
        transcript.extend_from_slice(&output.stderr);
    }

    // A parse error must not quote the offending line.
    fixture.write_codex("[mcp_servers.x]\nenv = { TOKEN = \"TOMLLINESECRET0123456789\" \n");
    for args in [&["scan", "--all", "--json"][..], &["off", "--all", "--yes"]] {
        let output = fixture.run(args);
        transcript.extend_from_slice(&output.stdout);
        transcript.extend_from_slice(&output.stderr);
    }

    let transcript = String::from_utf8_lossy(&transcript);
    assert!(transcript.contains("Bash(curl …)"));
    let mut state_files = Vec::new();
    collect_files(&fixture.state, &mut state_files);
    for secret in SECRETS {
        assert!(!transcript.contains(secret), "{secret} leaked to output");
        for file in &state_files {
            // Snapshots hold exact prior bytes for restore; they are owner-only.
            if file.components().any(|part| part.as_os_str() == "files") {
                continue;
            }
            let contents = String::from_utf8_lossy(&fs::read(file).unwrap()).to_string();
            assert!(
                !contents.contains(secret),
                "{secret} leaked to {}",
                file.display()
            );
        }
    }
}

#[test]
fn verify_only_evaluates_the_agents_an_operation_targeted() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash"]}}"#);
    // Codex is installed but unrestricted; it is not the target.
    fixture.write_codex("approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n");

    let output = fixture.run_ok(&["off", "--agent", "claude", "--yes"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(says_passed(&stdout), "{stdout}");
    assert!(!stdout.contains("OpenAI Codex"));
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));
    assert_eq!(
        fixture.run(&["verify", "--agent", "claude"]).status.code(),
        Some(0)
    );
    let other = fixture.run(&["verify", "--agent", "codex"]);
    assert_ne!(other.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&other.stderr).contains("did not target"));

    // After an --all operation, narrowing still reports the other agent honestly.
    fixture.write_codex(&format!(
        "{}\ndefault_permissions = \":workspace\"\n",
        "approval_policy = \"never\""
    ));
    fixture.run(&["off", "--all", "--yes"]);
    assert_eq!(
        fixture.run(&["verify", "--agent", "claude"]).status.code(),
        Some(0)
    );
    assert_eq!(
        fixture.run(&["verify", "--agent", "codex"]).status.code(),
        Some(2)
    );
}

#[test]
fn claude_settings_that_act_outside_permission_rules_prevent_pass() {
    for extra in [
        r#""enableAllProjectMcpServers": true"#,
        r#""enabledMcpjsonServers": ["db"]"#,
        r#""apiKeyHelper": "/usr/local/bin/get-key""#,
    ] {
        let fixture = Fixture::new();
        fs::remove_dir_all(fixture.home.join(".codex")).unwrap();
        fixture.write_claude(&format!(
            r#"{{"permissions":{{"allow":["Bash"]}}, {extra}}}"#
        ));
        let output = fixture.run_ok(&["off", "--agent", "claude", "--yes"]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("INCOMPLETE"), "{extra}: {stdout}");
        assert_eq!(fixture.run(&["verify"]).status.code(), Some(2), "{extra}");
    }
}

#[test]
fn claude_auto_mode_is_reset_and_flagged() {
    let fixture = Fixture::new();
    fs::remove_dir_all(fixture.home.join(".codex")).unwrap();
    fixture.write_claude(r#"{"permissions":{"defaultMode":"auto"}}"#);
    let scan = fixture.json(&["scan", "--all", "--json"]);
    assert!(agent(&scan, "claude_code")["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["severity"] == "high"
            && finding["title"].as_str().unwrap().contains("'auto'")));
    fixture.run_ok(&["off", "--agent", "claude", "--yes"]);
    let user: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    assert_eq!(user["permissions"]["defaultMode"], "default");
}

#[test]
fn codex_profile_files_are_configured_not_effective_and_block_pass() {
    let fixture = Fixture::new();
    fs::remove_dir_all(fixture.home.join(".claude")).unwrap();
    fixture.write_codex("approval_policy = \"on-request\"\nsandbox_mode = \"workspace-write\"\n");
    fs::write(
        fixture.home.join(".codex/yolo.config.toml"),
        "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n",
    )
    .unwrap();

    let scan = fixture.json(&["scan", "--agent", "codex", "--json"]);
    let codex = agent(&scan, "codex");
    assert_eq!(codex["settings"]["sandbox_mode"], "workspace-write");
    let profile_rules: Vec<&Value> = codex["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|rule| rule["pool"] == "profile_override")
        .collect();
    assert_eq!(profile_rules.len(), 2);
    assert!(profile_rules
        .iter()
        .all(|rule| rule["effective"] == false && rule["scope"] == "profile"));

    let output = fixture.run_ok(&["off", "--agent", "codex", "--yes"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("INCOMPLETE"));
    assert!(stdout.contains("--profile"));
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(2));
}

#[test]
fn codex_live_web_search_is_residual_under_off_but_not_readonly() {
    let fixture = Fixture::new();
    fs::remove_dir_all(fixture.home.join(".claude")).unwrap();
    fixture.write_codex("web_search = \"live\"\napproval_policy = \"never\"\n");

    let output = fixture.run_ok(&["readonly", "--agent", "codex", "--yes"]);
    assert!(says_passed(&String::from_utf8_lossy(&output.stdout)));

    let output = fixture.run_ok(&["off", "--agent", "codex", "--yes"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("INCOMPLETE"));
    assert!(stdout.contains("web_search is live"));
}

fn gemini_demo() -> &'static str {
    r#"{
  "general": {"defaultApprovalMode": "auto_edit"},
  "security": {"folderTrust": {"enabled": false}, "disableYoloMode": false},
  "tools": {
    "allowed": ["run_shell_command(git status)", "write_file", "web_fetch", "mcp_github_search"],
    "core": ["read_file", "run_shell_command"]
  },
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["--token", "super-secret-value"],
      "trust": true,
      "env": {"GITHUB_TOKEN": "ghp_super_secret_value"}
    }
  }
}
"#
}

#[test]
fn gemini_scan_reports_trusted_mcp_without_leaking_secrets() {
    let fixture = Fixture::new();
    fixture.write_gemini(gemini_demo());

    let scan = fixture.json(&["scan", "--agent", "gemini", "--json"]);
    let gemini = agent(&scan, "gemini_cli");
    assert_eq!(gemini["installed"], true);
    assert_eq!(gemini["coverage"]["discovery"], "full");
    assert_eq!(
        gemini["max_risk"].as_str().unwrap_or("critical"),
        "critical"
    );

    let text = serde_json::to_string(&scan).unwrap();
    assert!(!text.contains("super-secret-value"));
    assert!(!text.contains("ghp_super_secret_value"));

    let grants = gemini["permissions"].as_array().unwrap();
    assert!(grants
        .iter()
        .any(|rule| rule["display"] == "mcp_server(github)"));
    assert!(grants
        .iter()
        .any(|rule| rule["display"] == "run_shell_command(git status)"));
    assert!(gemini["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["category"] == "trust_bypass"));
}

#[test]
fn gemini_off_applies_policy_verifies_and_restores() {
    let fixture = Fixture::new();
    fixture.write_gemini(gemini_demo());
    let before = fs::read(fixture.gemini_settings()).unwrap();

    fixture.run_ok(&["off", "--agent", "gemini", "--yes"]);
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(fixture.gemini_settings()).unwrap()).unwrap();
    assert_eq!(settings["general"]["defaultApprovalMode"], "default");
    assert_eq!(settings["security"]["disableYoloMode"], true);
    assert_eq!(settings["security"]["disableAlwaysAllow"], true);
    assert_eq!(settings["security"]["enablePermanentToolApproval"], false);
    assert_eq!(settings["security"]["autoAddToPolicyByDefault"], false);
    assert_eq!(settings["security"]["folderTrust"]["enabled"], true);

    let core: Vec<&str> = settings["tools"]["core"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap())
        .collect();
    assert!(core.contains(&"read_file"));
    assert!(!core.contains(&"run_shell_command"));
    assert!(settings["tools"]["allowed"].as_array().unwrap().is_empty());
    assert!(settings["policyPaths"]
        .as_array()
        .unwrap()
        .iter()
        .any(|path| path.as_str() == Some(&fixture.gemini_policy().to_string_lossy())));

    let policy = fs::read_to_string(fixture.gemini_policy()).unwrap();
    assert!(policy.starts_with("# Managed by allowctl"));
    assert!(policy.contains("toolName = [\"run_shell_command\"]"));
    assert!(policy.contains("toolName = [\"*\"]\nmcpName = \"*\""));
    assert!(!policy.contains("super-secret-value"));

    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));

    fs::write(
        fixture.gemini_policy(),
        policy.replace("priority = 999", "priority = 1"),
    )
    .unwrap();
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(2));
    fs::write(fixture.gemini_policy(), &policy).unwrap();

    fixture.run_ok(&["restore", "--yes"]);
    assert_eq!(fs::read(fixture.gemini_settings()).unwrap(), before);
    assert!(!fixture.gemini_policy().exists());
}

#[test]
fn gemini_creates_settings_and_policy_when_config_dir_exists() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.home.join(".gemini")).unwrap();

    fixture.run_ok(&["off", "--agent", "gemini", "--yes"]);

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(fixture.gemini_settings()).unwrap()).unwrap();
    assert!(settings["tools"]["core"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tool| tool.as_str() == Some("read_file")));
    assert!(fixture.gemini_policy().exists());
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));

    fixture.run_ok(&["restore", "--yes"]);
    assert!(!fixture.gemini_settings().exists());
    assert!(!fixture.gemini_policy().exists());
}

#[test]
fn gemini_readonly_keeps_network_and_denies_mcp() {
    let fixture = Fixture::new();
    fixture.write_gemini(gemini_demo());

    fixture.run_ok(&["readonly", "--agent", "gemini", "--yes"]);
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(fixture.gemini_settings()).unwrap()).unwrap();
    let allowed: Vec<&str> = settings["tools"]["allowed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap())
        .collect();
    assert_eq!(allowed, vec!["web_fetch"]);
    let policy = fs::read_to_string(fixture.gemini_policy()).unwrap();
    assert!(!policy.contains("web_fetch"));
    assert!(policy.contains("mcpName = \"*\""));
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));
}

fn gemini_user_policy_rules(scan: &Value) -> Vec<(String, String, bool)> {
    agent(scan, "gemini_cli")["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|rule| {
            rule["source_path"]
                .as_str()
                .is_some_and(|path| path.ends_with("mine.toml"))
        })
        .map(|rule| {
            (
                rule["display"].as_str().unwrap().to_string(),
                rule["effect"].as_str().unwrap().to_string(),
                rule["effective"].as_bool().unwrap(),
            )
        })
        .collect()
}

fn write_user_gemini_policy(fixture: &Fixture) -> PathBuf {
    let dir = fixture.home.join(".gemini").join("policies");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("mine.toml"),
        "[[rule]]\ntoolName = \"web_fetch\"\ndecision = \"deny\"\npriority = 500\n",
    )
    .unwrap();
    dir
}

fn gemini_policy_paths(fixture: &Fixture) -> Vec<String> {
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(fixture.gemini_settings()).unwrap()).unwrap();
    settings["policyPaths"]
        .as_array()
        .map(|paths| {
            paths
                .iter()
                .map(|path| path.as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn gemini_lockdown_keeps_loading_the_user_policy_directory() {
    let fixture = Fixture::new();
    fixture.write_gemini(gemini_demo());
    let dir = write_user_gemini_policy(&fixture);

    fixture.run_ok(&["readonly", "--agent", "gemini", "--yes"]);
    let paths = gemini_policy_paths(&fixture);
    assert!(
        paths.contains(&dir.to_string_lossy().to_string()),
        "{paths:?}"
    );
    assert!(paths.contains(&fixture.gemini_policy().to_string_lossy().to_string()));

    let scan = fixture.json(&["scan", "--agent", "gemini", "--json"]);
    let rules = gemini_user_policy_rules(&scan);
    assert!(
        rules
            .iter()
            .any(|(display, effect, effective)| display.contains("web_fetch")
                && effect == "deny"
                && *effective),
        "{rules:?}"
    );
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));

    // Dropping the directory again must fail verification.
    let mut settings: Value =
        serde_json::from_str(&fs::read_to_string(fixture.gemini_settings()).unwrap()).unwrap();
    settings["policyPaths"] = serde_json::json!([fixture.gemini_policy()]);
    fs::write(fixture.gemini_settings(), settings.to_string()).unwrap();
    assert_ne!(fixture.run(&["verify"]).status.code(), Some(0));
}

#[test]
fn gemini_scan_skips_user_policy_directory_hidden_by_policy_paths() {
    let fixture = Fixture::new();
    let policy = fixture.gemini_policy();
    fixture.write_gemini(&format!(
        r#"{{"policyPaths": [{}]}}"#,
        serde_json::to_string(&policy.to_string_lossy()).unwrap()
    ));
    write_user_gemini_policy(&fixture);

    let scan = fixture.json(&["scan", "--agent", "gemini", "--json"]);
    assert!(gemini_user_policy_rules(&scan).is_empty());
    assert!(agent(&scan, "gemini_cli")["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning
            .as_str()
            .unwrap()
            .contains("is not loaded by Gemini")));

    // A settings file left with only allowctl's path gets the directory back.
    fixture.run_ok(&["off", "--agent", "gemini", "--yes"]);
    let scan = fixture.json(&["scan", "--agent", "gemini", "--json"]);
    assert!(!gemini_user_policy_rules(&scan).is_empty());
}

#[test]
fn gemini_lockdown_respects_user_chosen_policy_paths() {
    let fixture = Fixture::new();
    let custom = fixture.home.join("custom-policy.toml");
    fs::write(
        &custom,
        "[[rule]]\ntoolName = \"glob\"\ndecision = \"deny\"\npriority = 10\n",
    )
    .unwrap();
    fixture.write_gemini(&format!(
        r#"{{"policyPaths": [{}]}}"#,
        serde_json::to_string(&custom.to_string_lossy()).unwrap()
    ));
    let dir = write_user_gemini_policy(&fixture);

    fixture.run_ok(&["off", "--agent", "gemini", "--yes"]);
    let paths = gemini_policy_paths(&fixture);
    assert!(
        !paths.contains(&dir.to_string_lossy().to_string()),
        "{paths:?}"
    );
    assert!(paths.contains(&custom.to_string_lossy().to_string()));
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));
}

#[test]
fn gemini_project_settings_require_folder_trust() {
    let fixture = Fixture::new();
    fixture.write_gemini(r#"{"security":{"folderTrust":{"enabled":true}}}"#);
    let project_settings = fixture.project.join(".gemini/settings.json");
    fs::create_dir_all(project_settings.parent().unwrap()).unwrap();
    fs::write(
        &project_settings,
        r#"{"tools":{"allowed":["write_file"]},"mcpServers":{"local":{"command":"local-server"}}}"#,
    )
    .unwrap();

    let untrusted = fixture.json(&["scan", "--agent", "gemini", "--json"]);
    let untrusted = agent(&untrusted, "gemini_cli");
    assert!(!untrusted["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["display"] == "write_file"));

    fs::write(
        fixture.gemini_trusted_folders(),
        format!(
            "// Gemini allows comments here\n{{\"{}\": \"TRUST_FOLDER\"}}",
            escaped(&fixture.project)
        ),
    )
    .unwrap();
    let trusted = fixture.json(&["scan", "--agent", "gemini", "--json"]);
    let trusted = agent(&trusted, "gemini_cli");
    assert!(trusted["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["display"] == "write_file"));
    assert!(trusted["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["display"] == "mcp_server(local)"));
}

#[test]
fn gemini_revoke_denies_the_selected_server_without_changing_approval_mode() {
    let fixture = Fixture::new();
    fixture.write_gemini(gemini_demo());
    let scan = fixture.json(&["scan", "--agent", "gemini", "--json"]);
    let id = grant_id(&scan, "mcp_server(github)");

    fixture.run_ok(&["revoke", "--grant", &id, "--yes"]);
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(fixture.gemini_settings()).unwrap()).unwrap();
    assert_eq!(settings["general"]["defaultApprovalMode"], "auto_edit");
    let policy = fs::read_to_string(fixture.gemini_policy()).unwrap();
    assert!(policy.contains("mcpName = \"github\""));
    let scan = fixture.json(&["scan", "--agent", "gemini", "--json"]);
    let rules = agent(&scan, "gemini_cli")["permissions"]
        .as_array()
        .unwrap()
        .clone();
    assert!(rules
        .iter()
        .any(|rule| { rule["display"] == "mcp_github_search" && rule["effective"] == false }));
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));
}

fn markdown_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read skills dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            markdown_files(&path, files);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("md") {
            files.push(path);
        }
    }
}

/// Every `allowctl <command> --flag` in the shipped Agent Skill must exist, so
/// an agent following the skill never runs a command the CLI rejects.
#[test]
fn skill_commands_use_existing_flags() {
    let skills = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../skills");
    let mut files = Vec::new();
    markdown_files(&skills, &mut files);
    assert!(!files.is_empty());

    let fixture = Fixture::new();
    let mut help: std::collections::HashMap<String, String> = Default::default();
    let mut checked = 0;
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        let mut in_fence = false;
        for line in text.lines() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            // Commands live in fenced blocks or inline code spans, not prose.
            let usages: Vec<&str> = if in_fence {
                vec![line]
            } else {
                line.split('`').skip(1).step_by(2).collect()
            };
            for usage in usages {
                let Some(rest) = usage.trim().strip_prefix("allowctl ") else {
                    continue;
                };
                let mut words = rest.split_whitespace();
                let Some(command) = words.next().filter(|word| !word.starts_with('-')) else {
                    continue;
                };
                let command = command.trim_matches(|ch: char| !ch.is_ascii_alphanumeric());
                let text = help.entry(command.to_string()).or_insert_with(|| {
                    let output = fixture.run(&[command, "--help"]);
                    assert!(
                        output.status.success(),
                        "{}: unknown command `allowctl {command}`",
                        file.display()
                    );
                    String::from_utf8_lossy(&output.stdout).into_owned()
                });
                let flags = words.flat_map(|word| {
                    word.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '-'))
                        .filter(|part| part.starts_with("--") && part.len() > 2)
                });
                for flag in flags {
                    assert!(
                        text.contains(&format!("{flag} ")) || text.contains(&format!("{flag}\n")),
                        "{}: `allowctl {command}` has no {flag}",
                        file.display()
                    );
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 10, "only {checked} flags checked");
}

#[cfg(unix)]
#[test]
fn home_reached_through_a_symlink_is_edited_once() {
    use std::os::unix::fs::symlink;

    // HOME names the home directory through a symbolic link while the working
    // directory is its real path, as with `/var` and `/private/var` on macOS.
    // The user and project settings are then one file and must be edited once.
    let fixture = Fixture::new();
    let original = r#"{"theme":"dark","permissions":{"allow":["Bash(rm:*)","Write"]}}"#;
    fixture.write_claude(original);
    let alias = fixture.home.parent().unwrap().join("home-alias");
    symlink(&fixture.home, &alias).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_allowctl"))
            .args(args)
            .current_dir(&fixture.home)
            .env("HOME", &alias)
            .env("CLAUDE_CONFIG_DIR", alias.join(".claude"))
            .env("CODEX_HOME", alias.join(".codex"))
            .env("CLAUDE_JSON_PATH", alias.join(".claude.json"))
            .env("GEMINI_CLI_HOME", &alias)
            .env("ALLOWCTL_HOME", &fixture.state)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run allowctl")
    };

    let output = run(&["off", "--agent", "claude", "--yes"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{stdout}");
    assert!(says_passed(&stdout), "{stdout}");

    let settings: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    let deny = settings["permissions"]["deny"].as_array().unwrap();
    assert!(deny.iter().any(|rule| rule == "Bash"));
    assert!(deny.iter().any(|rule| rule == "Write"));
    assert!(settings["permissions"]["allow"]
        .as_array()
        .is_none_or(|allow| allow.is_empty()));
    assert_eq!(run(&["verify"]).status.code(), Some(0));
}

#[test]
fn unsupported_agents_are_reported_but_never_read_or_modified() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    let cursor_config = fixture.home.join(".cursor").join("cli-config.json");
    fs::create_dir_all(cursor_config.parent().unwrap()).expect("cursor dir");
    let cursor_contents = r#"{"permissions":{"allow":["Shell(rm)"],"deny":[]}}"#;
    fs::write(&cursor_config, cursor_contents).expect("cursor config");
    fs::create_dir_all(fixture.home.join(".grok")).expect("grok dir");

    let scan = fixture.json(&["scan", "--all", "--json"]);
    let unsupported = scan["unsupported_agents"].as_array().expect("unsupported");
    let ids: Vec<&str> = unsupported
        .iter()
        .map(|agent| agent["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["cursor", "grok"]);
    // Only the location is reported, never the agent's own rules.
    assert!(!scan.to_string().contains("Shell(rm)"));

    let human = fixture.run_ok(&["scan", "--details"]);
    let human = String::from_utf8_lossy(&human.stdout);
    assert!(human.contains("Other agents found (not supported"));
    assert!(human.contains("Cursor"));
    assert!(human.contains("2 unsupported agent(s) found"));

    let status = fixture.run_ok(&["status", "--details"]);
    let status = String::from_utf8_lossy(&status.stdout);
    assert!(status.contains("permissions were not checked: Cursor, Grok Build."));

    // Naming one agent scans only that agent.
    let claude_only = fixture.json(&["scan", "--agent", "claude", "--json"]);
    assert_eq!(claude_only["unsupported_agents"], serde_json::json!([]));

    fixture.run(&["off", "--all", "--yes", "--details"]);
    let verify = fixture.run(&["verify", "--details"]);
    let verify_human = String::from_utf8_lossy(&verify.stdout);
    assert!(
        verify_human.contains("Not checked (unsupported): Cursor, Grok Build"),
        "{verify_human}"
    );
    let verify_json = fixture.run(&["verify", "--json"]);
    let verify_json: Value = serde_json::from_slice(&verify_json.stdout).expect("verify json");
    assert_eq!(verify_json["unsupported_agents"][0]["id"], "cursor");

    assert_eq!(fs::read_to_string(&cursor_config).unwrap(), cursor_contents);
}

const CODEX_OPEN: &str = "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n";

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn claude_powershell_is_denied_like_bash() {
    for profile in ["off", "readonly"] {
        let fixture = Fixture::new();
        fixture.write_claude(
            r#"{"env":{"CLAUDE_CODE_USE_POWERSHELL_TOOL":"1"},"permissions":{"allow":["PowerShell","PowerShell(rm:*)","Workflow"]}}"#,
        );
        let output = fixture.run_ok(&[profile, "--agent", "claude", "--yes"]);
        assert!(says_passed(&stdout(&output)), "{}", stdout(&output));

        let claude: Value =
            serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
        assert_eq!(claude["permissions"]["allow"], serde_json::json!([]));
        let deny = claude["permissions"]["deny"].as_array().unwrap();
        assert!(deny.iter().any(|rule| rule == "PowerShell"));
        assert!(deny.iter().any(|rule| rule == "Workflow"));

        // Access that comes back after the apply must fail verification.
        fixture.write_claude(r#"{"permissions":{"allow":["PowerShell"]}}"#);
        let verify = fixture.run(&["verify"]);
        assert_eq!(verify.status.code(), Some(2));
        assert!(stdout(&verify).contains("FAIL"));
    }
}

#[test]
fn claude_allow_rule_for_an_unknown_tool_prevents_a_pass() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["FutureShell","TaskList"]}}"#);
    fixture.run_ok(&["off", "--agent", "claude", "--yes"]);
    let verify = fixture.run(&["verify"]);
    assert_eq!(verify.status.code(), Some(2));
    let text = stdout(&verify);
    assert!(text.contains("INCOMPLETE") && !says_passed(&text));
    assert!(text.contains("FutureShell"));
    // Known harmless tools stay quiet.
    assert!(!text.contains("TaskList"));
}

#[test]
fn claude_settings_with_invalid_types_are_refused_and_never_pass() {
    let invalid = [
        r#"{"permissions":{"allow":"Bash"}}"#,
        r#"{"permissions":{"deny":[1]}}"#,
        r#"{"permissions":[]}"#,
        r#"{"permissions":{"defaultMode":1}}"#,
        r#"{"env":"x"}"#,
    ];
    for contents in invalid {
        let fixture = Fixture::new();
        fixture.write_claude(contents);
        let output = fixture.run(&["off", "--agent", "claude", "--yes"]);
        assert_eq!(output.status.code(), Some(1), "{contents}");
        assert!(stderr(&output).contains("must be"), "{contents}");
        assert_eq!(
            fs::read_to_string(fixture.claude_settings()).unwrap(),
            contents
        );
    }

    // The same damage after a clean apply must not keep passing.
    let fixture = Fixture::new();
    fixture.write_claude("{}");
    fixture.run_ok(&["off", "--agent", "claude", "--yes"]);
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));
    let mut claude: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    claude["permissions"]["allow"] = Value::from("Bash");
    fixture.write_claude(&claude.to_string());
    let verify = fixture.run(&["verify"]);
    assert_eq!(verify.status.code(), Some(2));
    assert!(!says_passed(&stdout(&verify)));
}

#[test]
fn claude_command_settings_prevent_a_pass() {
    for key in ["statusLine", "awsAuthRefresh", "apiKeyHelper"] {
        let fixture = Fixture::new();
        fixture.write_claude(&format!(r#"{{"{key}":"run-me"}}"#));
        fixture.run_ok(&["off", "--agent", "claude", "--yes"]);
        let verify = fixture.run(&["verify"]);
        assert_eq!(verify.status.code(), Some(2), "{key}");
        assert!(stdout(&verify).contains("INCOMPLETE"), "{key}");
        assert!(stdout(&verify).contains(key), "{key}");
    }
}

#[test]
fn restore_works_after_reapplying_the_same_profile() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_codex(CODEX_OPEN);
    fixture.run_ok(&["off", "--all", "--yes"]);
    fixture.run_ok(&["off", "--all", "--yes"]);
    fixture.run_ok(&["restore", "--yes"]);
    assert_eq!(
        fs::read_to_string(fixture.claude_settings()).unwrap(),
        CLAUDE_DEMO
    );
    assert_eq!(
        fs::read_to_string(fixture.codex_config()).unwrap(),
        CODEX_OPEN
    );
}

#[test]
fn repeated_restore_unwinds_chained_profiles_then_stops() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_codex(CODEX_OPEN);
    fixture.run_ok(&["readonly", "--all", "--yes"]);
    let readonly = fs::read(fixture.claude_settings()).unwrap();
    fixture.run_ok(&["off", "--all", "--yes"]);

    let first = fixture.run_ok(&["restore", "--yes"]);
    assert!(stdout(&first).contains("Another change (readonly)"));
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), readonly);

    let second = fixture.run_ok(&["restore", "--yes"]);
    assert!(!stdout(&second).contains("Another change"));
    assert_eq!(
        fs::read_to_string(fixture.claude_settings()).unwrap(),
        CLAUDE_DEMO
    );
    assert_eq!(
        fs::read_to_string(fixture.codex_config()).unwrap(),
        CODEX_OPEN
    );

    let third = fixture.run(&["restore", "--yes"]);
    assert_eq!(third.status.code(), Some(1));
    assert!(stderr(&third).contains("nothing left to undo"));
}

/// The first change here is one the later `off` relies on, so taking only it back
/// would loosen `off`.
#[test]
fn undoing_an_older_change_never_loosens_a_later_one() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_BYPASS);
    fixture.run_ok(&["readonly", "--agent", "claude", "--yes"]);
    let first = snapshot_ids(&fixture)[0].clone();
    fixture.run_ok(&["off", "--agent", "claude", "--yes"]);
    let locked = fs::read_to_string(fixture.claude_settings()).unwrap();

    let refused = fixture.run(&["undo", "--snapshot", &first, "--yes"]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("A later change (off) is still in place"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(
        fs::read_to_string(fixture.claude_settings()).unwrap(),
        locked
    );
    fixture.run_ok(&["verify"]);

    // By force it goes back anyway, and says what that cost.
    let forced = stdout(&fixture.run_ok(&["undo", "--snapshot", &first, "--force", "--yes"]));
    assert!(
        forced.contains("overwrote a later change (off)"),
        "{forced}"
    );
    assert_eq!(
        fs::read_to_string(fixture.claude_settings()).unwrap(),
        CLAUDE_BYPASS
    );
    assert!(stderr(&fixture.run(&["undo", "--yes"])).contains("nothing left to undo"));
}

/// What modBOARD's undo buttons do.
#[test]
fn undoing_one_change_leaves_a_later_lock_in_place() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"permissions":{"allow":["Bash(find:*)","Bash(ls:*)"]}}"#);
    let codex = format!(
        "[projects.\"{}/gone\"]\ntrust_level = \"trusted\"\n",
        escaped(&fixture.project)
    );
    fixture.write_codex(&codex);
    let id = id_shown_as(&fixture, "Bash(find:*)");
    let asked = fixture.json(&["revoke", "--ask", "--grant", &id, "--yes", "--json"]);
    let tidied = fixture.json(&["tidy", "--yes", "--json"]);
    fixture.run_ok(&["readonly", "--yes"]);

    for change in [&asked, &tidied] {
        let snapshot = change["snapshot_id"].as_str().unwrap();
        let undone = stdout(&fixture.run_ok(&["undo", "--snapshot", snapshot, "--yes"]));
        assert!(
            undone.contains("Another change (readonly) is still in place"),
            "{undone}"
        );
        // allowctl's own later change is not somebody's edit.
        assert!(!undone.contains("edits made since"), "{undone}");
        assert!(says_passed(&stdout(&fixture.run_ok(&["verify"]))));
        let again = fixture.run(&["undo", "--snapshot", snapshot, "--yes"]);
        assert!(stderr(&again).contains("already undone"));
    }
    assert!(fs::read_to_string(fixture.codex_config())
        .unwrap()
        .contains("/gone"));

    fixture.run_ok(&["undo", "--yes"]);
    let claude: Value =
        serde_json::from_str(&fs::read_to_string(fixture.claude_settings()).unwrap()).unwrap();
    let allow = claude["permissions"]["allow"].as_array().unwrap();
    assert_eq!(allow.len(), 2, "{claude}");
    assert!(claude["permissions"].get("deny").is_none(), "{claude}");
    let codex = fs::read_to_string(fixture.codex_config()).unwrap();
    assert!(
        codex.contains("/gone") && !codex.contains("sandbox_mode"),
        "{codex}"
    );
}

/// The copies can hold secrets, so they go once nothing needs them.
#[test]
fn undo_deletes_the_saved_copies_it_no_longer_needs() {
    let fixture = Fixture::new();
    fixture.write_claude(r#"{"env":{"KEY":"hunter2"},"permissions":{"allow":["Bash"]}}"#);
    fixture.run_ok(&["readonly", "--agent", "claude", "--yes"]);
    fixture.run_ok(&["off", "--agent", "claude", "--yes"]);
    let kept = |fixture: &Fixture| {
        fixture
            .snapshots()
            .iter()
            .filter(|snapshot| snapshot.join("files").is_dir())
            .count()
    };
    assert_eq!(kept(&fixture), 2);
    fixture.run_ok(&["undo", "--yes"]);
    assert_eq!(kept(&fixture), 1);
    fixture.run_ok(&["undo", "--yes"]);
    assert_eq!(kept(&fixture), 0);
}

#[test]
fn a_change_to_a_shared_project_file_says_so() {
    let fixture = Fixture::new();
    fixture.write_claude("{}");
    fs::create_dir_all(fixture.project.join(".claude")).unwrap();
    fs::write(
        fixture.project.join(".claude/settings.json"),
        "{\n    \"permissions\": {\n        \"allow\": [\n            \"Bash(make:*)\"\n        ]\n    }\n}\n",
    )
    .unwrap();
    let id = id_shown_as(&fixture, "Bash(make:*)");
    let plan = stdout(&fixture.run_ok(&["revoke", "--grant", &id, "--yes"]));
    assert!(plan.contains("is part of this project"), "{plan}");
    // Its layout stays, so the difference in git is only the change.
    let text = fs::read_to_string(fixture.project.join(".claude/settings.json")).unwrap();
    assert!(
        text.contains("\n    \"permissions\": {\n        \"allow\""),
        "{text}"
    );
}

fn id_shown_as(fixture: &Fixture, display: &str) -> String {
    let scan = fixture.json(&["scan", "--json"]);
    scan["agents"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|agent| agent["permissions"].as_array().unwrap())
        .find(|rule| rule["display"] == display)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}

fn snapshot_ids(fixture: &Fixture) -> Vec<String> {
    let mut ids: Vec<String> = fixture
        .snapshots()
        .iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    ids.sort();
    ids
}

#[cfg(unix)]
#[test]
fn closed_stdout_does_not_crash_or_change_the_outcome() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    for args in [
        &["scan"][..],
        &["scan", "--json"],
        &["completions", "bash"],
        &["off", "--agent", "claude", "--yes"],
    ] {
        let (reader, writer) = std::os::unix::net::UnixStream::pair().expect("socket pair");
        drop(reader);
        let output = Command::new(env!("CARGO_BIN_EXE_allowctl"))
            .args(args)
            .current_dir(&fixture.project)
            .env("HOME", &fixture.home)
            .env("CLAUDE_CONFIG_DIR", fixture.home.join(".claude"))
            .env("CODEX_HOME", fixture.home.join(".codex"))
            .env("CLAUDE_JSON_PATH", fixture.home.join(".claude.json"))
            .env("GEMINI_CLI_HOME", &fixture.home)
            .env("ALLOWCTL_HOME", &fixture.state)
            .stdout(std::os::fd::OwnedFd::from(writer))
            .stderr(std::process::Stdio::piped())
            .output()
            .expect("run allowctl");
        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?}: {}",
            stderr(&output)
        );
        assert_eq!(stderr(&output), "", "{args:?}");
    }
    let claude = fs::read_to_string(fixture.claude_settings()).unwrap();
    assert!(claude.contains("\"disable\""));
}
