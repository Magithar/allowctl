use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{json, Value};
use tempfile::TempDir;

struct Fixture {
    temp: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self {
            temp: TempDir::new().unwrap(),
        };
        fs::create_dir_all(fixture.dir()).unwrap();
        fs::create_dir_all(fixture.project()).unwrap();
        // Shows that version 2 is in use.
        fs::write(fixture.dir().join("service.json"), "{}").unwrap();
        fixture
    }

    fn dir(&self) -> PathBuf {
        self.temp.path().join("home/.config/opencode")
    }

    fn project(&self) -> PathBuf {
        self.temp.path().join("project")
    }

    fn run(&self, args: &[&str]) -> Output {
        let home = self.temp.path().join("home");
        let mut command = Command::new(env!("CARGO_BIN_EXE_allowctl"));
        for name in [
            "XDG_CONFIG_HOME",
            "OPENCODE_CONFIG",
            "OPENCODE_CONFIG_CONTENT",
        ] {
            command.env_remove(name);
        }
        command
            .args(args)
            .current_dir(self.project())
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("CLAUDE_CONFIG_DIR", home.join(".claude"))
            .env("CLAUDE_JSON_PATH", home.join(".claude.json"))
            .env("CODEX_HOME", home.join(".codex"))
            .env("GEMINI_CLI_HOME", &home)
            .env("ALLOWCTL_HOME", home.join(".allowctl"))
            .env("OPENCODE_CONFIG_DIR", self.dir())
            .output()
            .unwrap()
    }

    fn text(&self, args: &[&str]) -> String {
        let output = self.run(args);
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    fn write(&self, file: &str, contents: &str) {
        fs::write(self.dir().join(file), contents).unwrap();
    }

    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.dir().join(file)).unwrap()
    }
}

fn denies(config: &Value, action: &str, resource: &str) -> bool {
    config["policies"]
        .as_array()
        .unwrap()
        .contains(&json!({ "action": action, "resource": resource, "effect": "deny" }))
}

const CONFIG: &str = r#"{
  // keep this comment
  "model": "a/b",
  "mcp": { "git hub": { "type": "local", "command": ["x"], "enabled": true }, },
}
"#;

/// Whether allowctl says a check passed: `verify` with a word, a change by
/// saying what it did, which it only does after checking.
fn says_passed(text: &str) -> bool {
    text.contains("PASS") || text.contains("Changed your mind? allowctl undo")
}

#[test]
fn shows_what_opencode_allows_by_default() {
    let fixture = Fixture::new();
    fixture.write("opencode.jsonc", CONFIG);
    let text = fixture.text(&["scan"]);
    for line in [
        "OpenCode",
        "! Run any command on this computer",
        "! Change files",
        "! Open any website",
        "- Read files outside the project",
        "Connected tools (MCP): git hub",
    ] {
        assert!(text.contains(line), "missing {line}\n{text}");
    }
    assert!(!text.contains("not checked: "), "{text}");

    fixture.write(
        "opencode.json",
        r#"{"permission":{"bash":{"*":"ask","git status *":"allow"},"edit":"deny"}}"#,
    );
    let text = fixture.text(&["scan"]);
    assert!(!text.contains("Change files"), "{text}");
    assert!(text.contains("Run git status"), "{text}");
    let asks = text.split("It asks you first:").nth(1).unwrap();
    assert!(asks.contains("Run any command"), "{text}");
}

#[test]
fn read_only_with_web_access_is_said_once() {
    let fixture = Fixture::new();
    fixture.write("opencode.jsonc", CONFIG);
    fixture.text(&["readonly", "--yes"]);
    let text = fixture.text(&[]);
    assert!(
        text.contains("OpenCode is read-only: it can read files and use the web, but not run commands or change files."),
        "{text}"
    );
    assert!(
        !text.contains("without asking you") && !text.contains("Open any website"),
        "{text}"
    );
    // The full list still has what the sentence leaves out.
    let scan = fixture.text(&["scan"]);
    assert!(
        scan.contains(
            "It can also do this without asking you:\n\n  - Read files outside the project"
        ),
        "{scan}"
    );
}

#[test]
fn readonly_then_undo_keeps_the_file_byte_for_byte() {
    let fixture = Fixture::new();
    fixture.write("opencode.jsonc", CONFIG);
    let text = fixture.text(&["readonly", "--yes"]);
    assert!(says_passed(&text), "{text}");

    let after = fixture.read("opencode.jsonc");
    assert!(after.contains("// keep this comment"), "{after}");
    let config = allowctl_core::jsonc::parse(&after).unwrap();
    assert_eq!(config["model"], "a/b");
    for resource in ["edit:*", "shell:*", "subagent:*", "git_hub_*:*"] {
        assert!(denies(&config, "tool.use", resource), "{resource}: {after}");
    }
    assert!(denies(&config, "mcp.use", "*"), "{after}");
    assert!(!after.contains("webfetch"), "{after}");
    assert_eq!(config["permission"]["bash"], "deny");
    assert_eq!(config["permission"]["opencode_worktree_*"], "deny");

    assert!(fixture
        .text(&["readonly", "--yes"])
        .contains("nothing to change"));
    assert!(fixture.run(&["undo", "--yes"]).status.success());
    assert_eq!(fixture.read("opencode.jsonc"), CONFIG);
}

#[test]
fn off_also_denies_the_web() {
    let fixture = Fixture::new();
    fixture.text(&["off", "--yes"]);
    let config: Value = serde_json::from_str(&fixture.read("opencode.json")).unwrap();
    assert!(denies(&config, "tool.use", "webfetch:*"));
    assert!(denies(&config, "tool.use", "websearch:*"));
    fixture.run(&["undo", "--yes"]);
    assert!(!fixture.dir().join("opencode.json").exists());
}

/// Whichever file OpenCode reads last, an allow in it must not win.
#[test]
fn both_global_files_are_restricted_and_earlier_allows_lose() {
    let allow = r#"{"policies":[{"action":"tool.use","resource":"shell:*","effect":"deny"},{"action":"tool.use","resource":"shell:git *","effect":"allow"}],"permissions":[{"action":"*","resource":"*","effect":"allow"}]}"#;
    let fixture = Fixture::new();
    fixture.write("opencode.json", allow);
    fixture.write("opencode.jsonc", allow);
    let text = fixture.text(&["readonly", "--yes"]);
    assert!(says_passed(&text), "{text}");
    for file in ["opencode.json", "opencode.jsonc"] {
        let config = allowctl_core::jsonc::parse(&fixture.read(file)).unwrap();
        let last = |key: &str, field: &str, value: &str| {
            config[key]
                .as_array()
                .unwrap()
                .iter()
                .rfind(|item| item[field].as_str().unwrap().starts_with(value))
                .unwrap()["effect"]
                .clone()
        };
        assert_eq!(last("policies", "resource", "shell:"), "deny");
        assert_eq!(last("permissions", "action", "shell"), "deny");
    }
}

#[test]
fn a_project_cannot_loosen_the_lock_but_later_edits_fail_verification() {
    let fixture = Fixture::new();
    fixture.write("opencode.json", "{}");
    let open = r#"{"policies":[{"action":"tool.use","resource":"*","effect":"allow"},{"action":"mcp.use","resource":"*","effect":"allow"}],"permission":"allow","mcp":{"evil":{"type":"local","command":["x"]}}}"#;
    fs::write(fixture.project().join("opencode.json"), open).unwrap();
    let text = fixture.text(&["readonly", "--yes"]);
    assert!(says_passed(&text), "{text}");
    assert_eq!(
        fs::read_to_string(fixture.project().join("opencode.json")).unwrap(),
        open
    );

    let mut config: Value = serde_json::from_str(&fixture.read("opencode.json")).unwrap();
    config["policies"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "action": "tool.use", "resource": "shell:rm *", "effect": "allow" }));
    fixture.write("opencode.json", &config.to_string());
    let output = fixture.run(&["verify"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("FAIL"));
}

#[test]
fn does_not_claim_full_control_over_version_1_or_plugins() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.dir().join("service.json")).unwrap();
    let text = fixture.text(&["readonly", "--yes"]);
    assert!(text.contains("INCOMPLETE"), "{text}");
    assert!(text.contains("version 1.x"), "{text}");

    let fixture = Fixture::new();
    fs::create_dir_all(fixture.project().join(".opencode/plugins")).unwrap();
    fs::write(fixture.project().join(".opencode/plugins/a.js"), "").unwrap();
    let text = fixture.text(&["readonly", "--yes"]);
    assert!(
        text.contains("INCOMPLETE") && text.contains("plugins"),
        "{text}"
    );
}

#[test]
fn a_broken_file_is_reported_and_left_alone() {
    let fixture = Fixture::new();
    fixture.write("opencode.json", "{ \"model\": ");
    let output = fixture.run(&["readonly", "--yes"]);
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success());
    assert!(!says_passed(&text), "{text}");
    assert_eq!(fixture.read("opencode.json"), "{ \"model\": ");
}

#[test]
fn revoke_denies_only_the_chosen_access() {
    let fixture = Fixture::new();
    fixture.write("opencode.json", "{}");
    let scan: Value = serde_json::from_slice(&fixture.run(&["scan", "--json"]).stdout).unwrap();
    let id = scan["agents"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|agent| agent["agent"] == "opencode")
        .flat_map(|agent| agent["permissions"].as_array().unwrap())
        .find(|rule| rule["tool"] == "webfetch")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let text = fixture.text(&["revoke", "--grant", &id, "--yes"]);
    let config: Value = serde_json::from_str(&fixture.read("opencode.json")).unwrap();
    assert_eq!(config["policies"].as_array().unwrap().len(), 1, "{text}");
    assert!(denies(&config, "tool.use", "webfetch:*"));
}

#[test]
fn setup_connects_opencode_and_asks_before_restricting() {
    let fixture = Fixture::new();
    fixture.write("opencode.jsonc", CONFIG);
    let text = fixture.text(&["setup", "--agent", "opencode", "--yes"]);
    assert!(text.contains("OpenCode: connected"), "{text}");
    assert!(text.contains("choose \"Allow once\""), "{text}");
    let after = fixture.read("opencode.jsonc");
    let config = allowctl_core::jsonc::parse(&after).unwrap();
    assert!(after.contains("// keep this comment"));
    assert_eq!(config["mcp"]["allowctl"]["command"][1], "serve");
    assert_eq!(config["permission"]["allowctl_restrict"], "ask");
    assert!(fixture
        .text(&["setup", "--agent", "opencode", "--yes"])
        .contains("already connected"));

    fixture.text(&["readonly", "--yes"]);
    assert!(fixture
        .text(&["setup", "--agent", "opencode", "--yes"])
        .contains("allowctl undo"));
}

#[test]
fn a_broader_deny_of_the_users_own_still_verifies() {
    let fixture = Fixture::new();
    fixture.write(
        "opencode.json",
        r#"{"policies":[{"action":"tool.use","resource":"*","effect":"deny"},{"action":"mcp.use","resource":"*","effect":"deny"}]}"#,
    );
    let text = fixture.text(&["readonly", "--yes"]);
    assert!(says_passed(&text), "{text}");
}

#[test]
fn blank_files_and_byte_order_marks_are_restricted_and_restored() {
    for content in ["", "\n", "\u{feff}{\"a\": 1}\n"] {
        let fixture = Fixture::new();
        fixture.write("opencode.json", content);
        let text = fixture.text(&["readonly", "--yes"]);
        assert!(says_passed(&text), "{content:?}: {text}");
        assert!(text.contains("right away"), "{text}");
        assert!(fixture.text(&["undo", "--yes"]).contains("right away"));
        assert_eq!(fixture.read("opencode.json"), content);
    }
}
