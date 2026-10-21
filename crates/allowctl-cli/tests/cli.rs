use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use serde_json::Value;
use tempfile::TempDir;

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

    fn write_claude(&self, contents: &str) {
        fs::write(self.claude_settings(), contents).expect("write claude settings");
    }

    fn write_codex(&self, contents: &str) {
        fs::write(self.codex_config(), contents).expect("write codex config");
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in(&self.project, args)
    }

    fn run_in(&self, dir: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_allowctl"))
            .args(args)
            .current_dir(dir)
            .env("HOME", &self.home)
            .env("CLAUDE_CONFIG_DIR", self.home.join(".claude"))
            .env("CODEX_HOME", self.home.join(".codex"))
            .env("CLAUDE_JSON_PATH", self.home.join(".claude.json"))
            .env("ALLOWCTL_HOME", &self.state)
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
        project.display()
    )
}

fn grant_id(scan: &Value, raw: &str) -> String {
    scan["agents"]
        .as_array()
        .expect("agents")
        .iter()
        .flat_map(|agent| agent["permissions"].as_array().expect("permissions"))
        .find(|rule| rule["raw"] == raw && rule["effective"] == true)
        .and_then(|rule| rule["id"].as_str())
        .unwrap_or_else(|| panic!("grant {raw} not found"))
        .to_string()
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
        .any(|rule| rule["raw"] == "Bash(ls:*)"));
    assert!(codex["permissions"]
        .as_array()
        .expect("codex permissions")
        .iter()
        .any(|rule| rule["tool"] == "mcp_server" && rule["raw"] == "demo"));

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

    let output = fixture.run_ok(&["off", "--all", "--dry-run"]);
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

    let output = fixture.run_ok(&["off", "--all", "--yes"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("PASS"));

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

    let codex = fs::read_to_string(fixture.codex_config()).unwrap();
    assert!(codex.contains("approval_policy = \"untrusted\""));
    assert!(codex.contains("sandbox_mode = \"read-only\""));
    assert!(codex.contains("network_access = false"));
    assert!(!codex.contains("writable_roots"));
    assert!(codex.contains("enabled = false"));
    assert!(codex.contains("trust_level = \"untrusted\""));

    assert_eq!(
        fs::metadata(fixture.state.join("snapshots"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let snapshots = fixture.snapshots();
    assert_eq!(snapshots.len(), 1);
    let snapshot = &snapshots[0];
    assert_eq!(
        fs::metadata(snapshot).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(snapshot.join("files"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(snapshot.join("manifest.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let stored = fs::read_dir(snapshot.join("files"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(
        fs::metadata(stored).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let verify = fixture.run(&["verify"]);
    assert_eq!(verify.status.code(), Some(0));
    let verify_stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(verify_stdout.contains("PASS"));

    let restore = fixture.run_ok(&["restore", "--yes"]);
    let restore_stdout = String::from_utf8_lossy(&restore.stdout);
    assert!(restore_stdout.contains("Restored snapshot"));
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), claude_before);
    assert_eq!(fs::read(fixture.codex_config()).unwrap(), codex_before);

    let verify_after_restore = fixture.run(&["verify"]);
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
    edited.push_str("\nmanual_edit = true\n");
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
fn revoke_one_grant_does_not_enforce_the_off_profile() {
    let fixture = Fixture::new();
    fixture.write_claude(CLAUDE_DEMO);
    fixture.write_codex(&codex_demo(&fixture.project));

    let scan = fixture.json(&["scan", "--all", "--json"]);
    let id = grant_id(&scan, "Bash(ls:*)");

    let output = fixture.run_ok(&["revoke", "--grant", &id, "--yes"]);
    assert!(String::from_utf8_lossy(&output.stdout).contains("PASS"));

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

    let output = fixture.run_ok(&["off", "--all", "--yes"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("INCOMPLETE"));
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
    assert!(String::from_utf8_lossy(&output.stdout).contains("PASS"));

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
        fixture.project.display()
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
        .any(|rule| rule["raw"] == "Write(src/**)"));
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
    fixture.run_ok(&["off", "--all", "--yes"]);
    let claude = fs::read(fixture.claude_settings()).unwrap();
    let codex = fs::read(fixture.codex_config()).unwrap();
    let snapshots = fixture.snapshots().len();

    let output = fixture.run_ok(&["off", "--all", "--yes"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Already compliant"));
    assert!(stdout.contains("PASS"));
    assert_eq!(fs::read(fixture.claude_settings()).unwrap(), claude);
    assert_eq!(fs::read(fixture.codex_config()).unwrap(), codex);
    assert_eq!(fixture.snapshots().len(), snapshots);
    assert_eq!(fixture.run(&["verify"]).status.code(), Some(0));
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
            fixture.project.display(),
            child.display()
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
