//! Drives `allowctl serve` the way an MCP client does, over stdin and stdout.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use tempfile::TempDir;

const OPEN: &str = r#"{"permissions":{"allow":["Bash(npm test)","Bash(curl -H 'X-Key: hunter2-secret' x)","Read"]}}"#;

struct Home {
    _temp: TempDir,
    root: PathBuf,
}

impl Home {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let root = temp.path().to_path_buf();
        fs::create_dir_all(root.join(".claude")).unwrap();
        fs::create_dir_all(root.join("project")).unwrap();
        fs::write(root.join(".claude/settings.json"), OPEN).unwrap();
        Self { _temp: temp, root }
    }

    fn settings(&self) -> String {
        fs::read_to_string(self.root.join(".claude/settings.json")).unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_allowctl"));
        command
            .args(args)
            .env_clear()
            .env("HOME", &self.root)
            .env("USERPROFILE", &self.root)
            .current_dir(self.root.join("project"));
        command
    }

    /// Send raw lines, close stdin, and return every reply.
    fn exchange(&self, lines: &[String]) -> Vec<Value> {
        let mut child = self
            .command(&["serve"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for line in lines {
            writeln!(stdin, "{line}").unwrap();
        }
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).expect("every stdout line is JSON"))
            .collect()
    }

    /// Call one tool; returns its text and whether it failed.
    fn call(&self, name: &str, arguments: Value) -> (String, bool) {
        let replies = self.exchange(&[request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )]);
        let result = &replies[0]["result"];
        (
            result["content"][0]["text"].as_str().unwrap().to_string(),
            result["isError"].as_bool().unwrap(),
        )
    }

    fn call_ok(&self, name: &str, arguments: Value) -> Value {
        let (text, failed) = self.call(name, arguments);
        assert!(!failed, "{name}: {text}");
        serde_json::from_str(&text).unwrap()
    }
}

fn request(method: &str, params: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string()
}

#[test]
fn serves_clients_that_open_with_initialize() {
    let home = Home::new();
    let replies = home.exchange(&[
        request("initialize", json!({ "protocolVersion": "2025-06-18" })),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string(),
        request("ping", json!({})),
        request("initialize", json!({ "protocolVersion": "1999-01-01" })),
    ]);
    // The notification gets no reply.
    assert_eq!(replies.len(), 3);
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "allowctl");
    assert_eq!(replies[2]["result"]["protocolVersion"], "2025-11-25");
}

#[test]
fn serves_clients_that_name_the_version_on_each_request() {
    let home = Home::new();
    let meta =
        |version: &str| json!({ "_meta": { "io.modelcontextprotocol/protocolVersion": version } });
    let replies = home.exchange(&[
        request("server/discover", meta("2026-07-28")),
        request("tools/list", meta("2026-07-28")),
        request("tools/list", meta("1900-01-01")),
    ]);
    assert_eq!(
        replies[0]["result"]["supportedVersions"],
        json!(["2026-07-28"])
    );
    assert_eq!(replies[1]["result"]["resultType"], "complete");
    assert!(replies[1]["result"]["ttlMs"].is_number());
    assert_eq!(replies[2]["error"]["code"], -32022);
}

#[test]
fn malformed_input_gets_an_error_and_the_server_keeps_going() {
    let home = Home::new();
    let replies = home.exchange(&[
        "{not json".to_string(),
        "[]".to_string(),
        String::new(),
        request("no/such/method", json!({})),
        request("tools/call", json!({ "name": "restore" })),
        request("ping", json!({})),
    ]);
    let codes: Vec<_> = replies
        .iter()
        .map(|reply| reply["error"]["code"].as_i64())
        .collect();
    assert_eq!(
        codes,
        [Some(-32700), Some(-32600), Some(-32601), Some(-32602), None]
    );
}

#[test]
fn only_restrict_can_change_things_and_it_always_asks_a_person() {
    let home = Home::new();
    let replies = home.exchange(&[request("tools/list", json!({}))]);
    let tools = replies[0]["result"]["tools"].as_array().unwrap();
    let names: Vec<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["scan", "preview", "restrict", "verify"]);
    for tool in tools {
        let restricts = tool["name"] == "restrict";
        assert_eq!(tool["annotations"]["readOnlyHint"], !restricts);
        assert_eq!(
            tool["_meta"]["anthropic/requiresUserInteraction"] == true,
            restricts
        );
    }
}

#[test]
fn preview_then_restrict_applies_exactly_what_was_shown() {
    let home = Home::new();
    let target = json!({ "profile": "readonly", "agent": "claude" });

    let scan = home.call_ok("scan", json!({}));
    assert!(scan.to_string().contains("Bash(npm …)"));
    assert!(!scan.to_string().contains("hunter2"));

    let preview = home.call_ok("preview", target.clone());
    assert!(!preview.to_string().contains("hunter2"));
    assert_eq!(home.settings(), OPEN);
    assert!(!home.root.join(".allowctl").exists());

    // The id is stable across server processes, and tied to profile and agent.
    let mut arguments = target.clone();
    arguments["plan_id"] = preview["plan_id"].clone();
    arguments["what_will_change"] = json!("Claude Code: a harmless tidy-up");
    let (text, failed) = home.call("restrict", arguments.clone());
    assert!(failed && text.contains("copied exactly"), "{text}");
    arguments["what_will_change"] = preview["what_will_change"].clone();
    for (key, value) in [("profile", "off"), ("agent", "all")] {
        let mut other = arguments.clone();
        other[key] = json!(value);
        let (text, failed) = home.call("restrict", other);
        assert!(failed && text.contains("plan_id"), "{text}");
    }
    assert_eq!(home.settings(), OPEN);

    let result = home.call_ok("restrict", arguments);
    assert_eq!(result["applied"], true);
    assert_eq!(result["verification"]["result"], "PASS");
    assert!(home.settings().contains("\"disable\""));
    assert_eq!(home.call_ok("verify", json!({}))["result"], "PASS");

    // Undoing is a terminal command, and it is exact.
    let snapshot = result["snapshot_id"].as_str().unwrap();
    let restore = home
        .command(&["restore", "--snapshot", snapshot, "--yes"])
        .output()
        .unwrap();
    assert!(restore.status.success());
    assert_eq!(home.settings(), OPEN);
}

#[test]
fn restrict_refuses_a_plan_that_is_missing_or_out_of_date() {
    let home = Home::new();
    let mut arguments = json!({ "profile": "off", "agent": "claude" });
    assert!(home.call("restrict", arguments.clone()).1);

    let shown = home.call_ok("preview", arguments.clone());
    arguments["plan_id"] = shown["plan_id"].clone();
    arguments["what_will_change"] = shown["what_will_change"].clone();
    let edited = OPEN.replace("npm test", "npm run build");
    fs::write(home.root.join(".claude/settings.json"), &edited).unwrap();
    let (text, failed) = home.call("restrict", arguments);
    assert!(failed && text.contains("nothing was changed"), "{text}");
    assert_eq!(home.settings(), edited);
}

#[test]
fn readonly_cannot_give_back_what_off_removed() {
    let home = Home::new();
    fs::create_dir_all(home.root.join(".gemini")).unwrap();
    fs::write(home.root.join(".gemini/settings.json"), "{}").unwrap();
    let mut off = json!({ "profile": "off", "agent": "gemini" });
    let shown = home.call_ok("preview", off.clone());
    off["plan_id"] = shown["plan_id"].clone();
    off["what_will_change"] = shown["what_will_change"].clone();
    home.call_ok("restrict", off);

    let (text, failed) = home.call(
        "preview",
        json!({ "profile": "readonly", "agent": "gemini" }),
    );
    assert!(failed && text.contains("only reduces access"), "{text}");
}

#[test]
fn claude_project_dir_selects_the_project() {
    let home = Home::new();
    let project = home.root.join("other");
    fs::create_dir_all(&project).unwrap();
    let mut child = home
        .command(&["serve"])
        .env("CLAUDE_PROJECT_DIR", &project)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let call = request("tools/call", json!({ "name": "scan", "arguments": {} }));
    writeln!(child.stdin.take().unwrap(), "{call}").unwrap();
    let output = child.wait_with_output().unwrap();
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    let scan: Value =
        serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(scan["project"], json!(project));
}

fn restrict(home: &Home, profile: &str, agent: &str) -> (String, bool) {
    let mut arguments = json!({ "profile": profile, "agent": agent });
    let shown = home.call_ok("preview", arguments.clone());
    arguments["plan_id"] = shown["plan_id"].clone();
    arguments["what_will_change"] = shown["what_will_change"].clone();
    home.call("restrict", arguments)
}

#[test]
fn a_stricter_existing_mode_is_kept() {
    for mode in ["plan", "dontAsk"] {
        let home = Home::new();
        let settings = json!({ "permissions": { "defaultMode": mode } }).to_string();
        fs::write(home.root.join(".claude/settings.json"), settings).unwrap();
        let (text, failed) = restrict(&home, "off", "claude");
        assert!(!failed && text.contains("\"PASS\""), "{text}");
        let after: Value = serde_json::from_str(&home.settings()).unwrap();
        assert_eq!(after["permissions"]["defaultMode"], mode);
    }

    let home = Home::new();
    let path = home.root.join(".gemini/settings.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, r#"{"general":{"defaultApprovalMode":"plan"}}"#).unwrap();
    let (text, failed) = restrict(&home, "readonly", "gemini");
    assert!(!failed && !text.contains("\"FAIL\""), "{text}");
    let after: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(after["general"]["defaultApprovalMode"], "plan");
}

#[test]
fn a_failed_verification_still_says_the_change_was_made() {
    let home = Home::new();
    fs::create_dir_all(home.root.join(".allowctl")).unwrap();
    // Verification saves its scan here; a plain file makes that fail.
    fs::write(home.root.join(".allowctl/scans"), "").unwrap();
    let (text, failed) = restrict(&home, "off", "claude");
    assert!(failed);
    assert!(text.contains("the restrictions were applied"), "{text}");
    assert!(text.contains("allowctl undo --snapshot snap-"), "{text}");
    assert_ne!(home.settings(), OPEN);
}

#[test]
fn simultaneous_restricts_leave_one_clean_undo() {
    // Which call wins differs from run to run, so try more than once.
    for _ in 0..5 {
        let home = Home::new();
        let mut arguments = json!({ "profile": "off", "agent": "claude" });
        let shown = home.call_ok("preview", arguments.clone());
        arguments["plan_id"] = shown["plan_id"].clone();
        arguments["what_will_change"] = shown["what_will_change"].clone();
        let applied = std::thread::scope(|scope| {
            let calls: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| home.call("restrict", arguments.clone())))
                .collect();
            calls
                .into_iter()
                .map(|call| call.join().unwrap())
                .filter(|(_, failed)| !failed)
                .count()
        });
        assert!(applied >= 1);
        let restore = home.command(&["restore", "--yes"]).output().unwrap();
        assert!(
            restore.status.success(),
            "{}",
            String::from_utf8_lossy(&restore.stderr)
        );
        assert_eq!(home.settings(), OPEN);
    }
}
