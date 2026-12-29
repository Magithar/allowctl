use std::fs;
use std::path::{Path, PathBuf};

use allowctl_core::discovery::DiscoveryContext;
use allowctl_core::models::{Profile, Selection};
use allowctl_core::state::Store;
use allowctl_core::Error;
use tempfile::TempDir;

struct Fixture {
    _temp: TempDir,
    ctx: DiscoveryContext,
    store: Store,
}

impl Fixture {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let home = temp.path().join("home");
        let cwd = temp.path().join("project");
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(&cwd).unwrap();
        for dir in ["system/claude", "system/preferences/dev", "system/codex"] {
            fs::create_dir_all(temp.path().join(dir)).unwrap();
        }
        fs::write(
            home.join(".claude/settings.json"),
            r#"{"permissions":{"allow":["Bash"]}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".codex/config.toml"),
            "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n",
        )
        .unwrap();
        let ctx = DiscoveryContext {
            claude_dir: home.join(".claude"),
            claude_json: home.join(".claude.json"),
            codex_home: home.join(".codex"),
            gemini_dir: home.join(".gemini"),
            gemini_system_defaults: temp.path().join("system/gemini/system-defaults.json"),
            gemini_system_settings: temp.path().join("system/gemini/settings.json"),
            gemini_system_policies_dir: temp.path().join("system/gemini/policies"),
            gemini_trusted_folders: home.join(".gemini/trustedFolders.json"),
            allowctl_home: temp.path().join("state"),
            claude_managed_dir: Some(temp.path().join("system/claude")),
            managed_preferences_dir: Some(temp.path().join("system/preferences")),
            codex_system_dir: Some(temp.path().join("system/codex")),
            opencode_dir: home.join(".config/opencode"),
            opencode_system_dir: Some(temp.path().join("system/opencode")),
            user_name: Some("dev".to_string()),
            home,
            cwd,
        };
        let store = Store::open(&ctx.allowctl_home).unwrap();
        Self {
            _temp: temp,
            ctx,
            store,
        }
    }

    fn claude(&self) -> PathBuf {
        self.ctx.claude_dir.join("settings.json")
    }

    fn codex(&self) -> PathBuf {
        self.ctx.codex_home.join("config.toml")
    }
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

#[test]
fn concurrent_edit_after_planning_aborts_before_any_write() {
    let fixture = Fixture::new();
    let report = allowctl_policy::scan(&fixture.ctx, None).unwrap();
    let prepared =
        allowctl_policy::build_plan(&fixture.ctx, &report, Profile::Off, &Selection::All).unwrap();

    let claude_before = read(&fixture.claude());
    fs::write(
        fixture.codex(),
        "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\nmodel = \"edited\"\n",
    )
    .unwrap();
    let codex_edited = read(&fixture.codex());

    let error = allowctl_policy::apply(&fixture.ctx, &fixture.store, &prepared).unwrap_err();
    assert!(matches!(error, Error::Conflict { .. }), "{error}");
    assert_eq!(read(&fixture.claude()), claude_before);
    assert_eq!(read(&fixture.codex()), codex_edited);
    assert!(fixture.store.latest_receipt().unwrap().is_none());
}

#[cfg(unix)]
#[test]
fn write_failure_rolls_back_files_already_written() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new();
    let report = allowctl_policy::scan(&fixture.ctx, None).unwrap();
    let prepared =
        allowctl_policy::build_plan(&fixture.ctx, &report, Profile::Off, &Selection::All).unwrap();
    assert_eq!(prepared.edit.actions.len(), 2);
    let claude_before = read(&fixture.claude());
    let codex_before = read(&fixture.codex());

    // The Codex directory cannot hold the temp file, so its atomic write fails
    // after the Claude file has been replaced.
    let codex_dir = fixture.ctx.codex_home.clone();
    fs::set_permissions(&codex_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let result = allowctl_policy::apply(&fixture.ctx, &fixture.store, &prepared);
    fs::set_permissions(&codex_dir, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(result.is_err());
    assert_eq!(read(&fixture.claude()), claude_before);
    assert_eq!(read(&fixture.codex()), codex_before);
    assert!(fixture.store.latest_receipt().unwrap().is_none());
}

fn off_then_verify(fixture: &Fixture) -> allowctl_policy::VerifyReport {
    let report = allowctl_policy::scan(&fixture.ctx, None).unwrap();
    let prepared =
        allowctl_policy::build_plan(&fixture.ctx, &report, Profile::Off, &Selection::All).unwrap();
    allowctl_policy::apply(&fixture.ctx, &fixture.store, &prepared).unwrap();
    allowctl_policy::verify(&fixture.ctx, &fixture.store, None).unwrap()
}

fn system(fixture: &Fixture, relative: &str) -> PathBuf {
    let path = fixture
        .ctx
        .claude_managed_dir
        .as_ref()
        .unwrap()
        .parent()
        .unwrap()
        .join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    path
}

#[test]
fn baseline_without_managed_sources_passes() {
    let fixture = Fixture::new();
    let verify = off_then_verify(&fixture);
    assert!(verify.passed(), "{:?}", verify.violations);
}

#[test]
fn claude_managed_authority_cannot_produce_pass() {
    let cases: &[(&str, &str)] = &[
        (
            "claude/managed-settings.json",
            r#"{"allowManagedPermissionRulesOnly": true}"#,
        ),
        (
            "claude/managed-settings.d/10-team.json",
            r#"{"permissions":{"defaultMode":"acceptEdits"}}"#,
        ),
        (
            "claude/managed-settings.d/20-hooks.json",
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"ok.sh"}]}]}}"#,
        ),
        (
            "claude/managed-mcp.json",
            r#"{"mcpServers":{"corp":{"command":"corp-mcp"}}}"#,
        ),
        ("preferences/com.anthropic.claudecode.plist", "binary"),
        ("preferences/dev/com.anthropic.claudecode.plist", "binary"),
    ];
    for (relative, contents) in cases {
        let fixture = Fixture::new();
        fs::write(system(&fixture, relative), contents).unwrap();
        let verify = off_then_verify(&fixture);
        assert!(!verify.passed(), "{relative} produced PASS");
        assert!(verify.residual_count() > 0, "{relative}");
    }

    // The server-managed cache lives in the user's configuration directory.
    let fixture = Fixture::new();
    fs::write(
        fixture.ctx.claude_dir.join("remote-settings.json"),
        r#"{"permissions":{}}"#,
    )
    .unwrap();
    assert!(!off_then_verify(&fixture).passed());
}

#[test]
fn codex_managed_layers_and_requirements_cannot_produce_pass() {
    let cases: &[(&str, &str)] = &[
        (
            "codex/managed_config.toml",
            "sandbox_mode = \"danger-full-access\"\n",
        ),
        (
            "codex/config.toml",
            "[mcp_servers.corp]\ncommand = \"corp-mcp\"\n",
        ),
        (
            "codex/requirements.toml",
            "allowed_sandbox_modes = [\"workspace-write\"]\n",
        ),
        (
            "codex/requirements.toml",
            "default_permissions = \":workspace\"\n",
        ),
        ("codex/requirements.toml", "allowed_sandbox_modes = [\n"),
        ("preferences/com.openai.codex.plist", "binary"),
    ];
    for (relative, contents) in cases {
        let fixture = Fixture::new();
        fs::write(system(&fixture, relative), contents).unwrap();
        let verify = off_then_verify(&fixture);
        assert!(!verify.passed(), "{relative}: {contents} produced PASS");
    }

    // Requirements that permit the restricted values establish the policy.
    let fixture = Fixture::new();
    fs::write(
        system(&fixture, "codex/requirements.toml"),
        "allowed_sandbox_modes = [\"read-only\", \"workspace-write\"]\nallowed_approval_policies = [\"on-request\"]\n",
    )
    .unwrap();
    let verify = off_then_verify(&fixture);
    assert!(verify.passed(), "{:?}", verify.violations);
}

#[test]
fn codex_system_config_is_overridden_by_the_user_file() {
    let fixture = Fixture::new();
    fs::write(
        system(&fixture, "codex/config.toml"),
        "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n",
    )
    .unwrap();
    let verify = off_then_verify(&fixture);
    assert!(verify.passed(), "{:?}", verify.violations);
    let codex = verify
        .scan
        .agents
        .iter()
        .find(|agent| agent.agent == allowctl_core::models::AgentId::Codex)
        .unwrap();
    assert_eq!(codex.settings["sandbox_mode"], "read-only");
}

#[cfg(unix)]
#[test]
fn apply_refuses_two_edits_to_one_file_under_different_paths() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let report = allowctl_policy::scan(&fixture.ctx, None).unwrap();
    let mut prepared =
        allowctl_policy::build_plan(&fixture.ctx, &report, Profile::Off, &Selection::All).unwrap();
    let alias = fixture.ctx.home.parent().unwrap().join("claude-alias");
    symlink(&fixture.ctx.claude_dir, &alias).unwrap();
    let mut duplicate = prepared
        .edit
        .actions
        .iter()
        .find(|action| action.path == fixture.claude())
        .unwrap()
        .clone();
    duplicate.path = alias.join("settings.json");
    duplicate.after = "{}\n".to_string();
    prepared.edit.actions.push(duplicate);
    let claude_before = read(&fixture.claude());
    let codex_before = read(&fixture.codex());

    let error = allowctl_policy::apply(&fixture.ctx, &fixture.store, &prepared).unwrap_err();
    assert!(matches!(error, Error::Policy { .. }), "{error}");
    assert!(
        error.to_string().contains("two edits to one file"),
        "{error}"
    );
    assert_eq!(read(&fixture.claude()), claude_before);
    assert_eq!(read(&fixture.codex()), codex_before);
    assert!(fixture.store.latest_receipt().unwrap().is_none());
}

fn apply_profile(fixture: &Fixture, profile: Profile) {
    let report = allowctl_policy::scan(&fixture.ctx, None).unwrap();
    let prepared =
        allowctl_policy::build_plan(&fixture.ctx, &report, profile, &Selection::All).unwrap();
    allowctl_policy::apply(&fixture.ctx, &fixture.store, &prepared).unwrap();
}

/// What is on disk when allowctl stops after writing and before its receipt.
fn forget_receipts(fixture: &Fixture) {
    fs::remove_dir_all(fixture.store.applied_dir()).unwrap();
}

#[test]
fn undo_works_after_an_operation_that_stopped_before_its_receipt() {
    let fixture = Fixture::new();
    let claude_before = read(&fixture.claude());
    let codex_before = read(&fixture.codex());
    apply_profile(&fixture, Profile::ReadOnly);
    forget_receipts(&fixture);

    allowctl_policy::restore(&fixture.ctx, &fixture.store, None, false).unwrap();
    assert_eq!(read(&fixture.claude()), claude_before);
    assert_eq!(read(&fixture.codex()), codex_before);
}

#[test]
fn a_later_operation_without_a_receipt_is_undone_first() {
    let fixture = Fixture::new();
    let claude_before = read(&fixture.claude());
    apply_profile(&fixture, Profile::ReadOnly);
    let first = fixture.store.latest_snapshot().unwrap().unwrap().id;
    apply_profile(&fixture, Profile::Off);
    assert_ne!(first, fixture.store.latest_snapshot().unwrap().unwrap().id);
    forget_receipts(&fixture);

    // Nothing says what the later one needs, so it can't be left standing.
    let error =
        allowctl_policy::restore(&fixture.ctx, &fixture.store, Some(&first), false).unwrap_err();
    assert!(matches!(error, Error::Conflict { .. }), "{error}");
    for _ in 0..2 {
        allowctl_policy::restore(&fixture.ctx, &fixture.store, None, false).unwrap();
    }
    assert_eq!(read(&fixture.claude()), claude_before);
}

#[test]
fn an_edit_after_a_stopped_operation_is_kept_or_a_conflict() {
    let fixture = Fixture::new();
    apply_profile(&fixture, Profile::ReadOnly);
    forget_receipts(&fixture);
    fs::write(fixture.claude(), "{ not json").unwrap();
    let edited = read(&fixture.claude());

    let error = allowctl_policy::restore(&fixture.ctx, &fixture.store, None, false).unwrap_err();
    assert!(matches!(error, Error::Conflict { .. }), "{error}");
    assert_eq!(read(&fixture.claude()), edited);

    fs::write(fixture.claude(), r#"{"model":"mine"}"#).unwrap();
    let outcome = allowctl_policy::restore(&fixture.ctx, &fixture.store, None, false).unwrap();
    assert_eq!(outcome.merged, [fixture.claude()]);
    let text = String::from_utf8(read(&fixture.claude())).unwrap();
    assert!(
        text.contains("mine") && text.contains("\"Bash\"") && !text.contains("deny"),
        "{text}"
    );
}

#[test]
fn a_change_waits_for_another_one_to_finish() {
    let fixture = Fixture::new();
    let before = read(&fixture.claude());
    let report = allowctl_policy::scan(&fixture.ctx, None).unwrap();
    let prepared =
        allowctl_policy::build_plan(&fixture.ctx, &report, Profile::Off, &Selection::All).unwrap();
    let held = fixture.store.lock().unwrap();
    std::thread::scope(|scope| {
        let change = scope
            .spawn(|| allowctl_policy::apply(&fixture.ctx, &fixture.store, &prepared).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!change.is_finished());
        assert_eq!(read(&fixture.claude()), before);
        drop(held);
        change.join().unwrap();
    });
    assert_ne!(read(&fixture.claude()), before);
}

#[cfg(windows)]
#[test]
fn a_file_another_program_is_reading_is_still_replaced() {
    use std::os::windows::fs::OpenOptionsExt;

    let fixture = Fixture::new();
    // FILE_SHARE_READ only: Windows refuses to replace the file while it is open.
    let reader = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(fixture.claude())
        .unwrap();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(reader);
        });
        apply_profile(&fixture, Profile::Off);
    });
}
