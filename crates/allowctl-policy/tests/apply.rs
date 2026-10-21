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
            allowctl_home: temp.path().join("state"),
            managed_claude_settings: None,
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
