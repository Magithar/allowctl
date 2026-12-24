use std::collections::HashSet;
use std::env;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::fsutil;
use crate::models::{AgentId, ConfigSource, Scope, SourceFormat};

#[derive(Debug, Clone)]
pub struct DiscoveryContext {
    pub home: PathBuf,
    pub cwd: PathBuf,
    pub claude_dir: PathBuf,
    pub claude_json: PathBuf,
    pub codex_home: PathBuf,
    pub gemini_dir: PathBuf,
    /// System-wide Gemini defaults loaded before user settings.
    pub gemini_system_defaults: PathBuf,
    /// System-wide Gemini settings, which override user settings.
    pub gemini_system_settings: PathBuf,
    pub gemini_system_policies_dir: PathBuf,
    pub gemini_trusted_folders: PathBuf,
    pub allowctl_home: PathBuf,
    /// System directory holding `managed-settings.json`, `managed-settings.d/`,
    /// and `managed-mcp.json`.
    pub claude_managed_dir: Option<PathBuf>,
    /// macOS managed-preferences directory where MDM profiles land.
    pub managed_preferences_dir: Option<PathBuf>,
    /// Directory holding Codex system `config.toml`, `managed_config.toml`, and
    /// `requirements.toml`.
    pub codex_system_dir: Option<PathBuf>,
    /// Global OpenCode configuration directory.
    pub opencode_dir: PathBuf,
    /// Machine-wide OpenCode configuration, which outranks everything else.
    pub opencode_system_dir: Option<PathBuf>,
    /// Login name, for per-user managed-preference profiles.
    pub user_name: Option<String>,
}

impl DiscoveryContext {
    pub fn from_env() -> Result<Self> {
        let cwd = env::current_dir().map_err(|error| Error::io("<cwd>", error))?;
        Self::for_cwd(cwd)
    }

    pub fn for_cwd(cwd: PathBuf) -> Result<Self> {
        let home = home_dir()?;
        let claude_dir = env::var_os("CLAUDE_CONFIG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".claude"));
        let codex_home = env::var_os("CODEX_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".codex"));
        let gemini_home = env::var_os("GEMINI_CLI_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.clone());
        let gemini_dir = gemini_home.join(".gemini");
        let gemini_trusted_folders = env::var_os("GEMINI_CLI_TRUSTED_FOLDERS_PATH")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| gemini_dir.join("trustedFolders.json"));
        let gemini_system_defaults = env::var_os("GEMINI_CLI_SYSTEM_DEFAULTS_PATH")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(gemini_system_defaults_path);
        let gemini_system_settings = env::var_os("GEMINI_CLI_SYSTEM_SETTINGS_PATH")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(gemini_system_settings_path);
        let gemini_system_policies_dir = gemini_system_policies_dir();
        let absolute = |name: &str| {
            env::var_os(name)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
        };
        let opencode_dir = absolute("OPENCODE_CONFIG_DIR").unwrap_or_else(|| {
            absolute("XDG_CONFIG_HOME")
                .unwrap_or_else(|| home.join(".config"))
                .join("opencode")
        });
        let allowctl_home = env::var_os("ALLOWCTL_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".allowctl"));
        let claude_json = env::var_os("CLAUDE_JSON_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".claude.json"));

        Ok(Self {
            home,
            cwd,
            claude_dir,
            claude_json,
            codex_home,
            gemini_dir,
            gemini_system_defaults,
            gemini_system_settings,
            gemini_system_policies_dir,
            gemini_trusted_folders,
            allowctl_home,
            claude_managed_dir: claude_managed_dir(),
            managed_preferences_dir: managed_preferences_dir(),
            codex_system_dir: codex_system_dir(),
            opencode_dir,
            opencode_system_dir: opencode_system_dir(),
            user_name: env::var("USER").ok().filter(|name| !name.is_empty()),
        })
    }

    pub fn project_ancestors(&self) -> Vec<PathBuf> {
        let mut ancestors = Vec::new();
        let mut seen = HashSet::new();
        let mut current = Some(self.cwd.as_path());
        let mut depth = 0;
        while let Some(dir) = current {
            if depth > 24 {
                break;
            }
            if seen.insert(dir.to_path_buf()) {
                ancestors.push(dir.to_path_buf());
            }
            current = dir.parent();
            depth += 1;
        }
        ancestors
    }

    pub fn claude_user_settings(&self) -> PathBuf {
        self.claude_dir.join("settings.json")
    }

    pub fn codex_user_config(&self) -> PathBuf {
        self.codex_home.join("config.toml")
    }

    pub fn gemini_user_settings(&self) -> PathBuf {
        self.gemini_dir.join("settings.json")
    }

    pub fn gemini_policy_file(&self) -> PathBuf {
        self.gemini_dir.join("allowctl-policy.toml")
    }

    pub fn gemini_user_policies_dir(&self) -> PathBuf {
        self.gemini_dir.join("policies")
    }

    pub fn source(
        &self,
        agent: AgentId,
        path: PathBuf,
        scope: Scope,
        format: SourceFormat,
        mutable: bool,
        mutable_reason: Option<&str>,
    ) -> ConfigSource {
        inspect_source(agent, path, scope, format, mutable, mutable_reason)
    }
}

pub fn home_dir() -> Result<PathBuf> {
    // The agents go by USERPROFILE on Windows, where a HOME set by another tool
    // can name a different folder.
    let names = if cfg!(windows) {
        ["USERPROFILE", "HOME"]
    } else {
        ["HOME", "USERPROFILE"]
    };
    names
        .iter()
        .filter_map(env::var_os)
        .find(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            Error::state(format!(
                "cannot determine home directory ({} is not set)",
                names[0]
            ))
        })
}

pub fn claude_managed_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        Some(PathBuf::from("/Library/Application Support/ClaudeCode"))
    }
    #[cfg(target_os = "linux")]
    {
        Some(PathBuf::from("/etc/claude-code"))
    }
    #[cfg(target_os = "windows")]
    {
        env::var_os("ProgramFiles")
            .map(|path| PathBuf::from(path).join("ClaudeCode"))
            .or_else(|| Some(PathBuf::from(r"C:\Program Files\ClaudeCode")))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

pub fn managed_preferences_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        Some(PathBuf::from("/Library/Managed Preferences"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn gemini_system_defaults_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/GeminiCli/system-defaults.json")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/etc/gemini-cli/system-defaults.json")
    }
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\gemini-cli\system-defaults.json")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        PathBuf::from("/etc/gemini-cli/system-defaults.json")
    }
}

fn gemini_system_settings_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/GeminiCli/settings.json")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/etc/gemini-cli/settings.json")
    }
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\gemini-cli\settings.json")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        PathBuf::from("/etc/gemini-cli/settings.json")
    }
}

fn gemini_system_policies_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/GeminiCli/policies")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/etc/gemini-cli/policies")
    }
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\gemini-cli\policies")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        PathBuf::from("/etc/gemini-cli/policies")
    }
}

fn opencode_system_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        Some(PathBuf::from("/Library/Application Support/opencode"))
    }
    #[cfg(target_os = "windows")]
    {
        env::var_os("ProgramData").map(|path| PathBuf::from(path).join("opencode"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Some(PathBuf::from("/etc/opencode"))
    }
}

pub fn codex_system_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        Some(PathBuf::from("/etc/codex"))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Managed-preference profiles for `domain`, machine-wide and per user.
pub fn managed_preference_profiles(ctx: &DiscoveryContext, domain: &str) -> Vec<PathBuf> {
    let Some(dir) = &ctx.managed_preferences_dir else {
        return Vec::new();
    };
    let file = format!("{domain}.plist");
    let mut paths = vec![dir.join(&file)];
    if let Some(user) = &ctx.user_name {
        paths.push(dir.join(user).join(&file));
    }
    paths.into_iter().filter(|path| path.exists()).collect()
}

pub fn inspect_source(
    agent: AgentId,
    path: PathBuf,
    scope: Scope,
    format: SourceFormat,
    mutable: bool,
    mutable_reason: Option<&str>,
) -> ConfigSource {
    let exists = path.exists();
    let symlink = fsutil::is_symlink(&path);
    let mut source = ConfigSource {
        agent,
        path: path.clone(),
        scope,
        format,
        precedence: scope.precedence(),
        exists,
        symlink,
        readable: false,
        mutable: mutable && exists && !symlink,
        mutable_reason: mutable_reason.map(str::to_string),
        sha256: None,
        error: None,
    };

    if !exists {
        return source;
    }

    if mutable && symlink {
        source.mutable = false;
        source.mutable_reason = Some(
            "configuration path is a symbolic link; allowctl refuses to mutate symlinked files"
                .to_string(),
        );
    }

    match fsutil::read_to_string(&path) {
        Ok(content) => {
            source.readable = true;
            source.sha256 = Some(fsutil::sha256_hex(content.as_bytes()));
        }
        Err(error) => {
            source.error = Some(error.to_string());
        }
    }

    source
}

pub fn push_unique_source(sources: &mut Vec<ConfigSource>, source: ConfigSource) {
    if let Some(existing) = sources.iter_mut().find(|item| item.path == source.path) {
        if source.precedence >= existing.precedence {
            *existing = source;
        }
        return;
    }
    sources.push(source);
}

/// Nearest ancestor of `start` (inclusive) that is the root of a git checkout:
/// a `.git` directory containing `HEAD`, or a `.git` file (worktree or submodule).
pub fn git_root(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .find(|dir| {
            let marker = dir.join(".git");
            marker.is_file() || marker.join("HEAD").is_file()
        })
        .map(Path::to_path_buf)
}

/// The main checkout that the linked git worktree at `root` belongs to.
pub fn main_worktree(root: &Path) -> Option<PathBuf> {
    let link = std::fs::read_to_string(root.join(".git")).ok()?;
    let git_dir = root.join(link.trim().strip_prefix("gitdir:")?.trim());
    // Submodules also have a `.git` file, but no `commondir`.
    let common = std::fs::read_to_string(git_dir.join("commondir")).ok()?;
    let common = std::fs::canonicalize(git_dir.join(common.trim())).ok()?;
    common.parent().map(Path::to_path_buf)
}

/// Linked git worktrees of the main checkout at `root`.
pub fn linked_worktrees(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(root.join(".git/worktrees")) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|entry| {
            let link = std::fs::read_to_string(entry.path().join("gitdir")).ok()?;
            Some(entry.path().join(link.trim()).parent()?.to_path_buf())
        })
        .filter(|path| path.is_dir())
        .collect();
    found.sort();
    found
}

pub fn is_within(path: &Path, parent: &Path) -> bool {
    path.starts_with(parent)
}
