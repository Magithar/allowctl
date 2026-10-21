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
    pub allowctl_home: PathBuf,
    pub managed_claude_settings: Option<PathBuf>,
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
            allowctl_home,
            managed_claude_settings: managed_claude_settings(),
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
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| Error::state("cannot determine home directory (HOME is not set)"))
}

pub fn managed_claude_settings() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        Some(PathBuf::from(
            "/Library/Application Support/ClaudeCode/managed-settings.json",
        ))
    }
    #[cfg(target_os = "linux")]
    {
        Some(PathBuf::from("/etc/claude-code/managed-settings.json"))
    }
    #[cfg(target_os = "windows")]
    {
        env::var_os("ProgramData").map(|path| {
            PathBuf::from(path)
                .join("ClaudeCode")
                .join("managed-settings.json")
        })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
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

pub fn is_within(path: &Path, parent: &Path) -> bool {
    path.starts_with(parent)
}
