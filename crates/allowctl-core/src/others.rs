//! Detection of coding agents that allowctl has no adapter for.
//!
//! allowctl cannot read or restrict these agents' permissions. Detecting them
//! lets `scan`, `status`, and `verify` say so, instead of implying that the
//! supported agents are the only ones on the machine.
//!
//! Detection only checks whether an agent's default configuration location
//! exists. It never opens or reads those files.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use crate::models::UnsupportedAgent;

/// Where an agent's configuration lives, relative to a base directory.
enum Base {
    /// `$HOME/<path>`.
    Home,
    /// `$XDG_CONFIG_HOME/<path>`, or `$HOME/.config/<path>`.
    XdgConfig,
}

struct Marker {
    id: &'static str,
    name: &'static str,
    /// An environment variable that replaces the whole location when set.
    env_override: Option<&'static str>,
    base: Base,
    path: &'static str,
}

/// Default configuration locations of agents without an adapter. A location
/// counts only if it is specific to the agent, not shared with other tools.
const MARKERS: &[Marker] = &[
    Marker {
        id: "cursor",
        name: "Cursor",
        env_override: Some("CURSOR_CONFIG_DIR"),
        base: Base::Home,
        path: ".cursor",
    },
    Marker {
        id: "copilot_cli",
        name: "GitHub Copilot CLI",
        env_override: Some("COPILOT_HOME"),
        base: Base::Home,
        path: ".copilot",
    },
    Marker {
        id: "grok",
        name: "Grok Build",
        env_override: Some("GROK_HOME"),
        base: Base::Home,
        path: ".grok",
    },
    Marker {
        id: "windsurf",
        name: "Windsurf",
        env_override: None,
        base: Base::Home,
        path: ".codeium/windsurf",
    },
    Marker {
        id: "opencode",
        name: "opencode",
        env_override: None,
        base: Base::XdgConfig,
        path: "opencode",
    },
    Marker {
        id: "amp",
        name: "Amp",
        env_override: None,
        base: Base::XdgConfig,
        path: "amp",
    },
    Marker {
        id: "goose",
        name: "Goose",
        env_override: None,
        base: Base::XdgConfig,
        path: "goose",
    },
    Marker {
        id: "crush",
        name: "Crush",
        env_override: None,
        base: Base::XdgConfig,
        path: "crush",
    },
    Marker {
        id: "kiro",
        name: "Kiro",
        env_override: None,
        base: Base::Home,
        path: ".kiro",
    },
    Marker {
        id: "qwen_code",
        name: "Qwen Code",
        env_override: None,
        base: Base::Home,
        path: ".qwen",
    },
    Marker {
        id: "cline",
        name: "Cline CLI",
        env_override: None,
        base: Base::Home,
        path: ".cline",
    },
    Marker {
        id: "continue",
        name: "Continue",
        env_override: None,
        base: Base::Home,
        path: ".continue",
    },
    Marker {
        id: "factory_droid",
        name: "Factory Droid",
        env_override: None,
        base: Base::Home,
        path: ".factory",
    },
    Marker {
        id: "augment",
        name: "Augment (Auggie)",
        env_override: None,
        base: Base::Home,
        path: ".augment",
    },
    Marker {
        id: "aider",
        name: "Aider",
        env_override: None,
        base: Base::Home,
        path: ".aider.conf.yml",
    },
];

/// Detects unsupported agents from the process environment.
pub fn detect_unsupported_agents(home: &Path) -> Vec<UnsupportedAgent> {
    detect_with(home, |key| env::var_os(key))
}

/// Detects unsupported agents, reading environment variables through `var`.
pub fn detect_with(home: &Path, var: impl Fn(&str) -> Option<OsString>) -> Vec<UnsupportedAgent> {
    // An empty or relative value is ignored, as the agents themselves would
    // resolve it against an unknown working directory.
    let absolute = |key: &str| {
        var(key)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let xdg_config = absolute("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));

    MARKERS
        .iter()
        .filter_map(|marker| {
            let location =
                marker
                    .env_override
                    .and_then(absolute)
                    .unwrap_or_else(|| match marker.base {
                        Base::Home => home.join(marker.path),
                        Base::XdgConfig => xdg_config.join(marker.path),
                    });
            // symlink_metadata never follows or opens the target.
            fs::symlink_metadata(&location)
                .is_ok()
                .then(|| UnsupportedAgent {
                    id: marker.id.to_string(),
                    name: marker.name.to_string(),
                    evidence: location,
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("allowctl-others-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn empty_home_finds_nothing() {
        let home = temp_home("empty");
        assert!(detect_with(&home, |_| None).is_empty());
    }

    #[test]
    fn finds_agents_by_default_location_without_reading_them() {
        let home = temp_home("defaults");
        fs::create_dir_all(home.join(".cursor")).unwrap();
        fs::create_dir_all(home.join(".config/opencode")).unwrap();
        fs::write(home.join(".aider.conf.yml"), "").unwrap();
        // An unreadable directory still counts: only its existence is checked.
        fs::create_dir_all(home.join(".grok")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(home.join(".grok"), fs::Permissions::from_mode(0o000)).unwrap();
        }

        let found: Vec<String> = detect_with(&home, |_| None)
            .into_iter()
            .map(|agent| agent.id)
            .collect();
        assert_eq!(found, ["cursor", "grok", "opencode", "aider"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(home.join(".grok"), fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[test]
    fn environment_overrides_replace_default_locations() {
        let home = temp_home("overrides");
        let custom = home.join("custom-cursor");
        let xdg = home.join("xdg");
        fs::create_dir_all(&custom).unwrap();
        fs::create_dir_all(xdg.join("amp")).unwrap();
        // The default location is ignored once the override is set.
        fs::create_dir_all(home.join(".config/amp")).unwrap();

        let custom_value = custom.clone().into_os_string();
        let xdg_value = xdg.clone().into_os_string();
        let found = detect_with(&home, |key| match key {
            "CURSOR_CONFIG_DIR" => Some(custom_value.clone()),
            "XDG_CONFIG_HOME" => Some(xdg_value.clone()),
            _ => None,
        });
        let pairs: Vec<(&str, &Path)> = found
            .iter()
            .map(|agent| (agent.id.as_str(), agent.evidence.as_path()))
            .collect();
        assert_eq!(
            pairs,
            [
                ("cursor", custom.as_path()),
                ("amp", xdg.join("amp").as_path())
            ]
        );
    }

    #[test]
    fn empty_or_relative_overrides_fall_back_to_defaults() {
        let home = temp_home("relative");
        fs::create_dir_all(home.join(".copilot")).unwrap();
        let found = detect_with(&home, |key| match key {
            "COPILOT_HOME" => Some(OsString::from("relative/copilot")),
            "XDG_CONFIG_HOME" => Some(OsString::new()),
            _ => None,
        });
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].evidence, home.join(".copilot"));
    }
}
