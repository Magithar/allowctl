use std::path::{Path, PathBuf};

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("{path}: invalid JSON: {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    /// The parser's own rendering quotes the offending source line, which can
    /// hold a credential, so only the message and byte offset are kept.
    #[error("{path}: invalid TOML: {message}")]
    Toml { path: PathBuf, message: String },

    #[error("{path}: invalid configuration: {message}")]
    InvalidConfig { path: PathBuf, message: String },

    #[error("unsafe path {path}: {message}")]
    UnsafePath { path: PathBuf, message: String },

    #[error("configuration conflict at {path}: {message}")]
    Conflict { path: PathBuf, message: String },

    #[error("state error: {message}")]
    State { message: String },

    #[error("not found: {message}")]
    NotFound { message: String },

    #[error("policy error: {message}")]
    Policy { message: String },

    #[error("{agent}: {message}")]
    Adapter { agent: String, message: String },
}

impl Error {
    pub fn exit_code(&self) -> u8 {
        match self {
            Error::Policy { .. } => 2,
            _ => 1,
        }
    }

    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    pub fn json(path: impl Into<PathBuf>, source: serde_json::Error) -> Self {
        Self::Json {
            path: path.into(),
            source,
        }
    }

    pub fn toml(path: impl Into<PathBuf>, source: toml::de::Error) -> Self {
        Self::toml_message(path, source.message(), source.span())
    }

    pub fn toml_message(
        path: impl Into<PathBuf>,
        message: &str,
        span: Option<std::ops::Range<usize>>,
    ) -> Self {
        let message = message.split_whitespace().collect::<Vec<_>>().join(" ");
        Self::Toml {
            path: path.into(),
            message: match span {
                Some(span) => format!("{message} (at byte {})", span.start),
                None => message,
            },
        }
    }

    pub fn invalid(path: impl Into<PathBuf>, message: impl Into<String>) -> Self {
        Self::InvalidConfig {
            path: path.into(),
            message: message.into(),
        }
    }

    pub fn unsafe_path(path: impl Into<PathBuf>, message: impl Into<String>) -> Self {
        Self::UnsafePath {
            path: path.into(),
            message: message.into(),
        }
    }

    pub fn conflict(path: impl Into<PathBuf>, message: impl Into<String>) -> Self {
        Self::Conflict {
            path: path.into(),
            message: message.into(),
        }
    }

    pub fn state(message: impl Into<String>) -> Self {
        Self::State {
            message: message.into(),
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound {
            message: message.into(),
        }
    }

    pub fn policy(message: impl Into<String>) -> Self {
        Self::Policy {
            message: message.into(),
        }
    }

    pub fn adapter(agent: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Adapter {
            agent: agent.into(),
            message: message.into(),
        }
    }
}

pub fn io(path: &Path, source: std::io::Error) -> Error {
    Error::io(path, source)
}
