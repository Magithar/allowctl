use allowctl_core::models::{RiskAssessment, RiskCategory, RiskLevel};
use allowctl_core::redact;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRule {
    pub tool: String,
    pub specifier: Option<String>,
}

pub fn parse_rule(raw: &str) -> ParsedRule {
    let raw = raw.trim();
    if raw.to_ascii_lowercase().starts_with("mcp__") {
        return ParsedRule {
            tool: "mcp".to_string(),
            specifier: Some(raw.to_string()),
        };
    }
    if let Some(open) = raw.find('(') {
        if raw.ends_with(')') && open < raw.len() - 1 {
            let tool = raw[..open].trim();
            let specifier = raw[open + 1..raw.len() - 1].trim();
            if !tool.is_empty() {
                return ParsedRule {
                    tool: tool.to_string(),
                    specifier: if specifier.is_empty() {
                        None
                    } else {
                        Some(specifier.to_string())
                    },
                };
            }
        }
    }
    ParsedRule {
        tool: raw.to_string(),
        specifier: None,
    }
}

pub fn classify_rule(raw: &str) -> RiskAssessment {
    let parsed = parse_rule(raw);
    let tool = parsed.tool.to_ascii_lowercase();
    let specifier = parsed.specifier.as_deref();

    if tool.starts_with("mcp") || raw.to_ascii_lowercase().starts_with("mcp__") {
        let reason = match specifier {
            Some(value) => format!("MCP tool access granted: {}", redact::text(value)),
            None => "MCP tool access granted".to_string(),
        };
        return RiskAssessment::new(RiskLevel::High, RiskCategory::McpServer, reason);
    }

    if tool.starts_with("read_mcp") || tool.starts_with("list_mcp") {
        return RiskAssessment::new(
            RiskLevel::High,
            RiskCategory::McpServer,
            "MCP resource access is configured outside allowctl's tool policy",
        );
    }

    match tool.as_str() {
        "bash" | "powershell" | "shell" | "exec" | "execute" | "terminal" | "shelltool"
        | "run_shell_command" => classify_shell(specifier),
        "write" | "edit" | "multiedit" | "notebookedit" | "strreplace" | "apply_patch"
        | "write_file" | "replace" | "edittool" | "writefiletool" | "save_memory"
        | "memorytool" => classify_write(specifier),
        "read" | "view" | "open" | "ls" | "list" | "read_file" | "read_many_files"
        | "list_directory" | "readfiletool" => classify_read(specifier),
        "glob"
        | "grep"
        | "search"
        | "todowrite"
        | "todoread"
        | "think"
        | "globtool"
        | "grep_search"
        | "search_file_content"
        | "searchtexttool"
        | "write_todos"
        | "ask_user"
        | "enter_plan_mode"
        | "exit_plan_mode"
        | "get_internal_docs"
        | "update_topic" => RiskAssessment::new(
            RiskLevel::Low,
            RiskCategory::FileRead,
            "read-only tool access",
        ),
        // Claude Code session bookkeeping: no file, shell, or network reach.
        "askuserquestion" | "enterplanmode" | "exitplanmode" | "taskcreate" | "taskget"
        | "tasklist" | "taskupdate" | "taskstop" | "taskoutput" | "bashoutput" | "killshell"
        | "toolsearch" | "lsp" | "notebookread" | "listagents" | "reportfindings"
        | "waitformcpservers" | "cronlist" | "crondelete" => RiskAssessment::new(
            RiskLevel::Low,
            RiskCategory::Other,
            "session bookkeeping or read-only tool access",
        ),
        // Commands run by Monitor follow the Bash rules; its own rule covers
        // WebSocket connections.
        "monitor" => RiskAssessment::new(
            RiskLevel::High,
            RiskCategory::NetworkEgress,
            "can open WebSocket connections",
        ),
        "webfetch" | "websearch" | "web_search" | "browser" | "fetch" | "web_fetch"
        | "google_web_search" | "webfetchtool" | "googlesearchtool" => classify_network(specifier),
        "task" | "agent" | "subagent" | "workflow" | "dispatch" | "delegate" | "invoke_agent"
        | "complete_task" => RiskAssessment::new(
            RiskLevel::High,
            RiskCategory::AgentDelegation,
            "agent delegation can acquire additional tool access",
        ),
        "skill" => RiskAssessment::new(
            RiskLevel::Medium,
            RiskCategory::Other,
            "skill access executes third-party instructions",
        ),
        _ => RiskAssessment::new(
            RiskLevel::Unknown,
            RiskCategory::Other,
            format!(
                "unclassified permission rule {}",
                redact::rule_display(&parsed.tool, parsed.specifier.as_deref())
            ),
        ),
    }
}

fn classify_shell(specifier: Option<&str>) -> RiskAssessment {
    let Some(command) = specifier else {
        return RiskAssessment::new(
            RiskLevel::Critical,
            RiskCategory::ShellExecution,
            "unrestricted shell execution (no command scope)",
        );
    };
    let normalized = command.trim().to_ascii_lowercase();
    if normalized == "*" || normalized == "**" || normalized.is_empty() {
        return RiskAssessment::new(
            RiskLevel::Critical,
            RiskCategory::ShellExecution,
            "unrestricted shell execution wildcard",
        );
    }

    let dangerous = [
        "rm -rf",
        "rm -fr",
        "sudo",
        "chmod 777",
        "chown root",
        "mkfs",
        "dd if=",
        "curl | sh",
        "curl|sh",
        "wget | sh",
        "wget|sh",
        "bash -c",
        "sh -c",
        "git push --force",
        "git push -f",
        "shutdown",
        "reboot",
        "launchctl",
    ];
    if dangerous.iter().any(|needle| normalized.contains(needle)) {
        return RiskAssessment::new(
            RiskLevel::Critical,
            RiskCategory::ShellExecution,
            "shell command can cause destructive or privileged changes",
        );
    }

    let read_only_prefixes = [
        "ls",
        "cat",
        "head",
        "tail",
        "wc",
        "grep",
        "rg",
        "pwd",
        "echo",
        "which",
        "whoami",
        "stat",
        "file",
        "jq",
        "git status",
        "git diff",
        "git log",
        "git show",
        "npm test",
        "cargo test",
        "cargo check",
        "cargo build",
    ];
    if read_only_prefixes
        .iter()
        .any(|prefix| normalized.starts_with(prefix))
    {
        return RiskAssessment::new(
            RiskLevel::Medium,
            RiskCategory::ShellExecution,
            "scoped shell execution",
        );
    }

    RiskAssessment::new(
        RiskLevel::High,
        RiskCategory::ShellExecution,
        "scoped shell execution can modify the system",
    )
}

fn classify_write(specifier: Option<&str>) -> RiskAssessment {
    if specifier.is_some_and(is_sensitive_path) {
        RiskAssessment::new(
            RiskLevel::Critical,
            RiskCategory::CredentialAccess,
            "write access to a sensitive path",
        )
    } else {
        RiskAssessment::new(
            RiskLevel::High,
            RiskCategory::FileWrite,
            "file modification access",
        )
    }
}

fn classify_read(specifier: Option<&str>) -> RiskAssessment {
    let Some(specifier) = specifier else {
        return RiskAssessment::new(
            RiskLevel::High,
            RiskCategory::FileRead,
            "unrestricted file read access",
        );
    };
    if is_sensitive_path(specifier) {
        RiskAssessment::new(
            RiskLevel::Critical,
            RiskCategory::CredentialAccess,
            "read access to a sensitive path",
        )
    } else if specifier == "*" || specifier == "**" || specifier == "/" {
        RiskAssessment::new(
            RiskLevel::High,
            RiskCategory::FileRead,
            "broad file read wildcard",
        )
    } else {
        RiskAssessment::new(
            RiskLevel::Low,
            RiskCategory::FileRead,
            "scoped file read access",
        )
    }
}

fn classify_network(specifier: Option<&str>) -> RiskAssessment {
    match specifier {
        Some(value) if value.contains('*') => RiskAssessment::new(
            RiskLevel::High,
            RiskCategory::NetworkEgress,
            format!("network egress to any domain: {}", redact::text(value)),
        ),
        Some(value) => RiskAssessment::new(
            RiskLevel::Medium,
            RiskCategory::NetworkEgress,
            format!("network egress to {}", redact::text(value)),
        ),
        None => RiskAssessment::new(
            RiskLevel::High,
            RiskCategory::NetworkEgress,
            "unrestricted network access",
        ),
    }
}

pub fn is_sensitive_path(value: &str) -> bool {
    // Windows paths can be written either way.
    let value = value.to_ascii_lowercase().replace('\\', "/");
    [
        "/.ssh",
        ".ssh/",
        "id_rsa",
        "id_ed25519",
        "/.aws",
        ".aws/",
        "/.config/gcloud",
        "/.kube",
        ".netrc",
        "keychain",
        "/etc/shadow",
        "/etc/passwd",
        ".gnupg",
        ".docker/config.json",
        ".npmrc",
        ".pypirc",
        "/.claude.json",
        ".claude/settings",
        "/.codex/auth.json",
        "/.gemini/",
        ".gemini/",
        "oauth_creds",
        "trustedfolders",
        ".env",
        "credentials",
        "secrets",
        "private_key",
    ]
    .iter()
    .any(|needle| value.contains(needle))
}

pub fn classify_approval_policy(value: &str) -> RiskAssessment {
    match value {
        "never" => RiskAssessment::new(
            RiskLevel::Critical,
            RiskCategory::TrustBypass,
            "Codex approval policy 'never' executes commands without approval",
        ),
        "on-failure" => RiskAssessment::new(
            RiskLevel::High,
            RiskCategory::TrustBypass,
            "Codex approval policy 'on-failure' runs commands before asking",
        ),
        "on-request" => RiskAssessment::new(
            RiskLevel::Medium,
            RiskCategory::TrustBypass,
            "Codex approval policy 'on-request' allows the model to choose when to ask",
        ),
        "untrusted" => RiskAssessment::new(
            RiskLevel::Unknown,
            RiskCategory::TrustBypass,
            "Codex approval policy 'untrusted' is no longer supported; current Codex refuses to load this configuration",
        ),
        other => RiskAssessment::new(
            RiskLevel::Unknown,
            RiskCategory::TrustBypass,
            format!("unknown Codex approval policy {}", redact::text(other)),
        ),
    }
}

pub fn classify_sandbox_mode(value: &str) -> RiskAssessment {
    match value {
        "danger-full-access" => RiskAssessment::new(
            RiskLevel::Critical,
            RiskCategory::SandboxBypass,
            "Codex sandbox is disabled (danger-full-access)",
        ),
        "workspace-write" => RiskAssessment::new(
            RiskLevel::Medium,
            RiskCategory::FileWrite,
            "Codex sandbox permits writes inside the workspace",
        ),
        "read-only" => RiskAssessment::new(
            RiskLevel::Low,
            RiskCategory::FileWrite,
            "Codex sandbox is read-only",
        ),
        other => RiskAssessment::new(
            RiskLevel::Unknown,
            RiskCategory::SandboxBypass,
            format!("unknown Codex sandbox mode {}", redact::text(other)),
        ),
    }
}

pub fn classify_trust_level(value: &str) -> RiskAssessment {
    match value {
        "trusted" => RiskAssessment::new(
            RiskLevel::High,
            RiskCategory::TrustBypass,
            "project is trusted and may bypass approval prompts",
        ),
        "untrusted" => RiskAssessment::new(
            RiskLevel::Low,
            RiskCategory::TrustBypass,
            "project is untrusted",
        ),
        other => RiskAssessment::new(
            RiskLevel::Unknown,
            RiskCategory::TrustBypass,
            format!("unknown project trust level {}", redact::text(other)),
        ),
    }
}

pub fn is_shell_tool(tool: &str) -> bool {
    matches!(
        tool.to_ascii_lowercase().as_str(),
        "bash"
            | "powershell"
            | "shell"
            | "exec"
            | "execute"
            | "terminal"
            | "shelltool"
            | "run_shell_command"
    )
}

pub fn is_write_tool(tool: &str) -> bool {
    matches!(
        tool.to_ascii_lowercase().as_str(),
        "write"
            | "edit"
            | "multiedit"
            | "notebookedit"
            | "strreplace"
            | "apply_patch"
            | "write_file"
            | "replace"
            | "edittool"
            | "writefiletool"
            | "save_memory"
            | "memorytool"
    )
}

pub fn is_network_tool(tool: &str) -> bool {
    matches!(
        tool.to_ascii_lowercase().as_str(),
        "webfetch"
            | "websearch"
            | "web_search"
            | "browser"
            | "fetch"
            | "web_fetch"
            | "google_web_search"
            | "webfetchtool"
            | "googlesearchtool"
            | "monitor"
    )
}

pub fn is_read_tool(tool: &str) -> bool {
    let tool = tool.to_ascii_lowercase();
    matches!(
        tool.as_str(),
        "read"
            | "view"
            | "open"
            | "ls"
            | "list"
            | "glob"
            | "grep"
            | "search"
            | "todowrite"
            | "todoread"
            | "think"
            | "read_file"
            | "read_many_files"
            | "list_directory"
            | "globtool"
            | "grep_search"
            | "search_file_content"
            | "searchtexttool"
            | "write_todos"
            | "ask_user"
            | "enter_plan_mode"
            | "exit_plan_mode"
            | "get_internal_docs"
            | "update_topic"
            | "readfiletool"
    )
}

pub fn is_mcp_tool(tool: &str) -> bool {
    let tool = tool.to_ascii_lowercase();
    matches!(tool.as_str(), "mcp" | "mcp_server" | "mcp_tool")
        || tool.starts_with("mcp__")
        || tool.starts_with("mcp_")
}

pub fn is_delegation_tool(tool: &str) -> bool {
    matches!(
        tool.to_ascii_lowercase().as_str(),
        "task"
            | "agent"
            | "subagent"
            | "workflow"
            | "dispatch"
            | "delegate"
            | "invoke_agent"
            | "complete_task"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rules() {
        assert_eq!(
            parse_rule("Bash(ls:*)"),
            ParsedRule {
                tool: "Bash".into(),
                specifier: Some("ls:*".into())
            }
        );
        let mcp = parse_rule("mcp__github__create_issue");
        assert_eq!(mcp.tool, "mcp");
        assert_eq!(mcp.specifier.as_deref(), Some("mcp__github__create_issue"));
    }

    #[test]
    fn classifies_mcp_tool_names() {
        assert!(is_mcp_tool("mcp"));
        assert!(is_mcp_tool("mcp_server"));
        assert!(is_mcp_tool("mcp__github__create_issue"));
        assert!(is_mcp_tool("mcp_github_create_issue"));
        assert!(!is_mcp_tool("read_mcp_resource"));
    }

    #[test]
    fn unrestricted_shell_is_critical() {
        assert_eq!(classify_rule("Bash").level, RiskLevel::Critical);
        assert_eq!(classify_rule("Bash(*)").level, RiskLevel::Critical);
        assert_eq!(classify_rule("Bash(rm -rf /)").level, RiskLevel::Critical);
    }

    #[test]
    fn sensitive_reads_are_critical() {
        assert_eq!(
            classify_rule("Read(~/.ssh/id_rsa)").level,
            RiskLevel::Critical
        );
        assert_eq!(classify_rule("Read(./src/main.rs)").level, RiskLevel::Low);
    }

    #[test]
    fn broad_network_is_high() {
        assert_eq!(classify_rule("WebFetch(domain:*)").level, RiskLevel::High);
        assert_eq!(
            classify_rule("WebFetch(domain:example.com)").level,
            RiskLevel::Medium
        );
    }

    #[test]
    fn sensitive_paths_are_known_with_either_slash() {
        for path in [
            "~/.ssh/**",
            r"C:\Users\me\.ssh\**",
            r"C:\Users\me\.aws\config",
            r"C:\Users\me\.codex\auth.json",
            "//c/Users/me/.kube/config",
        ] {
            assert!(is_sensitive_path(path), "{path}");
        }
        assert!(!is_sensitive_path(r"C:\Users\me\project\src"));
    }

    #[test]
    fn codex_modes_are_classified() {
        assert_eq!(classify_approval_policy("never").level, RiskLevel::Critical);
        assert_eq!(
            classify_sandbox_mode("danger-full-access").level,
            RiskLevel::Critical
        );
        assert_eq!(classify_trust_level("trusted").level, RiskLevel::High);
    }
}
