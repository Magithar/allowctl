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

    if is_read_only(&normalized) {
        if shell_parts(&normalized).is_some_and(|parts| parts.into_iter().any(reads_secrets)) {
            return RiskAssessment::new(
                RiskLevel::Critical,
                RiskCategory::ShellExecution,
                "shell command can read a sensitive path",
            );
        }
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

/// Commands that only look, whatever follows them. `does_more` has the
/// exceptions.
#[rustfmt::skip]
const LOOK_ONLY: &[&str] = &[
    "ls", "cat", "head", "tail", "wc", "grep", "rg", "pwd", "echo", "which", "whoami", "stat",
    "file", "jq",
    "arch", "basename", "cd", "cut", "date", "df", "diff", "dirname", "du", "find", "groups",
    "id", "lsof", "nproc", "printf", "ps", "readlink", "realpath", "seq", "sleep", "sort",
    "sw_vers", "test", "tr", "tree", "true", "type", "uname", "uptime",
    "git status", "git diff", "git log", "git show", "git blame", "git config --get",
    "git describe", "git ls-files", "git ls-tree", "git merge-base", "git rev-list",
    "git rev-parse", "git shortlog", "git stash list", "git worktree list",
    "gh issue list", "gh issue status", "gh issue view", "gh pr checks", "gh pr diff",
    "gh pr list", "gh pr status", "gh pr view", "gh release list", "gh release view",
    "gh repo list", "gh repo view", "gh run list", "gh run view", "gh run watch", "gh search",
    "gh workflow list", "gh workflow view",
    "docker compose logs", "docker compose ps", "docker images", "docker info",
    "docker inspect", "docker logs", "docker ps", "docker stats", "docker version",
    "kubectl describe", "kubectl explain", "kubectl get", "kubectl logs", "kubectl top",
    "kubectl version",
    "aws s3 ls", "aws sts get-caller-identity",
    "terraform plan", "terraform state list", "terraform validate", "terraform version",
    "brew deps", "brew info", "brew list", "brew outdated", "brew search",
    "cargo metadata", "cargo search", "cargo tree", "go doc", "go version",
    "xcrun simctl list",
    "pip check", "pip freeze", "pip list", "pip show",
    "pip3 check", "pip3 freeze", "pip3 list", "pip3 show",
    "npm info", "npm list", "npm ls", "npm outdated", "npm view",
    "pnpm list", "pnpm ls", "pnpm outdated", "pnpm why", "yarn info", "yarn list", "yarn why",
    // Runs what the project says, which is not worth a warning of its own.
    "npm test",
];

/// Whether every command on the line only looks, and none writes to a file.
fn is_read_only(line: &str) -> bool {
    shell_parts(line).is_some_and(|parts| parts.into_iter().all(only_looks))
}

/// Whether one command, in lower case, only looks.
pub fn only_looks(command: &str) -> bool {
    let command = command.trim();
    let listed = LOOK_ONLY.iter().any(|known| {
        command.strip_prefix(known).is_some_and(|rest| {
            // `ls` is not `lsyncd`.
            rest.is_empty() || rest.starts_with([' ', '\t', ':', '*'])
        })
    });
    (listed && !does_more(command)) || only_looks_as_written(command)
}

/// Commands that only look with these very words, and would do more with others.
fn only_looks_as_written(command: &str) -> bool {
    if command.contains('*') {
        return false;
    }
    let words: Vec<&str> = command.split_whitespace().collect();
    match words[..] {
        // A path could be any program, and it need not know `--version`.
        [program, "--version"] => !program.contains(['/', '\\', '=', '$']),
        ["node" | "npm" | "pnpm" | "yarn", "-v"] => true,
        ["git", "remote"] | ["git", "remote", "-v"] | ["go", "env"] => true,
        ["git", "branch", ref flags @ ..] => flags.iter().all(|flag| {
            matches!(
                *flag,
                "-a" | "-r" | "-v" | "-vv" | "--all" | "--list" | "--remotes" | "--show-current"
            )
        }),
        ["tar", mode, ref files @ ..] => {
            let mode = mode.trim_start_matches('-');
            // `tf` and `tzvf` list; any other option might not.
            (mode == "list" || (mode.starts_with('t') && mode.chars().all(|c| "tvzjf".contains(c))))
                && !files.iter().any(|file| file.starts_with('-'))
        }
        ["aws", _, action, ..] => action.starts_with("describe-") || action.starts_with("list-"),
        _ => false,
    }
}

/// Whether a command that usually only looks goes further: an option makes it
/// write a file or run a program, or a wildcard lets it print any file there is.
fn does_more(command: &str) -> bool {
    let words: Vec<&str> = command
        .split_whitespace()
        .map(|word| word.trim_matches(['"', '\'']))
        .collect();
    let has = |starts: &[&str]| {
        words
            .iter()
            .skip(1)
            .any(|word| starts.iter().any(|start| word.starts_with(start)))
    };
    let any_file = command.contains('*');
    let program = words.first().copied().unwrap_or_default();
    match program.trim_end_matches([':', '*']) {
        // Git takes any unique start of an option's name.
        "git" => has(&["--ou", "--ext", "--textc"]),
        "rg" => {
            any_file
                || words.iter().any(|word| {
                    let option = word.split('=').next().unwrap_or_default();
                    matches!(option, "--pre" | "--hostname-bin")
                })
        }
        // The wildcard could stand for `-delete`.
        "find" => any_file || has(&["-delete", "-exec", "-ok", "-fprint", "-fls"]),
        "sort" => {
            any_file
                || has(&["--o", "--co"])
                || words.iter().any(|word| {
                    word.starts_with('-') && !word.starts_with("--") && word.contains('o')
                })
        }
        "tree" => has(&["-o"]),
        "terraform" => has(&["-out", "--out"]),
        "kubectl" => words.iter().any(|word| {
            word.split([',', '/'])
                .any(|kind| matches!(kind, "secret" | "secrets"))
        }),
        "cat" | "cut" | "diff" | "head" | "tail" | "grep" | "jq" => any_file,
        _ => false,
    }
}

/// Whether a command that only looks shows what is in a file that holds secrets.
/// One that only names files, such as `ls ~/.ssh`, doesn't.
pub fn reads_secrets(command: &str) -> bool {
    let command = command.trim().to_ascii_lowercase();
    let program = command.split([' ', ':']).next().unwrap_or_default();
    let only_names = matches!(
        program,
        "ls" | "stat"
            | "file"
            | "wc"
            | "cd"
            | "du"
            | "tree"
            | "find"
            | "which"
            | "basename"
            | "dirname"
            | "realpath"
            | "readlink"
    );
    !only_names && only_looks(&command) && is_sensitive_path(&command)
}

/// Whether the line is one command that writes to no file and runs no other.
pub fn is_single_command(line: &str) -> bool {
    shell_parts(line).is_some_and(|parts| parts.len() == 1)
}

/// The commands that `|`, `&&`, `;` and the like join on one line. `None` if the
/// line also writes to a file, runs a command inside another, or has an open
/// quote: what it does can't be told from the commands' names.
pub fn shell_parts(line: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quote = None;
    let mut at = 0;
    while let Some(c) = line[at..].chars().next() {
        let rest = &line[at + c.len_utf8()..];
        let mut next = at + c.len_utf8();
        match (quote, c) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => {}
            (_, '\\') if rest.starts_with(['"', '\'', '\\']) => next += 1,
            (_, '`') => return None,
            (_, '$') if rest.starts_with('(') => return None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, '<') if rest.starts_with('(') => return None,
            (None, '>') => next = line.len() - after_harmless_redirect(rest)?.len(),
            // `&>` is a redirect.
            (None, '&') if rest.starts_with('>') => {}
            (None, '|' | '&' | ';' | '\n') => {
                parts.push(&line[start..at]);
                if rest.starts_with(c) {
                    next += 1;
                }
                start = next;
            }
            _ => {}
        }
        at = next;
    }
    if quote.is_some() {
        return None;
    }
    // `ls &` and `ls;` end with nothing after them.
    if parts.is_empty() || !line[start..].trim().is_empty() {
        parts.push(&line[start..]);
    }
    Some(parts)
}

/// What follows a redirect to nowhere (`2>/dev/null`) or to another stream
/// (`2>&1`), given the text after its `>`. `None` if it writes to a file.
fn after_harmless_redirect(rest: &str) -> Option<&str> {
    let target = rest.strip_prefix('>').unwrap_or(rest).trim_start();
    ["&1", "&2", "/dev/null"].iter().find_map(|harmless| {
        target.strip_prefix(harmless).filter(|after| {
            !after.starts_with(|c: char| !c.is_whitespace() && !matches!(c, '|' | '&' | ';' | ':'))
        })
    })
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
    } else if specifier == "*" || specifier == "**" || holds_a_home(specifier) {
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

/// Whether a path pattern takes in someone's whole home folder, or all of them.
fn holds_a_home(pattern: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase().replace('\\', "/");
    let absolute = pattern.starts_with(['/', '~', '$']) || pattern.get(1..3) == Some(":/");
    if !absolute {
        return false;
    }
    // Up to the first wildcard: `~/**/*.md` looks through all of `~`.
    let mut folders: Vec<&str> = pattern
        .split('/')
        .filter(|folder| !matches!(*folder, "" | "."))
        .take_while(|folder| !folder.contains('*'))
        .collect();
    // `C:/Users` and `//c/Users`.
    if folders.first().is_some_and(|drive| {
        drive.trim_end_matches(':').len() == 1
            && drive.starts_with(|c: char| c.is_ascii_alphabetic())
    }) {
        folders.remove(0);
    }
    matches!(
        folders[..],
        [] | ["~" | "$home" | "${home}" | "root"] | ["users" | "home"] | ["users" | "home", _]
    )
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
    let mut value = value.to_ascii_lowercase().replace('\\', "/");
    // Made to be shared, with no real values in them.
    for template in [".env.example", ".env.sample", ".env.template"] {
        value = value.replace(template, "");
    }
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
    fn a_harmless_first_word_does_not_vouch_for_the_rest() {
        for rule in [
            "Bash(echo x > ~/.zshrc)",
            "Bash(echo x >> notes.txt)",
            "Bash(cat a 2>/dev/null > b)",
            "Bash(echo x >/dev/null.txt)",
            "Bash(git status && git push:*)",
            "Bash(ls; rm x)",
            "Bash(ls & rm x)",
            "Bash(ls\nrm x)",
            "Bash(cat x | sh)",
            "Bash(npm test && rm x)",
            "Bash(echo $(rm x))",
            "Bash(echo \"$(rm x)\")",
            "Bash(echo `rm x`)",
            "Bash(cat <(rm x))",
            r"Bash(echo \' ; rm x)",
            "Bash(echo 'x)",
            "Bash(lsyncd:*)",
            "Bash(catalog)",
            "Bash(git difftool)",
            "Bash(cargo build:*)",
            "Bash(cargo test)",
            "Bash(cargo check)",
        ] {
            assert_eq!(classify_rule(rule).level, RiskLevel::High, "{rule}");
        }
    }

    #[test]
    fn looking_is_not_risky() {
        for rule in [
            "Bash(date)",
            "Bash(sleep 5)",
            "Bash(cd:*)",
            "Bash(cd x && git status)",
            "Bash(tree)",
            "Bash(lsof:*)",
            "Bash(find . -name x)",
            "Bash(sort -u a.txt)",
            "Bash(tar -tf a.tar)",
            "Bash(ls ~/.ssh)",
            "Bash(cat .env.example)",
            "Bash(gh pr list)",
            "Bash(gh pr view:*)",
            "Bash(kubectl get:*)",
            "Bash(docker ps)",
            "Bash(aws s3 ls:*)",
            "Bash(aws ec2 describe-instances)",
            "Bash(terraform plan:*)",
            "Bash(brew list)",
            "Bash(pip list)",
            "Bash(npm view x)",
            "Bash(git branch)",
            "Bash(git branch -a)",
            "Bash(git remote -v)",
            "Bash(python3 --version)",
            "Bash(node -v)",
            "Bash(go version)",
            "Bash(test -f x)",
            "Bash(xcrun simctl list)",
        ] {
            assert_eq!(classify_rule(rule).level, RiskLevel::Medium, "{rule}");
        }
    }

    /// Each is one step from a command that only looks.
    #[test]
    fn more_than_looking_is_still_risky() {
        for rule in [
            "Bash(find:*)",
            "Bash(find . -delete)",
            "Bash(find . -exec rm {} +)",
            "Bash(find . -name \"*.rs\")",
            "Bash(sort -o a b)",
            "Bash(sort -uo a b)",
            "Bash(sort --output=a b)",
            "Bash(sort:*)",
            "Bash(tree -o x)",
            "Bash(tar -xf a.tar)",
            "Bash(tar -tf a.tar --to-command=x)",
            "Bash(tar -tf:*)",
            "Bash(gh pr merge:*)",
            "Bash(gh pr:*)",
            "Bash(gh api:*)",
            "Bash(gh auth status)",
            "Bash(kubectl delete:*)",
            "Bash(kubectl:*)",
            "Bash(kubectl get secret x)",
            "Bash(kubectl get pods,secrets)",
            "Bash(docker run:*)",
            "Bash(docker psx)",
            "Bash(aws s3 rm:*)",
            "Bash(aws ec2 describe-instances:*)",
            "Bash(terraform apply)",
            "Bash(terraform plan -out=x)",
            "Bash(brew install:*)",
            "Bash(git branch -D x)",
            "Bash(git branch:*)",
            "Bash(git branch new)",
            "Bash(git remote add x y)",
            "Bash(git config x y)",
            "Bash(./x --version)",
            "Bash(python3 --version x)",
            "Bash(python3 --version:*)",
            "Bash(go env -w A=b)",
            "Bash(diff:*)",
            "Bash(date; rm x)",
        ] {
            assert!(
                classify_rule(rule).level.is_at_least(RiskLevel::High),
                "{rule}"
            );
        }
    }

    #[test]
    fn a_command_that_can_do_more_than_read_is_risky() {
        for rule in [
            "Bash(cat:*)",
            "Bash(cat *)",
            "Bash(head -5 *)",
            "Bash(tail:*)",
            "Bash(grep:*)",
            "Bash(rg:*)",
            "Bash(jq:*)",
            "Bash(ls | cat *)",
            "Bash(git diff --output=/tmp/x)",
            "Bash(git log '--output=x')",
            "Bash(git diff --ext-diff)",
            "Bash(rg --pre ./x.sh foo)",
            "Bash(rg --pre=./x.sh foo)",
        ] {
            assert_eq!(classify_rule(rule).level, RiskLevel::High, "{rule}");
        }
        for rule in [
            "Bash(cat)",
            "Bash(rg --pretty foo)",
            "Bash(git diff --stat)",
            "Bash(wc:*)",
        ] {
            assert_eq!(classify_rule(rule).level, RiskLevel::Medium, "{rule}");
        }
    }

    #[test]
    fn reading_a_whole_home_folder_is_risky() {
        for rule in [
            "Read(~/**)",
            "Read(~)",
            "Read(~/**/*.md)",
            "Read(/**)",
            "Read(//**)",
            "Read(//Users/**)",
            "Read(//Users/me/**)",
            "Read(//home/me/)",
            "Read($HOME/**)",
            r"Read(C:\Users\me\**)",
            "Read(//c/Users/**)",
        ] {
            assert_eq!(classify_rule(rule).level, RiskLevel::High, "{rule}");
        }
        for rule in [
            "Read(src/**)",
            "Read(./**)",
            "Read(**/*.rs)",
            "Read(~/code/**)",
            "Read(//Users/me/code/**)",
            "Read(//tmp/**)",
        ] {
            assert_eq!(classify_rule(rule).level, RiskLevel::Low, "{rule}");
        }
    }

    #[test]
    fn commands_that_only_read_stay_lower_risk() {
        for rule in [
            "Bash(ls)",
            "Bash(ls:*)",
            "Bash(ls *)",
            "Bash(git status*)",
            "Bash(cat README.md)",
            "Bash(echo hello)",
            "Bash(npm test)",
            "Bash(git log | head -5)",
            "Bash(git status && git diff:*)",
            "Bash(ls 2>/dev/null)",
            "Bash(ls &> /dev/null)",
            "Bash(ls 2>&1 | wc -l)",
            "Bash(ls;)",
            "Bash(grep -E 'a|b > c' x)",
            r#"Bash(grep "a\"|b" x)"#,
        ] {
            assert_eq!(classify_rule(rule).level, RiskLevel::Medium, "{rule}");
        }
    }

    #[test]
    fn commands_that_read_secrets_are_critical() {
        for rule in [
            "Bash(cat ~/.ssh/id_rsa)",
            "Bash(head -1 ~/.aws/credentials)",
            r"PowerShell(cat C:\Users\me\.ssh\id_rsa)",
            "Bash(ls && cat .env)",
            "Bash(cat .env.example .env)",
            "Bash(git show HEAD:.env)",
        ] {
            assert_eq!(classify_rule(rule).level, RiskLevel::Critical, "{rule}");
        }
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
