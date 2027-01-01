//! Display-safe summaries of configuration text.
//!
//! Permission rules are free-form: Claude Code records approved commands
//! verbatim, so a rule can carry a token, password, or signed URL. Nothing that
//! leaves the process (terminal, JSON, saved scans, receipts, audit log, errors)
//! may contain raw rule text. Rules are identified by their stable id and shown
//! through these summaries; exact bytes live only in owner-only snapshots.

const ELLIPSIS: &str = "…";
const MAX_SAFE_LEN: usize = 120;

const SECRET_MARKERS: &[&str] = &[
    "token",
    "secret",
    "passw",
    "passwd",
    "bearer",
    "apikey",
    "api_key",
    "api-key",
    "authorization",
    "credential",
    "private",
    "session",
    "cookie",
    "signature",
    "sig=",
    "key=",
];

const SHELL_TOOLS: &[&str] = &[
    "bash",
    "powershell",
    "monitor",
    "shell",
    "exec",
    "execute",
    "terminal",
];

/// Summary of a permission rule, for example `Bash(curl …)` or `Read(src/**)`.
pub fn rule_display(tool: &str, specifier: Option<&str>) -> String {
    let tool_label = if is_identifier(tool) { tool } else { "<rule>" };
    match specifier {
        None => tool_label.to_string(),
        Some(specifier) => {
            let summary = if SHELL_TOOLS.contains(&tool.to_ascii_lowercase().as_str()) {
                command_summary(specifier)
            } else {
                text(specifier)
            };
            format!("{tool_label}({summary})")
        }
    }
}

/// `value` when it cannot plausibly carry a credential, otherwise `…`.
pub fn text(value: &str) -> String {
    if looks_safe(value) {
        value.to_string()
    } else {
        ELLIPSIS.to_string()
    }
}

/// Only the executable of a shell command; arguments routinely carry secrets.
fn command_summary(command: &str) -> String {
    let command = command.trim();
    if matches!(command, "" | "*" | "**") {
        return command.to_string();
    }
    let first = command.split_whitespace().next().unwrap_or("");
    let base = first.trim_end_matches(":*");
    let suffix = &first[base.len()..];
    let program = base.rsplit('/').next().unwrap_or(base);
    if !is_identifier(program) || !looks_safe(program) {
        return ELLIPSIS.to_string();
    }
    match command[first.len()..].trim() {
        "" => format!("{program}{suffix}"),
        rest @ ("*" | ":*") => format!("{program}{suffix} {rest}"),
        _ => format!("{program} {ELLIPSIS}"),
    }
}

/// Programs whose first words name a subcommand, never a secret.
const SUBCOMMANDS: &[&str] = &[
    "brew", "bun", "cargo", "deno", "docker", "gh", "git", "go", "kubectl", "make", "npm", "pip",
    "pip3", "pnpm", "uv", "yarn",
];

/// A shell rule by its program and subcommand, such as `npm run test`. `…` stands
/// for anything else it says, as in `git commit …`; `None` if it can't be named.
pub fn command_name(specifier: &str) -> Option<String> {
    let command = specifier.trim_end_matches('*').trim_end();
    let command = command.strip_suffix(':').unwrap_or(command);
    let mut words = command.split_whitespace();
    let program = words.next()?.rsplit('/').next()?;
    if !is_identifier(program) || !looks_safe(program) {
        return None;
    }
    let mut name = program.to_string();
    let mut rest = words.peekable();
    if SUBCOMMANDS.contains(&program) {
        for _ in 0..2 {
            let Some(word) = rest.next_if(|word| is_subcommand(word)) else {
                break;
            };
            name = format!("{name} {word}");
        }
    }
    if rest.peek().is_some() {
        name = format!("{name} {ELLIPSIS}");
    }
    Some(name)
}

fn is_subcommand(word: &str) -> bool {
    word.len() <= 20
        && word.starts_with(|first: char| first.is_ascii_lowercase())
        && word
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || matches!(ch, '-' | ':'))
        && looks_safe(word)
}

/// A path with only the parts hidden that could be a credential.
pub fn path(value: &str) -> String {
    let windows = is_windows_path(value);
    value
        .split_inclusive(|ch| ch == '/' || (windows && ch == '\\'))
        .map(|piece| {
            let end = piece
                .strip_suffix('/')
                .or_else(|| piece.strip_suffix('\\').filter(|_| windows))
                .unwrap_or(piece)
                .len();
            let (part, separator) = piece.split_at(end);
            // Plain words name a folder: `private-notes` is not a password.
            if part.is_empty() || is_wordy(part) {
                piece.to_string()
            } else {
                text(part) + separator
            }
        })
        .collect()
}

/// `C:\Users\me` or `\\server\share`. Anywhere else, a backslash is part of a name.
fn is_windows_path(value: &str) -> bool {
    value.starts_with("\\\\")
        || matches!(value.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic())
}

/// Only letters, separators, and numbers of up to four digits, in words short
/// enough not to be a key.
fn is_wordy(value: &str) -> bool {
    value.len() <= MAX_SAFE_LEN
        && value.split(['-', '_', '.', ' ']).all(|word| {
            word.len() <= 20
                && (word.chars().all(|ch| ch.is_ascii_alphabetic())
                    || (word.len() <= 4 && word.chars().all(|ch| ch.is_ascii_digit())))
        })
}

fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':'))
}

fn looks_safe(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_SAFE_LEN {
        return false;
    }
    if !value.chars().all(|ch| {
        ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                ' ' | '.' | '/' | '~' | '*' | ':' | '_' | '-' | '+' | ',' | '@' | '(' | ')'
            )
    }) {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    if SECRET_MARKERS.iter().any(|marker| lower.contains(marker)) {
        return false;
    }
    // Long unbroken alphanumeric runs look like keys, hashes, or tokens.
    let mut run = 0usize;
    let mut digits = false;
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            run += 1;
            digits |= ch.is_ascii_digit();
            if run >= 32 || (run >= 16 && digits) {
                return false;
            }
        } else {
            run = 0;
            digits = false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_named_without_their_arguments() {
        for (rule, name) in [
            ("npm run test:*", "npm run test"),
            ("npm run test:unit *", "npm run test:unit"),
            ("git status", "git status"),
            ("git:*", "git"),
            ("git commit -m hunter2", "git commit …"),
            ("npm config set registry x", "npm config set …"),
            ("npm run abc123", "npm run …"),
            ("mysql -phunter", "mysql …"),
            ("mysql hunter", "mysql …"),
        ] {
            assert_eq!(command_name(rule).as_deref(), Some(name), "{rule}");
        }
        assert_eq!(command_name("2>&1 ls"), None);
        assert_eq!(
            path("/Users/me/0123456789abcdef0123/app"),
            "/Users/me/…/app"
        );
        for shown in ["/private/tmp/token-app", "/x/secret santa_2024"] {
            assert_eq!(path(shown), shown);
        }
        for hidden in ["/x/token-a1b2c3d4", "/x/key=abc"] {
            assert_eq!(path(hidden), "/x/…");
        }
        for (windows, shown) in [
            (r"C:\Users\me\old-app", r"C:\Users\me\old-app"),
            (
                r"C:\Users\RUNNER~1\Temp\.tmpAb12\gone0",
                r"C:\Users\RUNNER~1\Temp\.tmpAb12\gone0",
            ),
            (r"\\server\share\app", r"\\server\share\app"),
            (r"D:\x/app", r"D:\x/app"),
            (r"C:\x\token-a1b2c3d4\app", r"C:\x\…\app"),
            (r"C:\x\key=abc", r"C:\x\…"),
            // Not a Windows path, so the backslash is part of the name.
            (r"/x/a\b/app", "/x/…/app"),
        ] {
            assert_eq!(path(windows), shown);
        }
    }

    #[test]
    fn shell_rules_show_only_the_program() {
        assert_eq!(rule_display("Bash", None), "Bash");
        assert_eq!(rule_display("Bash", Some("ls:*")), "Bash(ls:*)");
        assert_eq!(rule_display("Bash", Some("npm test *")), "Bash(npm …)");
        assert_eq!(rule_display("Bash", Some("git push")), "Bash(git …)");
        assert_eq!(
            rule_display(
                "Bash",
                Some("curl -H \"Authorization: Bearer sk-ant-api03-abcdef\" https://x")
            ),
            "Bash(curl …)"
        );
        assert_eq!(
            rule_display("Bash", Some("GITHUB_TOKEN=ghp_abc123 gh pr list")),
            "Bash(…)"
        );
        assert_eq!(rule_display("Bash", Some("/usr/bin/env:*")), "Bash(env:*)");
        assert_eq!(
            rule_display("PowerShell", Some("Connect-Thing hunter2")),
            "PowerShell(Connect-Thing …)"
        );
    }

    #[test]
    fn paths_and_names_are_kept_when_they_look_safe() {
        assert_eq!(rule_display("Read", Some("src/**")), "Read(src/**)");
        assert_eq!(
            rule_display("WebFetch", Some("domain:example.com")),
            "WebFetch(domain:example.com)"
        );
        assert_eq!(
            rule_display("mcp", Some("mcp__github__list")),
            "mcp(mcp__github__list)"
        );
    }

    #[test]
    fn credential_shaped_text_is_withheld() {
        for value in [
            "https://x.io/?token=abc",
            "ghp_0123456789abcdefABCDEF0123456789",
            "sk-ant-api03-ABCDEFGH12345678",
            "~/.secrets/key",
            "Bearer abc",
            "a=b",
            "line\nbreak",
            "\u{1b}[31m",
        ] {
            assert_eq!(text(value), ELLIPSIS, "{value:?}");
        }
        assert_eq!(rule_display("We\u{1b}b", Some("x")), "<rule>(x)");
    }
}
