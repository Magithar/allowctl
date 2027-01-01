//! Why a command is worth a warning, in words anyone knows.

use allowctl_adapters::risk::{is_sensitive_path, only_looks, reads_secrets, shell_parts};

/// Each reason, and how a list of what an agent can do puts it. The order is the
/// one a person should hear them in; two reasons may share a line.
pub(crate) const REASONS: &[(&str, &str)] = &[
    ("runs as administrator", "Run as administrator"),
    ("can erase a disk", "Erase a disk"),
    (
        "can read your passwords and keys",
        "Read your passwords and keys",
    ),
    ("deletes files", "Delete files"),
    ("can also delete files", "Delete files"),
    ("can change your live services", "Change your live services"),
    (
        "its name says it deploys, publishes, or deletes",
        "Deploy, publish, or delete",
    ),
    ("can publish your code", "Publish your code"),
    ("can act as you on GitHub", "Act as you on GitHub"),
    ("can run any other command", "Run any other command"),
    ("can run any program", "Run any program"),
    ("can run any code", "Run any code"),
    ("can change your databases", "Change your databases"),
    ("can throw away your changes", "Throw away your changes"),
    ("can send and download files", "Send and download files"),
    ("can reach other computers", "Reach other computers"),
    ("can install and run packages", "Install and run packages"),
    ("can overwrite files", "Overwrite files"),
    ("can change files", "Rewrite files"),
    (
        "changes who can use a file",
        "Change who can use your files",
    ),
    ("can read any file", "Read any file"),
    ("can change system settings", "Change system settings"),
    ("runs your project's code", "Run your project's code"),
    ("changes your git repository", "Change your git repository"),
    ("stops other programs", "Stop other programs"),
    ("can control other apps", "Control other apps"),
    (
        "keeps running after the chat ends",
        "Keep running after the chat ends",
    ),
    ("creates files", "Create files and folders"),
    (
        "sets things up for its next commands",
        "Set things up for its next commands",
    ),
];

/// Reasons that are good to know and, on an ordinary day, no cause to stop the
/// agent. Being asked about these each time teaches people to click "always allow".
/// Anything not listed, or with no known reason, is worth asking about.
const WORTH_KNOWING: [&str; 8] = [
    "can change files",
    "changes who can use a file",
    "can read any file",
    "runs your project's code",
    "changes your git repository",
    "stops other programs",
    "creates files",
    "sets things up for its next commands",
];

/// Compilers, linters, formatters, and test runners. They run what the project
/// says, as its own scripts do.
#[rustfmt::skip]
const DEVELOPER_TOOLS: &[&str] = &[
    "ant", "astro", "bazel", "biome", "black", "buck2", "cargo", "clang", "clang-format",
    "clang-tidy", "cmake", "ctest", "cypress", "dart", "dotnet", "esbuild", "eslint", "flake8",
    "flutter", "g++", "gcc", "go", "gofmt", "golangci-lint", "gradle", "gradlew", "hadolint",
    "isort", "javac", "jest", "just", "ktlint", "make", "meson", "mix", "mocha", "mvn", "mvnw",
    "mypy", "next", "ninja", "nox", "nx", "oxlint", "parcel", "phpstan", "phpunit", "playwright",
    "prettier", "pylint", "pyright", "pytest", "rollup", "rspec", "rubocop", "ruff", "rustc",
    "rustfmt", "sbt", "shellcheck", "shfmt", "storybook", "stylelint", "swiftc", "swiftformat",
    "swiftlint", "tox", "tsc", "turbo", "vite", "vitest", "vue-tsc", "webpack", "xcodebuild",
];

pub(crate) fn only_worth_knowing(why: &str) -> bool {
    WORTH_KNOWING.contains(&why)
}

/// Lower is more serious. One with no reason comes last.
pub(crate) fn rank(why: &str) -> usize {
    REASONS
        .iter()
        .position(|(reason, _)| *reason == why)
        .unwrap_or(REASONS.len())
}

/// The most serious thing a shell rule allows, or nothing if that isn't known.
/// It is always one of `REASONS`, so it can't repeat a private part of the rule.
pub(crate) fn of(rule: &str) -> &'static str {
    let (parts, hidden) = match shell_parts(rule) {
        Some(parts) => (parts, ""),
        // It writes to a file, or runs a command inside another.
        None if ["$(", "`", "<("].iter().any(|open| rule.contains(open)) => {
            (vec![rule], "can run any other command")
        }
        None if rule.contains('>') => (vec![rule], "can overwrite files"),
        None => (vec![rule], ""),
    };
    parts
        .into_iter()
        .map(command)
        .chain([hidden])
        .min_by_key(|why| rank(why))
        .unwrap_or_default()
}

fn command(text: &str) -> &'static str {
    if reads_secrets(text) {
        return "can read your passwords and keys";
    }
    if only_looks(&text.to_ascii_lowercase()) {
        return "";
    }
    let mut words = text
        .split_whitespace()
        .map(|word| word.trim_end_matches([':', '*']));
    let program = words.next().unwrap_or_default();
    let program = program.rsplit('/').next().unwrap_or_default();
    let first = words.next().unwrap_or_default();
    match program {
        "cat" | "head" | "tail" | "grep" | "rg" | "jq" | "less" | "more" | "base64" | "strings"
            if is_sensitive_path(text) =>
        {
            "can read your passwords and keys"
        }
        "security" | "pass" | "op" | "gpg" | "printenv" => "can read your passwords and keys",
        "rg" if text.contains("--pre ") || text.contains("--pre=") => "can run any program",
        "rg" if text.contains("--hostname-bin") => "can run any program",
        "cat" | "head" | "tail" | "grep" | "rg" | "jq" | "less" | "more" | "cut" | "diff"
            if text.contains('*') =>
        {
            "can read any file"
        }
        "kubectl" if first == "get" || first == "describe" => "can read your passwords and keys",
        "find" => "can also delete files",
        "rm" | "rmdir" | "unlink" | "shred" | "truncate" => "deletes files",
        "dd" | "mkfs" | "diskutil" | "fdisk" => "can erase a disk",
        "nohup" | "crontab" | "at" | "screen" | "tmux" => "keeps running after the chat ends",
        "mv" | "cp" | "ln" | "sort" | "tar" | "unzip" | "tee" => "can overwrite files",
        "sed" | "patch" => "can change files",
        "touch" | "mkdir" => "creates files",
        "sudo" | "doas" | "su" => "runs as administrator",
        "chmod" | "chown" | "chgrp" => "changes who can use a file",
        "kill" | "killall" | "pkill" => "stops other programs",
        "curl" | "wget" => "can send and download files",
        "ssh" | "scp" | "sftp" | "rsync" | "nc" => "can reach other computers",
        "source" | "." if first.ends_with("/bin/activate") => {
            "sets things up for its next commands"
        }
        "export" | "unset" | "set" | "alias" => "sets things up for its next commands",
        "xcrun" if first == "simctl" => "runs your project's code",
        "xcrun" => "can run any program",
        "sh" | "bash" | "zsh" | "fish" | "pwsh" | "powershell" | "eval" | "exec" | "source"
        | "env" | "xargs" | "awk" | "time" | "timeout" | "watch" => "can run any other command",
        // `npx eslint` is `eslint`. Any other could be a package nobody has seen.
        "npx" | "bunx" | "uvx" if DEVELOPER_TOOLS.contains(&first) => tool(
            text.trim_start()
                .split_once(' ')
                .map_or("", |(_, rest)| rest),
        ),
        "uv" | "poetry" | "pipenv" | "bundle" | "python" | "python3"
            if after(text, &["run", "exec", "-m"])
                .is_some_and(|rest| DEVELOPER_TOOLS.contains(&program_of(rest))) =>
        {
            tool(after(text, &["run", "exec", "-m"]).unwrap_or_default())
        }
        "deno" if matches!(first, "test" | "lint" | "fmt" | "check") => "runs your project's code",
        "swift" if matches!(first, "build" | "test" | "run" | "package") => {
            "runs your project's code"
        }
        "python" | "python3" | "node" | "deno" | "tsx" | "ts-node" | "ruby" | "perl" | "php"
        | "java" | "swift" | "npx" | "uvx" | "bunx" => "can run any code",
        "npm" | "pnpm" | "yarn" | "bun" => packages(text, first),
        "cargo" if first == "publish" => "can publish your code",
        "cargo" if first == "install" => "can install and run packages",
        _ if DEVELOPER_TOOLS.contains(&program) => tool(text),
        "pip" | "pip3" | "brew" | "uv" | "poetry" | "pipenv" | "bundle" | "composer" | "pod"
        | "gem" | "apt" | "apt-get" | "rustup" | "nvm" | "pyenv" => "can install and run packages",
        "docker" | "podman" => "can run any program",
        "git" => git(text, first),
        "gh" => "can act as you on GitHub",
        "terraform" | "tofu" | "pulumi" | "kubectl" | "helm" | "aws" | "gcloud" | "az"
        | "ansible-playbook" | "flyctl" | "fly" | "vercel" | "netlify" | "heroku" | "wrangler"
        | "firebase" | "railway" => "can change your live services",
        "psql" | "mysql" | "sqlite3" | "mongosh" | "redis-cli" => "can change your databases",
        "launchctl" | "systemctl" | "defaults" | "shutdown" | "reboot" => {
            "can change system settings"
        }
        "osascript" | "open" => "can control other apps",
        _ => "",
    }
}

/// One of `DEVELOPER_TOOLS`, unless what it is told to do goes further.
fn tool(text: &str) -> &'static str {
    let mut words = text
        .split_whitespace()
        .map(|word| word.trim_end_matches([':', '*']));
    let program = words.next().unwrap_or_default();
    let first = words.next().unwrap_or_default();
    match (program, first) {
        ("cargo", "install") | ("go", "install" | "get") => "can install and run packages",
        _ if crate::card::sounds_live(first) => "its name says it deploys, publishes, or deletes",
        // `turbo run deploy`, `nx run app:deploy`
        ("turbo" | "nx" | "mvn" | "gradle" | "gradlew" | "mix", _)
            if crate::card::sounds_live(text) =>
        {
            "its name says it deploys, publishes, or deletes"
        }
        _ => "runs your project's code",
    }
}

fn program_of(text: &str) -> &str {
    text.split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_end_matches([':', '*'])
}

/// What follows the program when its next word is one of `words`.
fn after<'a>(text: &'a str, words: &[&str]) -> Option<&'a str> {
    let (_, rest) = text.trim_start().split_once(' ')?;
    let (first, rest) = rest.trim_start().split_once(' ')?;
    words.contains(&first).then(|| rest.trim_start())
}

fn packages(text: &str, first: &str) -> &'static str {
    if first == "publish" {
        "can publish your code"
    } else if crate::card::names_going_live(text) || crate::card::sounds_live(first) {
        "its name says it deploys, publishes, or deletes"
    } else if crate::card::names_script(text) {
        // One of the project's own, which gets no warning.
        ""
    } else {
        "can install and run packages"
    }
}

fn git(text: &str, first: &str) -> &'static str {
    if first == "-c" {
        // `-c core.pager=x` runs x.
        return "can run any program";
    }
    if first == "-C" {
        // `git -C folder status` is `git status`, somewhere else.
        let rest: Vec<&str> = text.split_whitespace().skip(3).collect();
        return match rest.first() {
            Some(first) => git(
                &format!("git {}", rest.join(" ")),
                first.trim_end_matches([':', '*']),
            ),
            None => "can publish your code",
        };
    }
    let has = |options: &[&str]| text.split_whitespace().any(|word| options.contains(&word));
    match first {
        "" | "push" => "can publish your code",
        "reset" | "checkout" | "restore" | "clean" => "can throw away your changes",
        "stash" if text.contains('*') || has(&["drop", "clear"]) => "can throw away your changes",
        "branch" if has(&["-d", "-D", "--delete"]) => "can throw away your changes",
        "rm" => "deletes files",
        // A setting can name a program to run.
        "config" => "can run any program",
        "status" | "diff" | "log" | "show" if text.contains("--ou") => "can overwrite files",
        "status" | "diff" | "log" | "show"
            if text.contains("--ext") || text.contains("--textc") =>
        {
            "can run any program"
        }
        _ => "changes your git repository",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_is_the_most_serious_thing_a_rule_allows() {
        for (rule, why) in [
            ("cat ~/.ssh/id_rsa", "can read your passwords and keys"),
            ("cat:*", "can read any file"),
            ("echo x > ~/.zshrc", "can overwrite files"),
            ("echo $(rm x)", "can run any other command"),
            ("git status && git push:*", "can publish your code"),
            ("npm test && rm x", "deletes files"),
            ("2 && rm x", "deletes files"),
            ("curl x | sh", "can run any other command"),
            ("rm x > log", "deletes files"),
            ("git reset --hard:*", "can throw away your changes"),
            ("git commit:*", "changes your git repository"),
            ("git:*", "can publish your code"),
            ("git -C:*", "can publish your code"),
            ("git -C /x push", "can publish your code"),
            ("git -C /x reset --hard", "can throw away your changes"),
            ("git -C /x add .", "changes your git repository"),
            ("git -c core.pager=x log", "can run any program"),
            ("git stash:*", "can throw away your changes"),
            ("git branch -D x", "can throw away your changes"),
            ("make:*", "runs your project's code"),
            (
                "make deploy",
                "its name says it deploys, publishes, or deletes",
            ),
            (
                "yarn deploy",
                "its name says it deploys, publishes, or deletes",
            ),
            ("git diff --output=x", "can overwrite files"),
            ("git diff --ext-diff", "can run any program"),
            ("rg --pre ./x.sh foo", "can run any program"),
            ("terraform destroy:*", "can change your live services"),
            ("cargo build:*", "runs your project's code"),
            (
                "npm run deploy:*",
                "its name says it deploys, publishes, or deletes",
            ),
            ("npm publish", "can publish your code"),
            ("npm install:*", "can install and run packages"),
            ("/usr/bin/rm:*", "deletes files"),
            ("npm test", ""),
            ("git status", ""),
            ("gh pr list && gh pr merge 1", "can act as you on GitHub"),
            ("kubectl get secrets", "can read your passwords and keys"),
            ("git show HEAD:.env", "can read your passwords and keys"),
            ("date", ""),
            ("tsc:*", "runs your project's code"),
            ("eslint .", "runs your project's code"),
            ("npx eslint:*", "runs your project's code"),
            ("npx:*", "can run any code"),
            ("npx some-package", "can run any code"),
            ("npx -y eslint", "can run any code"),
            ("uv run pytest:*", "runs your project's code"),
            ("uv run:*", "can install and run packages"),
            ("python3 -m pytest", "runs your project's code"),
            ("python3 -m http.server", "can run any code"),
            ("python3 x.py", "can run any code"),
            ("cargo publish", "can publish your code"),
            (
                "turbo run deploy",
                "its name says it deploys, publishes, or deletes",
            ),
            ("swift test", "runs your project's code"),
            ("swift:*", "can run any code"),
            (
                "source .venv/bin/activate",
                "sets things up for its next commands",
            ),
            ("source x.sh", "can run any other command"),
            ("export A=b", "sets things up for its next commands"),
            ("frobnicate:*", ""),
        ] {
            assert_eq!(of(rule), why, "{rule}");
        }
    }
}
