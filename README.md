<h1 align="center">allowctl</h1>

<p align="center">
  <a href="https://github.com/Magithar/allowctl/actions/workflows/ci.yml"><img src="https://github.com/Magithar/allowctl/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="https://www.npmjs.com/package/allowctl"><img src="https://img.shields.io/npm/dt/allowctl.svg?label=downloads" alt="Total npm downloads"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache 2.0"/></a>
  <a href="https://rustup.rs"><img src="https://img.shields.io/badge/Rust-1.89%2B-orange.svg" alt="Rust 1.89 or newer"/></a>
</p>

<p align="center">
  <b>See what your AI coding agents can do without asking you, and make them ask first or read-only.</b><br/>
  Works with <a href="https://code.claude.com/docs">Claude Code</a>, <a href="https://developers.openai.com/codex">OpenAI Codex</a>, and <a href="https://opencode.ai">OpenCode</a>, with <a href="https://github.com/google-gemini/gemini-cli">Gemini CLI</a> as a preview.
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#your-first-run">First run</a> ·
  <a href="#prefer-to-click">Use it from your agent</a> ·
  <a href="#everyday-commands">Commands</a> ·
  <a href="#is-it-safe-to-run">Is it safe?</a> ·
  <a href="#something-not-working">Help</a> ·
  <a href="#compatibility">Compatibility</a> ·
  <a href="docs/reference.md">Reference</a>
</p>

<br/>

## Why allowctl

Agents like Claude Code can run commands and change files on your computer. Every time you choose "always allow", they keep that permission. `allowctl` shows you what they can do, riskiest first. It can make Claude Code ask you again before the risky commands, or switch your agents to look-but-don't-touch. You can undo it anytime.

```text
Claude Code can do this without asking you:

  ! Delete files (rm)
  ! Publish your code (git push)
  ! Send and download files (curl)
    and 2 lower-risk things
```

Choose "Ask me first", and you get:

```text
Done. Claude Code will ask you before rm, git push, and curl.
```

It runs only on your computer and needs no account or token. Ready? [Install it](#install), then try [your first run](#your-first-run).

---

## Install

You need [Node.js](https://nodejs.org) 18 or newer. Open a terminal and run:

```sh
npm install --global allowctl
```

No Node.js? See [more ways to install](#more-ways-to-install).

If you later see `command not found`, see [Something not working?](#something-not-working)

---

## Your first run

**1. See what your agents can do.** This only looks; it changes nothing unless you say yes.

```sh
allowctl
```

**2. Choose what to do about it.** After the list, `allowctl` asks:

```text
  1. Ask me first
  2. Read-only: look, but don't touch

Type 1 or 2, or press Enter to leave it as it is:
```

"Ask me first" makes Claude Code ask before each risky command; the rest stays as it is. "Read-only" lasts until you undo it. Either way, you see exactly what would change first: type `y` to go ahead, or press Enter to leave everything as it is. If there is a risky command Claude Code can't be told to ask about, `allowctl` says why. If there is none it could ask about, it offers only read-only. If nothing risky is allowed, it says so and leaves you alone.

**3. Start a new chat in your agent.** Chats that are already open keep their old permissions. (OpenCode 2 applies the change right away.)

**Changed your mind?** This puts your settings back:

```sh
allowctl undo
```

---

## Prefer to click?

Connect `allowctl` to your agents once:

```sh
allowctl setup
```

Then start a new chat in Claude Code, Codex, or OpenCode and say:

> Use allowctl to make you read-only.

The agent shows you every change and asks for your approval. If you can choose, pick "Allow once" rather than "Allow always", so that it asks every time. To undo, run `allowctl undo` in a terminal; the agent connection has no undo, on purpose. [More about this](docs/reference.md#use-it-from-your-agent)

---

## Everyday commands

| Run this | To |
| --- | --- |
| [`allowctl`](#your-first-run) | See what your agents can do, and make them ask first or read-only |
| [`allowctl readonly`](#readonly-or-off) | Let agents look but not touch |
| [`allowctl off`](#readonly-or-off) | Do the same, and also block web access |
| [`allowctl revoke`](docs/reference.md#commands) | Pick from the full list what Claude Code must ask about first, or what your agents may never do |
| [`allowctl tidy`](docs/reference.md#commands) | Stop Codex trusting folders that no longer exist |
| [`allowctl verify`](#something-not-working) | Check that the restrictions are still in place |
| [`allowctl undo`](docs/reference.md#commands) | Undo the last change, after naming it; repeat to undo earlier ones |
| [`allowctl setup`](#prefer-to-click) | Approve changes from inside your agent |

Every command that changes something asks first. Useful extras:

- `--agent claude` changes one agent instead of all of them (also `codex`, `opencode`, or `gemini`).
- `--dry-run` shows what `readonly` or `off` would do, without doing it.
- `--details` shows every rule, file, and check.

See [all commands](docs/reference.md#commands).

### `readonly` or `off`?

For Claude Code, OpenCode, and Gemini CLI:

| Your agent can | `readonly` | `off` |
| --- | --- | --- |
| Read files | Yes | Yes |
| Use the web | Yes | No |
| Run commands | No | No |
| Change files | No | No |
| Start other agents | No | No |
| Use connected tools (MCP) | No | No |

**Codex works differently.** In both modes it can still run commands that only read, and it must ask you before it changes a file or uses the internet from a command. Connected tools are blocked. Its built-in web search is not blocked; after `off`, allowctl reports it if it is on. `off` also stops Codex from trusting your projects.

See [exactly what changes for each agent](docs/reference.md#profiles).

---

## See it on a dashboard

[modBOARD](https://github.com/Magithar/modboard), a task board for you and your agents, can show what allowctl finds as a card: each problem in one sentence, with its fix.

```text
Access                                           2 to fix

●  Claude can run 3 risky commands without asking
   find, nohup and one allowctl can't name
   Fix: type /permissions in Claude Code

○  Codex still trusts 380 folders that are gone
   Fix: run allowctl tidy

✓  Gemini and OpenCode are fine
```

With both installed, add it once:

```sh
board blocks add access --run "allowctl status --line --card" --title Access
```

This needs modBOARD 0.16.0 or newer (`npm install --global modboard`). The card itself changes nothing; in the modBOARD panel, buttons can run `allowctl revoke --ask` and `allowctl tidy` for you, with an undo. "Fine" means allowctl found nothing to fix, not that an agent is fully safe.

---

## What it can't do

`allowctl` edits your agents' settings files. It is not a sandbox, and it does not:

- close chats that are already open
- sign you out or cancel logins
- control hooks, plugins, or options you pass when you start an agent
- override rules set by your company

When something like this is left over, `allowctl` tells you instead of claiming that everything is locked down.

---

## Is it safe to run?

- **It asks first.** Every change is shown before you approve it.
- **It saves a copy first.** Your exact settings are saved before every change, and `undo` puts them back. It undoes one change and never loosens a later one. If a file was edited in the meantime, `undo` takes back only what allowctl changed and keeps the rest. If it can't tell the two apart, it stops and changes nothing.
- **It stays on your computer.** `allowctl` itself uses no network, account, or tracking. If you use it from inside an agent, that agent's model sees the results.
- **It hides secrets.** Rules are shown in shortened form. The saved copies can contain secrets from your settings, so only your user account can read them (in `~/.allowctl`), and `undo` deletes the ones it no longer needs.

More in [state and safety](docs/reference.md#state-and-safety) and the [threat model](docs/threat-model.md).

---

## Something not working?

**`command not found: allowctl`**: if you installed with npm, open a new terminal and try again. If you installed with Cargo, your terminal doesn't know where Cargo installs programs. Run this once, then try again (on Linux, use `~/.bashrc` instead of `~/.zshrc`):

```sh
echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
```

**My agent can still do everything**: start a new chat. Then run `allowctl verify`, which answers with one of these:

| Result | Meaning |
| --- | --- |
| `PASS` | The restrictions are in place. If you only removed single permissions, it says that nothing else was checked. |
| `INCOMPLETE` | The restrictions are in place, but something outside allowctl's control remains. It lists what. |
| `FAIL` | Some restrictions are missing. It says what your agents can do again, and which command puts the restrictions back. |

These also set the [exit code](docs/reference.md#exit-codes). After `allowctl undo`, `FAIL` is expected, because the restrictions are gone.

**`allowctl setup` says "not connected"**: the reason is printed next to it. Most often, your agents are already read-only, which also blocks allowctl's own connection. Run `allowctl undo`, then `allowctl setup`. [More about `setup`](docs/reference.md#use-it-from-your-agent)

**Something else?** [Open an issue](https://github.com/Magithar/allowctl/issues).

---

## Compatibility

| Agent | Status | Last tested version |
| --- | --- | --- |
| [Claude Code](docs/reference.md#claude-code) | Supported | 2.1.358 (2026-12-29) |
| [OpenAI Codex](docs/reference.md#codex) | Supported | 0.172.0 (2026-12-24) |
| [OpenCode](docs/reference.md#opencode) | Supported from 2.2.3 | 2.4.5 (2026-12-24) |
| [Gemini CLI](docs/reference.md#gemini-cli) | Preview | 0.64.0 (2026-12-29) |

It runs on macOS and Linux. [Windows support](docs/reference.md#platforms) is experimental, so review every `--dry-run` there before applying.

[Other agents](docs/reference.md#other-agents), such as Cursor and GitHub Copilot CLI, are named if found, but not checked or changed. See [how each agent was tested](docs/reference.md#test-evidence) and the [known limitations](docs/reference.md#limitations).

---

## More ways to install

**Try it without installing** (Node.js 18 or newer):

```sh
npx allowctl scan --all
```

**Without Node.js, on macOS or Linux:** paste this in a terminal. It downloads allowctl from [GitHub Releases](https://github.com/Magithar/allowctl/releases), checks the file, and asks for your password to put it in `/usr/local/bin`:

```sh
file="allowctl-v0.2.1-$(uname -m | sed 's/arm64/aarch64/')-$(uname -s | sed 's/Darwin/apple-darwin/; s/Linux/unknown-linux-musl/')"
url="https://github.com/Magithar/allowctl/releases/download/v0.2.1"
curl -fsSLO "$url/$file.tar.gz" &&
  curl -fsSL "$url/SHA256SUMS" | grep "$file" | shasum -a 256 -c &&
  tar -xzf "$file.tar.gz" &&
  sudo mkdir -p /usr/local/bin &&
  sudo mv "$file/allowctl" /usr/local/bin/
```

**Download by hand:** get the archive for your computer from [GitHub Releases](https://github.com/Magithar/allowctl/releases), check it against `SHA256SUMS`, and put the `allowctl` program from it in a folder on your `PATH`. Each archive has a build provenance attestation you can check with `gh attestation verify <archive> --repo Magithar/allowctl`.

<details>
<summary>macOS says Apple cannot verify the downloaded file</summary>

On macOS, the binaries are not yet signed with an Apple Developer ID. An archive downloaded in a browser is quarantined, and Gatekeeper refuses to run the binary, saying Apple cannot verify it. Installs with npm, `curl`, or `gh release download` do not set the quarantine flag and are not affected. If you downloaded in a browser, check the archive against `SHA256SUMS` first, then remove the quarantine flag from the extracted binary:

```sh
xattr -d com.apple.quarantine ./allowctl
```

</details>

| Computer | Archive ends in |
| --- | --- |
| Mac, Apple silicon | `aarch64-apple-darwin.tar.gz` |
| Mac, Intel | `x86_64-apple-darwin.tar.gz` |
| Linux, arm64 | `aarch64-unknown-linux-musl.tar.gz` |
| Linux, x64 | `x86_64-unknown-linux-musl.tar.gz` |
| Windows, arm64 (experimental) | `aarch64-pc-windows-msvc.zip` |
| Windows, x64 (experimental) | `x86_64-pc-windows-msvc.zip` |

**From source**, with [Rust](https://rustup.rs) 1.89 or newer:

```sh
cargo install --locked --git https://github.com/Magithar/allowctl allowctl
```

**From a checkout** of this repository:

```sh
cargo install --locked --path crates/allowctl-cli
```

**Agent Skill.** The repository also ships a skill that teaches coding agents to check and reduce permissions, and to change nothing unless you ask. See [skills/README.md](skills/README.md) to install it.

---

## Learn more

- [Reference](docs/reference.md): every command, profile, exit code, and file it reads
- [Architecture](docs/architecture.md) and [threat model](docs/threat-model.md)
- [Roadmap](docs/tasks.md) and [changelog](CHANGELOG.md)

---

## Contributing

Build it, then run the checks:

```sh
cargo build --release        # binary: target/release/allowctl
cargo test --workspace
cargo clippy --workspace --all-targets
npm test --prefix packages/npm
node scripts/validate-skills.mjs
```

Build npm tarballs for one or more Rust targets:

```sh
./scripts/package-npm.sh aarch64-apple-darwin x86_64-unknown-linux-musl
```

See [the npm package](docs/npm-package.md) for how it works and how it is published.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

Apache-2.0.
