<h1 align="center">allowctl</h1>

<p align="center">
  <a href="https://github.com/Magithar/allowctl/actions/workflows/ci.yml"><img src="https://github.com/Magithar/allowctl/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="https://www.npmjs.com/package/allowctl"><img src="https://img.shields.io/npm/v/allowctl.svg" alt="Latest npm version"/></a>
  <a href="https://www.npmjs.com/package/allowctl"><img src="https://img.shields.io/npm/dt/allowctl.svg?label=downloads" alt="Total npm downloads"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache 2.0"/></a>
</p>

<p align="center">
  <b>See what your AI coding agents can do without asking you, and make them ask first or read-only.</b><br/>
  Works with <a href="https://code.claude.com/docs">Claude Code</a>, <a href="https://developers.openai.com/codex">OpenAI Codex</a>, and <a href="https://opencode.ai">OpenCode</a>, with <a href="https://github.com/google-gemini/gemini-cli">Gemini CLI</a> as a preview.
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#your-first-run">First run</a> ·
  <a href="#is-it-safe-to-run">Is it safe?</a> ·
  <a href="#how-we-know-it-works">Proof</a> ·
  <a href="#something-not-working">Help</a> ·
  <a href="docs/reference.md">Reference</a>
</p>

<br/>

## Why allowctl

Agents like Claude Code can run commands and change files on your computer. Every time you choose "always allow", they keep that permission. `allowctl` shows you what they can do, riskiest first. It can make Claude Code ask you again before the risky ones, from commands and file changes to websites and connected tools, or switch your agents to look-but-don't-touch. You can undo it anytime.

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

It runs only on your computer and needs no account or token. It is a developer preview: commands may still change before 1.0, and the [changelog](CHANGELOG.md) lists every such change.

Ready? [Install it](#install), then try [your first run](#your-first-run).

---

## Install

You need [Node.js](https://nodejs.org) 18 or newer. Open a terminal and run:

```sh
npm install --global allowctl
```

No Node.js? See [other ways to install](docs/install.md).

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

In the list, `!` marks what is worth being asked about, such as deleting files. "Worth knowing" is for what agents do all day but could still surprise you, such as searching the web or changing files in a project folder.

"Ask me first" makes Claude Code ask before each thing marked `!`, and tells you if there is one it can't ask about. "Read-only" applies to all your agents and lasts until you undo it. Either way, you see what would change before you say yes.

**3. Start a new chat in your agent.** Chats that are already open keep their old permissions. (OpenCode 2 applies the change right away.)

**Changed your mind?** This puts your settings back:

```sh
allowctl undo
```

---

## Doesn't my agent already have a permissions menu?

Yes, and you should use it. The menu sets how much your agent asks in the chat you're in. `allowctl` is about what you have already said yes to: the saved permissions that every new chat starts with.

Claude Code's `/permissions` also lists saved rules, but only its own. `allowctl` shows all your agents in one place, riskiest first and in plain words, and can undo what it changes. It can't see a mode you pick for a single chat, only the saved default.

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

Two are enough for most people:

| Run this | To |
| --- | --- |
| [`allowctl`](#your-first-run) | See what your agents can do, and make them ask first or read-only |
| [`allowctl undo`](docs/reference.md#commands) | Undo the last change; repeat to undo earlier ones |

There are [more](docs/reference.md#commands), such as `allowctl revoke` to pick single permissions and `allowctl off` to also block web access.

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
- **It saves a copy first.** `undo` puts your settings back and keeps edits you made since.
- **It stays on your computer.** `allowctl` itself uses no network, account, or tracking. If you use it from inside an agent, that agent's model sees the results.
- **It hides secrets.** Rules are shown in shortened form, and only your user account can read the saved copies.

More in [state and safety](docs/reference.md#state-and-safety) and the [threat model](docs/threat-model.md).

---

## How we know it works

We made the agents read-only, then had them try to change files and run commands anyway:

- **Claude Code:** real sessions could not write files or run commands, even with `--dangerously-skip-permissions`.
- **Codex and OpenCode:** the real programs, driven by a scripted stand-in for the AI model, were refused when they tried to change files or use a connected tool. OpenCode was refused commands too. Codex can still run commands, but inside its own read-only sandbox.
- **"Ask me first":** in a separate check with the same kind of stand-in, Claude Code asked before commands, file changes, websites, and connected tools, and went ahead once approved.

These checks ran on specific versions, and none ran on Windows. See [which versions, and what was not tested](docs/reference.md#test-evidence).

You can check the download too. Each archive on [GitHub Releases](https://github.com/Magithar/allowctl/releases) carries a signed record that it was built from this repository. [How to check it](docs/install.md)

---

## Something not working?

**`command not found: allowctl`**: open a new terminal and try again. Installed with Cargo? See [this fix](docs/install.md#command-not-found-after-installing-with-cargo).

**My agent can still do everything**: start a new chat. Then run `allowctl verify`:

| Result | Meaning |
| --- | --- |
| `PASS` | The restrictions are in place. |
| `INCOMPLETE` | The restrictions are in place, but something outside allowctl's control remains. It lists what. |
| `FAIL` | Some restrictions are missing. It says what your agents can do again, and which command puts the restrictions back. |

After `allowctl undo`, `FAIL` is expected, because the restrictions are gone.

**`allowctl setup` says "not connected"**: most often, your agents are already read-only, which also blocks allowctl's own connection. Run `allowctl undo`, then `allowctl setup`. [More about `setup`](docs/reference.md#use-it-from-your-agent)

**Something else?** [Open an issue](https://github.com/Magithar/allowctl/issues).

---

## Compatibility

- **Supported:** [Claude Code](docs/reference.md#claude-code), [OpenAI Codex](docs/reference.md#codex), and [OpenCode](docs/reference.md#opencode) from 2.2.3
- **Preview:** [Gemini CLI](docs/reference.md#gemini-cli)

It runs on macOS and Linux. [Windows support](docs/reference.md#platforms) is experimental, so review every `--dry-run` there before applying.

[Other agents](docs/reference.md#other-agents), such as Cursor and GitHub Copilot CLI, are named if found, but not checked or changed. See [which versions were tested, and how](docs/reference.md#test-evidence), and the [known limitations](docs/reference.md#limitations).

---

## Learn more

- [Reference](docs/reference.md): every command, profile, exit code, and file it reads
- [Other ways to install](docs/install.md), without Node.js or from source
- [Show it on a dashboard](docs/reference.md#see-it-on-a-dashboard)
- [Agent Skill](skills/README.md): teaches coding agents to check and reduce permissions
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

See [the npm package](docs/npm-package.md) for how it works and how it is published.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

Apache-2.0.
