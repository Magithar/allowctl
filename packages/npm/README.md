# allowctl

**See what your AI coding agents can do without asking you, and make them ask first or read-only.**

Works with Claude Code, OpenAI Codex, and OpenCode, with Gemini CLI as a preview.

Agents like Claude Code can run commands and change files on your computer. Every time you choose "always allow", they keep that permission. `allowctl` shows you what they can do, riskiest first. It can make Claude Code ask you again before the risky ones, from commands and file changes to websites and connected tools, or switch your agents to look-but-don't-touch. You can undo it anytime.

```text
Claude Code can do this without asking you:

  ! Delete files (rm)
  ! Publish your code (git push)
  ! Send and download files (curl)
    and 2 lower-risk things
```

## Install

You need [Node.js](https://nodejs.org) 18 or newer.

```sh
npm install --global allowctl
```

Or look first, without installing:

```sh
npx allowctl scan --all
```

## Your first run

```sh
allowctl
```

It lists what your agents can do, then offers to make Claude Code ask first or your agents read-only. Nothing changes unless you type `y`. After a change, start a new chat in your agent, because chats that are already open keep their old permissions.

To put your settings back:

```sh
allowctl undo
```

## Everyday commands

| Run this | To |
| --- | --- |
| `allowctl` | See what your agents can do, and make them ask first or read-only |
| `allowctl undo` | Undo the last change; repeat to undo earlier ones |

For the rest, see [all commands](https://github.com/Magithar/allowctl/blob/main/docs/reference.md#commands).

Codex works a little differently: see [what changes for each agent](https://github.com/Magithar/allowctl/blob/main/docs/reference.md#profiles).

## Good to know

- **It asks first, and saves a copy first.** You see every change before you approve it.
- **It stays on your computer.** No account, no tracking, and allowctl itself uses no network.
- **It is not a sandbox.** It edits your agents' settings files. When something it can't control is left over, it tells you.
- **Where it runs:** macOS and Linux, on x64 and arm64. Windows is experimental.
- **No install script.** npm downloads one ready-made program for your computer, from a package named `@allowctl/cli-…`.

## More

[Full guide](https://github.com/Magithar/allowctl#readme) · [All commands](https://github.com/Magithar/allowctl/blob/main/docs/reference.md#commands) · [Help](https://github.com/Magithar/allowctl#something-not-working) · [Report a problem](https://github.com/Magithar/allowctl/issues)

Apache-2.0.
