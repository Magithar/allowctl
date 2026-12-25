# allowctl

**See what your AI coding agents can do without asking you, and make them read-only with one command.**

Works with Claude Code, OpenAI Codex, and OpenCode, with Gemini CLI as a preview.

Agents like Claude Code can run commands and change files on your computer. Every time you choose "always allow", they keep that permission. `allowctl` shows you the full list and can switch your agents to look-but-don't-touch. You can undo it anytime.

```text
Claude Code
  Can do this without asking you:
    ! Run any command on this computer
    ! Use the connected github tools (MCP)
    - Open docs.example.com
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

It lists what your agents can do, then asks whether to make them read-only. Nothing changes unless you type `y`. After a change, start a new chat in your agent, because chats that are already open keep their old permissions.

To put your settings back:

```sh
allowctl undo
```

## Everyday commands

| Run this | To |
| --- | --- |
| `allowctl` | See what your agents can do, and choose whether to make them read-only |
| `allowctl readonly` | Let agents look but not touch |
| `allowctl off` | Do the same, and also block web access |
| `allowctl verify` | Check that the restrictions are still in place |
| `allowctl undo` | Undo the last change; repeat to undo earlier ones |
| `allowctl setup` | Approve changes from inside your agent |

Codex works a little differently: see [`readonly` or `off`?](https://github.com/Magithar/allowctl#readonly-or-off)

## Good to know

- **It asks first, and saves a copy first.** You see every change before you approve it.
- **It stays on your computer.** No account, no tracking, and allowctl itself uses no network.
- **It is not a sandbox.** It edits your agents' settings files. When something it can't control is left over, it tells you.
- **Where it runs:** macOS and Linux, on x64 and arm64. Windows is experimental.
- **No install script.** npm downloads one ready-made program for your computer, from a package named `@allowctl/cli-…`.

## More

[Full guide](https://github.com/Magithar/allowctl#readme) · [All commands](https://github.com/Magithar/allowctl/blob/main/docs/reference.md#commands) · [Help](https://github.com/Magithar/allowctl#something-not-working) · [Report a problem](https://github.com/Magithar/allowctl/issues)

Apache-2.0.
