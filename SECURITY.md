# Security policy

allowctl edits the permission settings of AI coding agents, so a bug in it can leave an agent with more access than its user believes. Reports are welcome and taken seriously.

## Supported versions

allowctl is a developer preview. Only the [latest release](https://github.com/Magithar/allowctl/releases/latest) receives security fixes.

## Reporting a vulnerability

Please report privately, not in a public issue or pull request.

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/Magithar/allowctl/security/advisories/new)).

Include, where you can:

- The allowctl version (`allowctl --version`), your OS, and the agent and its version
- The configuration that triggers the problem, with any real secrets replaced
- What allowctl reported, and what the agent could actually do

You can expect an acknowledgement within 7 days. Once the issue is confirmed, a fix is released and the advisory is published with credit to you, unless you ask to stay anonymous.

## What counts as a vulnerability

These are in scope and treated as the most serious:

- A false `PASS`: `verify` passes while the agent still has access that allowctl's profile should have removed
- Secrets from agent configuration appearing in allowctl's output, logs, scans, or audit trail (snapshots hold them by design and are owner-only)
- `undo` writing outside the files it snapshotted, not returning a file byte for byte when nobody edited it since, or losing newer edits without `--force`
- allowctl writing through a symlink, or loosening file permissions on its state

Out of scope, as stated in [docs/threat-model.md](docs/threat-model.md):

- A malicious process already running as the same user. It can edit the same files allowctl does.
- Access that allowctl documents it cannot control: OAuth tokens, running sessions, launch flags, and what an MCP server does once enabled
- A false `INCOMPLETE` or `FAIL`. These fail safe; please report them as ordinary issues.
