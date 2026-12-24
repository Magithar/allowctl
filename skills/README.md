# Agent Skills

This directory contains Agent Skills that teach coding agents how to use allowctl
safely.

## allowctl

`skills/allowctl/` teaches an agent to audit and reduce persistent permissions for
Claude Code, OpenAI Codex, OpenCode, and Gemini CLI. It defaults to read-only
inspection, requires explicit approval before mutations, and reports residual access
instead of claiming a full lockdown.

### Install

The skill needs the `allowctl` command; see [Install](../README.md#install). Then, from the
repository root, copy the skill directory into a location your agent scans:

```sh
# Claude Code, user scope
mkdir -p ~/.claude/skills
cp -R skills/allowctl ~/.claude/skills/allowctl

# Claude Code, project scope
mkdir -p .claude/skills
cp -R skills/allowctl .claude/skills/allowctl
```

Other Agent Skills hosts can load the same directory from their documented skills
location. Keep the `SKILL.md` and `references/` directory together.

Start a new agent session after installing so the skill is discovered. Then ask for a
permission audit, for example: "Audit my Claude Code permissions with allowctl."

### Layout

```text
allowctl/
├── SKILL.md
└── references/
    ├── commands.md
    └── safety.md
```

`SKILL.md` is the operating workflow. The references provide the full command and JSON
field reference plus the safety, residual-access, and agent-specific constraints.

### Validate

From the repository root:

```sh
node scripts/validate-skills.mjs
```

The validator checks frontmatter, skill names, duplicate names, and relative links.
