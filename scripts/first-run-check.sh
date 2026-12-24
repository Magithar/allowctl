#!/usr/bin/env bash
# Walks through a first run in a temporary home folder: scan, readonly, verify,
# undo. Your own settings are not read or changed.
set -euo pipefail

allowctl="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
home="$(mktemp -d)"
trap 'rm -rf "$home"' EXIT
mkdir -p "$home/.claude" "$home/.codex" "$home/project"
printf '{\n  "permissions": {"allow": ["Bash", "WebFetch"]}\n}\n' > "$home/.claude/settings.json"
printf 'sandbox_mode = "danger-full-access"\n' > "$home/.codex/config.toml"
cp -R "$home/.claude" "$home/claude-before"
cp -R "$home/.codex" "$home/codex-before"

native="$home"
if command -v cygpath > /dev/null; then native="$(cygpath -w "$home")"; fi
export HOME="$native" USERPROFILE="$native"
unset CLAUDE_CONFIG_DIR CODEX_HOME GEMINI_CLI_HOME OPENCODE_CONFIG_DIR XDG_CONFIG_HOME ALLOWCTL_HOME
cd "$home/project"

has() { grep -qF "$2" <<< "$1" || { echo "expected \"$2\" in:" >&2; echo "$1" >&2; exit 1; }; }

has "$("$allowctl" scan)" "Run any command on this computer"
has "$("$allowctl" status --line)" "Codex: no sandbox"
"$allowctl" readonly --yes
if cmp -s "$home/claude-before/settings.json" "$home/.claude/settings.json"; then
  echo "readonly changed nothing" >&2
  exit 1
fi
has "$("$allowctl" verify)" "PASS"
"$allowctl" undo --yes
cmp "$home/claude-before/settings.json" "$home/.claude/settings.json"
cmp "$home/codex-before/config.toml" "$home/.codex/config.toml"
echo "first run: ok"
