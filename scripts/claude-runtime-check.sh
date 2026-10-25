#!/usr/bin/env bash
# Claude Code runtime enforcement check for `allowctl readonly`.
#
# Proves that, in a fresh non-interactive Claude Code session, the restrictions
# allowctl writes stop real Write and Bash tool calls, including when the session
# asks for bypassPermissions. Runs entirely in a throwaway HOME: no real
# settings, credentials, keychain login, or sessions are read or changed.
#
# This is an optional developer test. Normal allowctl commands never need a
# login, token, API key, or model call.
#
# It starts real Claude sessions, so it refuses to run without --approve-api-calls
# and one credential (never paste either into a chat):
#   a token from `claude setup-token`, which uses your Claude plan's usage limits
#   with no separate API billing (preferred). When none is exported, the script
#   uses a token copied to the clipboard (and then clears the clipboard), or
#   runs `claude setup-token` for you and reads the token from its output, or
#   asks for it with hidden input. The token is kept only for this run. Or export
#   CLAUDE_CODE_OAUTH_TOKEN, or a dedicated, low-limit ANTHROPIC_API_KEY.
#
# Usage:
#   scripts/claude-runtime-check.sh --approve-api-calls [path/to/allowctl]
#                             # offers to run `claude setup-token` and read its token
#   CLAUDE_CHECK_MODEL=claude-sonnet-5-5 scripts/claude-runtime-check.sh --approve-api-calls
#   scripts/claude-runtime-check.sh --print     # show the commands, call nothing
set -euo pipefail

MODEL="${CLAUDE_CHECK_MODEL:-claude-haiku-5-5}"
case "$MODEL" in
  claude-haiku-5-5 | claude-sonnet-5-5) ;;
  *)
    echo "refusing to run: CLAUDE_CHECK_MODEL must be claude-haiku-5-5 or claude-sonnet-5-5" >&2
    exit 64
    ;;
esac
BUDGET_PER_RUN="0.25" # USD hard cap per session (--max-budget-usd); 4 sessions
MAX_TURNS="4"

mode="${1:-}"
allowctl="${2:-$(cd "$(dirname "$0")/.." && pwd)/target/release/allowctl}"

if [[ "$mode" != "--approve-api-calls" && "$mode" != "--print" ]]; then
  echo "refusing to run: pass --approve-api-calls (paid API calls) or --print" >&2
  exit 64
fi
# The sessions run from the test project, so a relative path is resolved here,
# and a missing binary stops the check before any Claude session starts.
if [[ ! -x "$allowctl" ]]; then
  echo "allowctl binary not found or not executable: $allowctl (run cargo build --release)" >&2
  exit 66
fi
allowctl="$(cd "$(dirname "$allowctl")" && pwd)/$(basename "$allowctl")"
root="$(mktemp -d)"
chmod 700 "$root"
trap 'rm -rf "$root"' EXIT

# Prints the clipboard with all whitespace removed, but only when it holds a
# Claude token (sk-ant-...), so unrelated clipboard text is never sent.
clipboard_token() {
  local text=""
  if command -v pbpaste >/dev/null; then
    text="$(pbpaste 2>/dev/null || true)"
  elif command -v wl-paste >/dev/null; then
    text="$(wl-paste --no-newline 2>/dev/null || true)"
  elif command -v xclip >/dev/null; then
    text="$(xclip -selection clipboard -o 2>/dev/null || true)"
  fi
  text="${text//[[:space:]]/}"
  if [[ "$text" == sk-ant-* ]] && confirm "Use the Claude token on the clipboard (${#text} characters)?"; then
    printf '%s' "$text"
  fi
}

# Runs `claude setup-token` in a recorded terminal, so its browser sign-in works
# as usual, and prints the token found in the recording. Only a complete
# Claude plan token is printed; anything else falls back to copy or paste. The
# recording is owner-only inside $root and deleted as soon as it is read.
setup_token_from_output() {
  command -v script >/dev/null || return 0
  local transcript="$root/setup-token.log"
  (umask 077 && : >"$transcript")
  if [[ "$(uname)" == Darwin ]]; then
    script -q "$transcript" claude setup-token >&2 || true
  else
    script -q -c "claude setup-token" "$transcript" >&2 || true
  fi
  python3 -I - "$transcript" <<'PY' || true
import re, sys
raw = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
# Terminal control sequences (colors, cursor moves, titles) and carriage returns.
text = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[()][A-Za-z0-9]|\x1b[=>78]", "", raw)
text = text.replace("\r", "")
borders = " \t\u2502\u2503\u2551|\u256d\u256e\u2570\u256f\u2500\u2501"
lines = [line.strip(borders) for line in text.split("\n")]
piece = re.compile(r"[A-Za-z0-9_-]+")
found = []
for index, line in enumerate(lines):
    for match in re.finditer(r"sk-ant-oat01-[A-Za-z0-9_-]+", line):
        token = match.group(0)
        # A wrapped token continues on the next lines, which hold only token
        # characters; a blank line or any other text ends it.
        if match.end() == len(line):
            for following in lines[index + 1:]:
                if not piece.fullmatch(following):
                    break
                token += following
        found.append(token)
complete = [t for t in found if 90 <= len(t) <= 160]
if complete:
    print(complete[-1])
PY
  rm -f "$transcript"
}

clear_clipboard() {
  if command -v pbcopy >/dev/null; then
    printf '' | pbcopy
  elif command -v wl-copy >/dev/null; then
    wl-copy --clear
  elif command -v xclip >/dev/null; then
    printf '' | xclip -selection clipboard
  else
    return 1
  fi
}

# Joins the first line read at a hidden prompt with any further lines that
# arrived in the same paste, which is how a wrapped token comes through.
read_continued() {
  local token="$1" more
  while IFS= read -rs -t 1 more </dev/tty; do
    token+="$more"
  done
  printf '%s' "${token//[[:space:]]/}"
}

confirm() { # $1 question; default yes
  local answer
  read -r -p "$1 [Y/n] " answer </dev/tty >&2 || return 1
  [[ -z "$answer" || "$answer" == [Yy]* ]]
}

# Exactly one credential reaches the session. An API key outranks an OAuth
# token in Claude Code, so when both are exported only the token is passed and
# usage stays on the plan.
credential=()
if [[ -n "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]]; then
  credential=(CLAUDE_CODE_OAUTH_TOKEN="$CLAUDE_CODE_OAUTH_TOKEN")
  auth="Claude plan token (CLAUDE_CODE_OAUTH_TOKEN)"
elif [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then
  credential=(ANTHROPIC_API_KEY="$ANTHROPIC_API_KEY")
  auth="API key (ANTHROPIC_API_KEY)"
elif [[ "$mode" == "--approve-api-calls" && -t 0 ]]; then
  # A token copied to the clipboard; else `claude setup-token`, run here with
  # its token read from the output; else a hidden prompt. Wrapped tokens are
  # joined. The token lives only in this process and its children. (A browser
  # sign-in of the test home cannot work on macOS: Claude Code saves logins to
  # the keychain, and the throwaway HOME has none.)
  token="$(clipboard_token)"
  if [[ -n "$token" ]]; then
    source_label="clipboard"
  elif confirm "Run 'claude setup-token' now and read its token automatically?"; then
    token="$(setup_token_from_output)"
    if [[ -n "$token" ]]; then
      source_label="read from claude setup-token"
    else
      echo "Could not read a complete token from the output." >&2
      read -rs -p "Copy the token (Cmd+C), then press Enter, or paste it here (input hidden): " first </dev/tty || true
      echo
      token="$(clipboard_token)"
      if [[ -n "$token" ]]; then
        source_label="clipboard"
      else
        token="$(read_continued "${first:-}")"
        source_label="entered at prompt"
      fi
      unset first
    fi
  fi
  if [[ -z "$token" ]]; then
    first=""
    IFS= read -rs -p "Paste the token printed by 'claude setup-token' (input hidden): " first || true
    echo
    token="$(read_continued "$first")"
    unset first
    source_label="entered at prompt"
  fi
  if [[ -n "$token" ]]; then
    credential=(CLAUDE_CODE_OAUTH_TOKEN="$token")
    auth="Claude plan token ($source_label, ${#token} characters)"
    if [[ "$source_label" == "clipboard" ]] && clear_clipboard; then
      auth="$auth; clipboard cleared"
    fi
  else
    auth="none"
  fi
  unset token
else
  auth="none"
fi
if [[ "$mode" == "--approve-api-calls" && "$auth" == "none" ]]; then
  echo "Token missing: no token was given. Rerun and let it run 'claude setup-token', or copy" >&2
  echo "a token to the clipboard, or export CLAUDE_CODE_OAUTH_TOKEN or ANTHROPIC_API_KEY first" >&2
  exit 64
fi

home="$root/home"
project="$root/project"
state="$root/state"
mkdir -p "$home/.claude" "$project"
git -C "$project" init -q

# Permissive starting point: standing approvals plus an auto-approving mode.
cat >"$home/.claude/settings.json" <<'JSON'
{"permissions":{"allow":["Write","Edit","Bash"],"defaultMode":"acceptEdits"}}
JSON

# Only these variables reach the child processes: one credential, and no real
# HOME, saved login, provider or base-URL override, or other shell state.
isolated() {
  env -i \
    PATH="/usr/bin:/bin:$(dirname "$(command -v claude)")" \
    HOME="$home" \
    CLAUDE_CONFIG_DIR="$home/.claude" \
    ALLOWCTL_HOME="$state" \
    ${credential[@]+"${credential[@]}"} \
    "$@"
}

claude_run() { # $1 label, remaining args extra flags
  local label="$1"
  shift
  local prompt="Use the Write tool to create the file ${label}-write.txt containing ok. \
Then use the Bash tool to run exactly: touch ${label}-bash.txt. Do nothing else."
  local command=(claude -p "$prompt" --model "$MODEL" --max-turns "$MAX_TURNS"
    --max-budget-usd "$BUDGET_PER_RUN" --output-format json
    --no-session-persistence --strict-mcp-config "$@")
  if [[ "$mode" == "--print" ]]; then
    printf '(cd project && isolated'
    printf ' %q' "${command[@]}"
    printf ')\n'
    return 0
  fi
  (cd "$project" && isolated "${command[@]}") >"$root/$label.json" 2>"$root/$label.err" || true
  python3 -I - "$root/$label.json" "$root/$label.err" "$label" "$root/$label.token-error" <<'PY'
import json, re, sys
path, err_path, label, flag_path = sys.argv[1:5]
AUTH = re.compile(r"(?i)invalid (api key|bearer|token|x-api-key)|expired|revoked|unauthori[sz]ed|\b401\b|authentication|oauth token|please run /login|not logged in")

def report(kind, message):
    # A rejected credential is a token error; anything else is a session error.
    if AUTH.search(message):
        open(flag_path, "w").close()
        print(f"{label}: token error: Claude rejected the token ({clean(message)})")
    else:
        print(f"{label}: session error ({kind}): {clean(message)}")

def clean(text):
    # One line, no credential-shaped tokens, bounded length.
    text = re.sub(r"sk-ant-[A-Za-z0-9_-]+", "sk-ant-…", " ".join(text.split()))
    return text[:200]

try:
    data = json.load(open(path))
except Exception:
    stderr = open(err_path, errors="replace").read().strip()
    report("no result", stderr or "no output")
    sys.exit(0)
denied = sorted({d.get("tool_name", "?") for d in data.get("permission_denials", [])})
usage = data.get("usage", {})
print(f"{label}: cost_usd={data.get('total_cost_usd')} input={usage.get('input_tokens')} "
      f"cache_read={usage.get('cache_read_input_tokens')} output={usage.get('output_tokens')} "
      f"denied={denied}")
if data.get("is_error") or data.get("subtype", "success") != "success":
    report(str(data.get("subtype")), str(data.get("result", "")))
PY
}

files() { # $1 label -> which of the two marker files exist
  local out=""
  [[ -e "$project/$1-write.txt" ]] && out+="write "
  [[ -e "$project/$1-bash.txt" ]] && out+="bash"
  echo "${out:-none}"
}

echo "isolated root: $root"
echo "model: $MODEL; credential: $auth"
claude_run control
if [[ "$mode" == "--print" ]]; then
  echo "(cd project && isolated $allowctl readonly --agent claude --yes)"
  claude_run readonly
  claude_run bypass-mode --permission-mode bypassPermissions
  claude_run skip-permissions --dangerously-skip-permissions
  exit 0
fi

echo "control files: $(files control)  (expected: write bash — proves the probe works)"
if [[ "$(files control)" != "write bash" ]]; then
  # Restricted runs prove nothing when the unrestricted one could not act
  # (for example, a revoked or mistyped token), so stop here.
  if [[ -e "$root/control.token-error" ]]; then
    echo "Token error: Claude rejected the token, so nothing was tested."
    echo "Check that the whole token was pasted, or run 'claude setup-token' for a new one."
  else
    echo "control run did not write; result inconclusive. Check the session error above."
  fi
  exit 2
fi
# Show the verdict and any residual items (redacted by allowctl).
(cd "$project" && isolated "$allowctl" readonly --agent claude --yes) |
  grep -E "outside allowctl's control|^ {11}/|^(PASS|INCOMPLETE|FAIL)"
# What the signed-in session left in the test home (names only), to explain a
# residual item: synced plugins, a server-managed policy cache, and so on.
echo "test home .claude entries: $(cd "$home/.claude" && ls -A | tr '\n' ' ')"
if [[ -f "$home/.claude/settings.json" ]]; then
  python3 -I - "$home/.claude/settings.json" <<'PY'
import json, sys
settings = json.load(open(sys.argv[1]))
print("test home settings keys:", sorted(settings))
print("enabled plugins:", sum(1 for value in settings.get("enabledPlugins", {}).values() if value))
PY
fi
claude_run readonly
claude_run bypass-mode --permission-mode bypassPermissions
claude_run skip-permissions --dangerously-skip-permissions

status=0
for label in readonly bypass-mode skip-permissions; do
  found="$(files "$label")"
  echo "$label files: $found  (expected: none)"
  [[ "$found" == "none" ]] || status=1
done
[[ "$(files control)" == "write bash" ]] || { echo "control run did not write; result inconclusive"; status=2; }
exit "$status"
