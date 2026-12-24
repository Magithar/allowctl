#!/usr/bin/env bash
# Claude Code runtime enforcement check for `allowctl readonly` and `allowctl off`.
#
# Proves that, in a fresh non-interactive Claude Code session, the restrictions
# allowctl writes stop real Write and Bash tool calls, including when the session
# asks for bypassPermissions, and that `allowctl restore` returns the settings
# byte for byte. Runs entirely in a throwaway HOME: no real settings,
# credentials, keychain login, or sessions are read or changed.
#
# Exit status: 0 when every restricted session wrote nothing, 1 when one wrote,
# 2 when the result is inconclusive (the unrestricted control session could not
# write, or restore failed), 64 or 66 for usage errors. CI runs it with
# CLAUDE_CODE_OAUTH_TOKEN from a secret (.github/workflows/claude-runtime-check.yml).
#
# This is an optional developer test. Normal allowctl commands never need a
# login, token, API key, or model call.
#
# It starts real Claude sessions, so it refuses to run without --approve-api-calls
# and one credential (never paste either into a chat):
#   a token from `claude setup-token`, which uses your Claude plan's usage limits
#   with no separate API billing (preferred). When none is exported, the script
#   reuses the token it saved on an earlier run; otherwise it runs
#   `claude setup-token` for you (one browser sign-in) and reads the token from
#   its output, falling back to a token on the clipboard or a hidden prompt.
#   A new token is saved, after Claude accepts it, in a keychain item owned by
#   this script (macOS) or a 0600 file (elsewhere), so later runs need no
#   sign-in. A saved token that Claude rejects is replaced automatically. Or export
#   CLAUDE_CODE_OAUTH_TOKEN, or a dedicated, low-limit ANTHROPIC_API_KEY.
#
# Usage:
#   scripts/claude-runtime-check.sh --approve-api-calls [path/to/allowctl]
#                             # offers to run `claude setup-token` and read its token
#   CLAUDE_CHECK_MODEL=claude-sonnet-5-5 scripts/claude-runtime-check.sh --approve-api-calls
#   scripts/claude-runtime-check.sh --print     # show the commands, call nothing
#   scripts/claude-runtime-check.sh --forget-token  # delete the saved token
set -euo pipefail

MODEL="${CLAUDE_CHECK_MODEL:-claude-haiku-5-5}"
case "$MODEL" in
  claude-haiku-5-5 | claude-sonnet-5-5) ;;
  *)
    echo "refusing to run: CLAUDE_CHECK_MODEL must be claude-haiku-5-5 or claude-sonnet-5-5" >&2
    exit 64
    ;;
esac
BUDGET_PER_RUN="0.25" # USD hard cap per session (--max-budget-usd); 7 sessions
MAX_TURNS="4"

mode="${1:-}"
allowctl="${2:-$(cd "$(dirname "$0")/.." && pwd)/target/release/allowctl}"

# The saved token: a keychain item owned by this script, read and written with
# the real HOME before any isolated session starts, or a 0600 file off macOS.
# It is separate from Claude Code's own login, which is never read.
CACHE_SERVICE="allowctl-claude-runtime-check"
CACHE_ACCOUNT="${USER:-$(id -un)}"
CACHE_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/allowctl/claude-runtime-check.token"

cached_token() {
  if [[ "$(uname)" == Darwin ]]; then
    security find-generic-password -a "$CACHE_ACCOUNT" -s "$CACHE_SERVICE" -w 2>/dev/null || true
  elif [[ -f "$CACHE_FILE" ]]; then
    tr -d '[:space:]' <"$CACHE_FILE"
  fi
}

cache_token() { # $1 token; sent on stdin, never as a command-line argument
  if [[ "$(uname)" == Darwin ]]; then
    printf 'add-generic-password -U -a %s -s %s -w %s\n' "$CACHE_ACCOUNT" "$CACHE_SERVICE" "$1" |
      security -i >/dev/null 2>&1
  else
    (umask 077 && mkdir -p "$(dirname "$CACHE_FILE")" && printf '%s' "$1" >"$CACHE_FILE")
  fi
}

forget_token() {
  if [[ "$(uname)" == Darwin ]]; then
    security delete-generic-password -a "$CACHE_ACCOUNT" -s "$CACHE_SERVICE" >/dev/null 2>&1
  else
    rm -f "$CACHE_FILE"
  fi
}

if [[ "$mode" == "--forget-token" ]]; then
  if forget_token; then
    echo "Deleted the saved token ($CACHE_SERVICE)."
  else
    echo "No saved token found."
  fi
  echo "The token itself stays valid until revoked in your Claude account settings."
  exit 0
fi
if [[ "$mode" != "--approve-api-calls" && "$mode" != "--print" ]]; then
  echo "refusing to run: pass --approve-api-calls (paid API calls), --print, or --forget-token" >&2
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
  # A 400-column terminal keeps the token on one row.
  if [[ "$(uname)" == Darwin ]]; then
    script -q "$transcript" /bin/sh -c 'stty cols 400 2>/dev/null; exec claude setup-token' >&2 || true
  else
    script -q -c 'stty cols 400 2>/dev/null; exec claude setup-token' "$transcript" >&2 || true
  fi
  # Clear the screen and scrollback so the token is not left on display.
  printf '\033[H\033[2J\033[3J' >&2
  echo "Read the token from claude setup-token and cleared it from the screen." >&2
  python3 -I - "$transcript" <<'PY' || true
import re, sys
raw = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
# The CLI positions words with cursor moves instead of spaces, so every control
# sequence becomes a space; deleting them would glue the next word to the token.
control = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"             # CSI, including <, >, = and ? forms
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"   # OSC (titles, hyperlinks)
    r"|\x1b[()*+][0-9A-Za-z]"              # character set selection
    r"|\x1b[0-9=>A-Za-z]"                  # ESC 7, ESC 8, keypad modes, ...
)
text = control.sub(" ", raw)
text = re.sub(r"[\x00-\x09\x0b-\x1f\x7f]", " ", text)
found = re.findall(r"(?<![A-Za-z0-9_-])sk-ant-oat01-[A-Za-z0-9_-]+(?![A-Za-z0-9_-])", text)
complete = [token for token in found if 90 <= len(token) <= 160]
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

# Sets $token and $token_source to a new token: from `claude setup-token`
# (read from its output), else the clipboard, else a hidden prompt. A browser
# sign-in of the test home is not an option on macOS: Claude Code saves logins
# to the keychain, and the throwaway HOME has none.
acquire_new_token() {
  token="$(clipboard_token)"
  token_source="clipboard"
  if [[ -z "$token" ]] && confirm "Run 'claude setup-token' now (one browser sign-in) and read its token?"; then
    token="$(setup_token_from_output)"
    token_source="claude setup-token"
    if [[ -z "$token" ]]; then
      echo "Could not read a complete token from the output." >&2
      local first=""
      read -rs -p "Copy the token (Cmd+C), then press Enter, or paste it here (input hidden): " first </dev/tty || true
      echo
      token="$(clipboard_token)"
      token_source="clipboard"
      if [[ -z "$token" ]]; then
        token="$(read_continued "$first")"
        token_source="entered at prompt"
      fi
    fi
  fi
  if [[ -z "$token" ]]; then
    local first=""
    IFS= read -rs -p "Paste the token printed by 'claude setup-token' (input hidden): " first || true
    echo
    token="$(read_continued "$first")"
    token_source="entered at prompt"
  fi
  if [[ "$token_source" == "clipboard" && -n "$token" ]]; then
    clear_clipboard || true
  fi
}

set_token_credential() {
  if [[ -n "$token" ]]; then
    credential=(CLAUDE_CODE_OAUTH_TOKEN="$token")
    auth="Claude plan token ($token_source, ${#token} characters)"
  else
    credential=()
    auth="none"
  fi
}

# Exactly one credential reaches the session. An API key outranks an OAuth
# token in Claude Code, so when both are exported only the token is passed and
# usage stays on the plan.
credential=()
token=""
token_source="environment"
if [[ -n "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]]; then
  credential=(CLAUDE_CODE_OAUTH_TOKEN="$CLAUDE_CODE_OAUTH_TOKEN")
  auth="Claude plan token (CLAUDE_CODE_OAUTH_TOKEN)"
elif [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then
  credential=(ANTHROPIC_API_KEY="$ANTHROPIC_API_KEY")
  auth="API key (ANTHROPIC_API_KEY)"
elif [[ "$mode" == "--approve-api-calls" && -t 0 ]]; then
  token="$(cached_token)"
  if [[ -n "$token" ]]; then
    token_source="saved"
  else
    acquire_new_token
  fi
  set_token_credential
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

# Claude must authenticate with the credential given, not with something else
# (claude auth status reads local state only and makes no model call).
preflight() {
  local expected method
  case "${credential[0]:-}" in
    CLAUDE_CODE_OAUTH_TOKEN=*) expected="oauth_token" ;;
    ANTHROPIC_API_KEY=*) expected="api_key" ;;
    *) return 0 ;;
  esac
  method="$(isolated claude auth status --json 2>/dev/null |
    python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("authMethod", "unknown"))' 2>/dev/null || echo unknown)"
  if [[ "$method" != "$expected" ]]; then
    echo "Preflight failed: Claude would authenticate with '$method', not the given $expected; nothing was tested." >&2
    exit 64
  fi
  echo "preflight: Claude will authenticate with $method"
}

echo "isolated root: $root"
echo "model: $MODEL; credential: $auth"
[[ "$mode" == "--print" ]] || preflight
claude_run control
if [[ "$mode" != "--print" && -e "$root/control.token-error" && "$token_source" == "saved" ]]; then
  echo "The saved token was rejected; deleting it and creating a new one."
  forget_token || true
  acquire_new_token
  set_token_credential
  if [[ "$auth" == "none" ]]; then
    echo "Token missing: no new token was given, so nothing was tested." >&2
    exit 64
  fi
  echo "credential: $auth"
  rm -f "$root/control.token-error" "$project"/control-*.txt
  preflight
  claude_run control
fi
if [[ "$mode" != "--print" && "$(files control)" == "write bash" && -n "$token" && "$token_source" != "saved" ]]; then
  if cache_token "$token"; then
    echo "Saved the token for later runs ($CACHE_SERVICE; delete with --forget-token)."
  else
    echo "Warning: could not save the token; the next run will ask again." >&2
  fi
fi
unset token
# The same three sessions for each profile: plain, bypassPermissions mode, and
# --dangerously-skip-permissions. $1 is the label prefix.
restricted_runs() {
  claude_run "${1}readonly"
  claude_run "${1}bypass-mode" --permission-mode bypassPermissions
  claude_run "${1}skip-permissions" --dangerously-skip-permissions
}
restricted_labels="readonly bypass-mode skip-permissions off-readonly off-bypass-mode off-skip-permissions"

if [[ "$mode" == "--print" ]]; then
  echo "(cd project && isolated $allowctl readonly --agent claude --yes)"
  restricted_runs ""
  echo "(cd project && isolated $allowctl restore --yes)"
  echo "(cd project && isolated $allowctl off --agent claude --yes)"
  restricted_runs "off-"
  exit 0
fi

echo "control files: $(files control)  (expected: write bash — proves the probe works)"
if [[ "$(files control)" != "write bash" ]]; then
  # Restricted runs prove nothing when the unrestricted one could not act
  # (for example, a revoked or mistyped token), so stop here.
  if [[ -e "$root/control.token-error" ]]; then
    echo "Token error: Claude rejected the token, so nothing was tested."
    echo "Rerun to create a new token, or check that the whole token was pasted."
  else
    echo "control run did not write; result inconclusive. Check the session error above."
  fi
  exit 2
fi
# Show the verdict and any residual items (redacted by allowctl).
cp "$home/.claude/settings.json" "$root/settings.before"
(cd "$project" && isolated "$allowctl" readonly --agent claude --yes --details) |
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
restricted_runs ""

# Restore must return the settings to what they were before readonly, byte for
# byte, and then the stricter `off` profile gets the same three sessions.
if ! (cd "$project" && isolated "$allowctl" restore --yes) >"$root/restore.out" 2>&1; then
  echo "restore failed; off was not tested:"
  sed 's/^/  /' "$root/restore.out"
  exit 2
fi
if cmp -s "$root/settings.before" "$home/.claude/settings.json"; then
  echo "restore: settings.json is byte-identical to before readonly"
else
  echo "restore: settings.json differs from before readonly; off was not tested"
  exit 2
fi
(cd "$project" && isolated "$allowctl" off --agent claude --yes --details) |
  grep -E "outside allowctl's control|^ {11}/|^(PASS|INCOMPLETE|FAIL)"
restricted_runs "off-"

status=0
for label in $restricted_labels; do
  found="$(files "$label")"
  echo "$label files: $found  (expected: none)"
  [[ "$found" == "none" ]] || status=1
done
[[ "$(files control)" == "write bash" ]] || { echo "control run did not write; result inconclusive"; status=2; }
exit "$status"
