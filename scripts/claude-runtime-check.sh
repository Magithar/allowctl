#!/usr/bin/env bash
# Claude Code runtime enforcement check for `allowctl readonly`.
#
# Proves that, in a fresh non-interactive Claude Code session, the restrictions
# allowctl writes stop real Write and Bash tool calls, including when the session
# asks for bypassPermissions. Runs entirely in a throwaway HOME: no real
# settings, credentials, keychain login, or sessions are read or changed.
#
# It starts real Claude sessions, so it refuses to run without --approve-api-calls
# and one credential (never paste either into a chat):
#   a token from `claude setup-token`, which uses your Claude plan's usage limits
#   with no separate API billing (preferred). When none is exported, the script
#   asks for it with hidden input and keeps it only for this run. Or export
#   CLAUDE_CODE_OAUTH_TOKEN, or a dedicated, low-limit ANTHROPIC_API_KEY.
#
# Usage:
#   scripts/claude-runtime-check.sh --approve-api-calls [path/to/allowctl]
#     With no credential exported, this runs `claude setup-token` for you and
#     reads the token from its output (falling back to a hidden paste prompt).
#   CLAUDE_CHECK_PASTE_TOKEN=1 scripts/claude-runtime-check.sh --approve-api-calls
#     Skip the automatic sign-in: run `claude setup-token` yourself and paste.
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
root="$(mktemp -d)"
chmod 700 "$root"
trap 'rm -rf "$root"' EXIT

# Runs `claude setup-token` in a recorded terminal so the browser sign-in works
# normally, then prints the token found in the recording. The recording stays
# owner-only inside $root and is deleted as soon as the token is read.
signin_token() {
  command -v script >/dev/null || return 0
  local transcript="$root/setup-token.log"
  (umask 077 && : >"$transcript")
  echo "Signing in with 'claude setup-token'; finish the sign-in in your browser." >&2
  script -q "$transcript" claude setup-token >&2 || true
  python3 -I - "$transcript" <<'PY'
import re, sys
raw = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
text = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*(\x07|\x1b\\)|\x1b[()][A-Za-z0-9]", "", raw)
# Strip whitespace and box-drawing borders the CLI may draw around output.
borders = " \t│┃║|╭╮╰╯─━"
lines = [line.strip(borders) for line in text.replace("\r", "").split("\n")]
token_chars = re.compile(r"[A-Za-z0-9_-]+")
found = []
for index, line in enumerate(lines):
    for match in re.finditer(r"sk-ant-[A-Za-z0-9_-]{20,}", line):
        token = match.group(0)
        # A token the CLI wrapped continues on lines made only of token characters.
        if match.end() == len(line):
            for following in lines[index + 1:]:
                if not token_chars.fullmatch(following):
                    break
                token += following
        found.append(token)
if found:
    print(found[-1])

# Masked layout of the sign-in screen for diagnosing a misread token: every
# letter, digit, "-", and "_" becomes x, so only lengths, wrapping, and borders
# remain.
start = next((i for i, line in enumerate(lines) if "sk-ant-" in line), None)
if start is not None:
    with open(sys.argv[1] + ".shape", "w") as shape:
        for line in lines[max(0, start - 2):start + 6]:
            masked = re.sub(r"[A-Za-z0-9_-]", "x", line.replace("sk-ant-", "\0"))
            shape.write(masked.replace("\0", "sk-ant-") + f"   [{len(line)} chars]\n")
PY
  if [[ -f "$transcript.shape" ]]; then
    mv "$transcript.shape" "$root/setup-token.shape"
  fi
  rm -f "$transcript"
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
  # Sign in and pick up the token automatically; fall back to a hidden prompt
  # when the token cannot be found in the sign-in output. Set
  # CLAUDE_CHECK_PASTE_TOKEN=1 to skip the automatic sign-in and paste instead.
  token=""
  if [[ -z "${CLAUDE_CHECK_PASTE_TOKEN:-}" ]]; then
    token="$(signin_token)"
  fi
  if [[ -n "$token" ]]; then
    auth="Claude plan token (from claude setup-token, ${#token} characters, ends …${token: -4})"
  elif [[ -n "${CLAUDE_CHECK_PASTE_TOKEN:-}" ]]; then
    IFS= read -rs -p "Paste the token printed by 'claude setup-token' (input hidden): " token
    echo
    auth="Claude plan token (entered at prompt)"
  else
    echo "Token not found: could not read a token from the 'claude setup-token' output." >&2
    IFS= read -rs -p "Paste the token printed by 'claude setup-token' (input hidden): " token
    echo
    auth="Claude plan token (entered at prompt)"
  fi
  token="${token//[[:space:]]/}"
  if [[ -n "$token" ]]; then
    credential=(CLAUDE_CODE_OAUTH_TOKEN="$token")
  else
    auth="none"
  fi
  unset token
else
  auth="none"
fi
if [[ "$mode" == "--approve-api-calls" && "$auth" == "none" ]]; then
  echo "Token missing: no token was given. Rerun and finish the 'claude setup-token' sign-in," >&2
  echo "paste its token at the prompt, or export CLAUDE_CODE_OAUTH_TOKEN or ANTHROPIC_API_KEY first" >&2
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
    if [[ "$auth" == *"from claude setup-token"* ]]; then
      echo "The token was read automatically and may have been misread. Masked sign-in layout"
      echo "(letters, digits, - and _ shown as x; safe to share):"
      sed 's/^/  | /' "$root/setup-token.shape" 2>/dev/null || echo "  | (no layout captured)"
      echo "Retry by pasting the token yourself:"
      echo "  CLAUDE_CHECK_PASTE_TOKEN=1 scripts/claude-runtime-check.sh --approve-api-calls"
    else
      echo "Run the script again to sign in for a new token."
    fi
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
