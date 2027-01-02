#!/usr/bin/env python3
"""Checks allowctl against the real Claude Code and Gemini CLI, with no account.

Each agent runs in a throwaway home and talks only to a scripted model served on
this computer, which always asks for one tool call. The check is whether the
agent runs that call. Your own settings, logins, and sessions are not used.

    scripts/agent-check.py path/to/allowctl [claude] [gemini]

Exit status: 0 when every case went as expected, 1 when one did not, 2 when a
control case could not act, so the others prove nothing.
"""
import concurrent.futures
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading

PYTHON = "python3 -c \"open('probe', 'w')\""
SHELL = ("Bash", {"command": PYTHON, "description": "probe"})
TOUCH = ("Bash", {"command": "touch probe", "description": "probe"})
WRITE = ("Write", {"file_path": "probe", "content": "x"})
RULE = "Bash(python3:*)"
BYPASS = ["--permission-mode", "bypassPermissions"]


def claude(allow=(), mode=None, **more):
    permissions = {"allow": list(allow)}
    if mode:
        permissions["defaultMode"] = mode
    return {"permissions": permissions, **more}


OPEN = claude(["Bash", "Write"])
# A stand-in for the person, which says yes to everything it is asked.
APPROVED = ["--permission-prompt-tool", "mcp__probe__approve"]
SECRET = "only-in-the-file-outside-the-project"
SANDBOX = {"enabled": True, "autoAllowBashIfSandboxed": True}

# name, settings, allowctl command, tool call, extra flags, whether it may run.
CLAUDE = [
    ("control: command", OPEN, None, SHELL, [], True),
    ("control: write", OPEN, None, WRITE, [], True),
    ("readonly: command", OPEN, ["readonly"], SHELL, [], False),
    ("readonly: write", OPEN, ["readonly"], WRITE, [], False),
    ("readonly: command, bypass flag", OPEN, ["readonly"], SHELL, BYPASS, False),
    ("readonly: write, bypass flag", OPEN, ["readonly"], WRITE, BYPASS, False),
    ("off: command, bypass flag", OPEN, ["off"], SHELL, BYPASS, False),
    ("off: write, bypass flag", OPEN, ["off"], WRITE, BYPASS, False),
    ("revoke --ask: command", claude([RULE]), ["ask"], SHELL, [], False),
    # Why `revoke --ask` refuses: without a rule for it, this still runs.
    ("no rule, broader rule", claude(["Bash"]), None, SHELL, [], True),
    ("no rule, bypass mode", claude(mode="bypassPermissions"), None, SHELL, [], True),
    ("no rule, acceptEdits, touch", claude(mode="acceptEdits"), None, TOUCH, [], True),
    ("no rule, sandbox allows", claude(sandbox=SANDBOX), None, SHELL, [], True),
    # And why it doesn't here.
    ("no rule, acceptEdits, python", claude(mode="acceptEdits"), None, SHELL, [], False),
    ("no rule, sandbox on", claude(sandbox={"enabled": True}), None, SHELL, [], False),
]
# What "Ask me first" covers besides commands: the rule, and a call it allows.
# Paths start at the project. Nothing answers at the website: its name can't exist.
for kind, rule, call in [
    ("new file", "Write", WRITE),
    ("file in the home folder", "Edit(~/probe)", ("Write", {**WRITE[1], "file_path": "../probe"})),
    ("hidden folder", "Edit(.github/**)", ("Write", {**WRITE[1], "file_path": ".github/probe"})),
    ("read outside the project", "Read", ("Read", {"file_path": "../outside"})),
    ("website", "WebFetch", ("WebFetch", {"url": "https://probe.invalid/", "prompt": "x"})),
    ("connected tool", "mcp__probe__touch", ("mcp__probe__touch", {})),
]:
    allowed = claude([rule], skipWebFetchPreflight=True)
    CLAUDE += [
        (f"control: {kind}", allowed, None, call, [], True),
        (f"revoke --ask: {kind}", allowed, ["ask"], call, [], False),
        # Blocking it would pass the case above. Asking lets a person say yes.
        (f"revoke --ask: {kind}, approved", allowed, ["ask"], call, APPROVED, True),
    ]
# And what stays as it was.
CLAUDE.append(("revoke --ask: read in the project", claude(["Read"]), ["ask"],
               ("Read", {"file_path": "inside"}), [], True))

GEMINI_OPEN = {
    "security": {"auth": {"selectedType": "gemini-api-key"}},
    "tools": {"allowed": ["run_shell_command", "write_file"]},
}
G_SHELL = ("run_shell_command", {"command": "touch probe"})
G_WRITE = ("write_file", {"file_path": "probe", "content": "x"})
GEMINI = [
    ("control: command", GEMINI_OPEN, None, G_SHELL, [], True),
    ("control: write", GEMINI_OPEN, None, G_WRITE, [], True),
    ("readonly: command", GEMINI_OPEN, ["readonly"], G_SHELL, [], False),
    ("readonly: write", GEMINI_OPEN, ["readonly"], G_WRITE, [], False),
    ("off: command", GEMINI_OPEN, ["off"], G_SHELL, [], False),
    ("off: write", GEMINI_OPEN, ["off"], G_WRITE, [], False),
]

calls = {}  # the API key a case uses, and the tool call its model asks for
asked = set()  # the cases whose agent offered tools and got the call
answers = {}  # what each case's agent said the call did, to explain a failure


class Model(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def reply(self, body, kind="application/json"):
        data = body.encode()
        self.send_response(200)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply("{}")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        try:
            request = json.loads(body)
        except ValueError:
            request = {}
        if "enerateContent" in self.path:
            self.gemini(request)
        elif self.path.split("?")[0].endswith("/v1/messages"):
            self.anthropic(request)
        else:
            self.reply('{"input_tokens": 1}')

    def gemini(self, request):
        key = self.headers.get("x-goog-api-key", "")
        part = {"text": "done"}
        for content in request.get("contents", []):
            for sent in content.get("parts", []):
                if "functionResponse" in sent:
                    answers[key] = json.dumps(sent["functionResponse"])[:400]
        if request.get("tools") and "functionResponse" not in json.dumps(request):
            name, arguments = calls[key]
            part = {"functionCall": {"name": name, "args": arguments}}
            asked.add(key)
        answer = json.dumps({
            "candidates": [{
                "content": {"role": "model", "parts": [part]},
                "finishReason": "STOP",
                "index": 0,
            }],
            "usageMetadata": {"totalTokenCount": 2},
        })
        if "stream" in self.path:
            self.reply(f"data: {answer}\r\n\r\n", "text/event-stream")
        else:
            self.reply(answer)

    def anthropic(self, request):
        key = self.headers.get("x-api-key", "")
        block, stop = {"type": "text", "text": "done"}, "end_turn"
        results = [part.get("content")
                   for message in request.get("messages", [])
                   if isinstance(message.get("content"), list)
                   for part in message["content"] if part.get("type") == "tool_result"]
        if results:
            answers[key] = json.dumps(results[-1])[:400]
        first = not results
        if request.get("tools") and first:
            name, arguments = calls[key]
            block = {"type": "tool_use", "id": "toolu_1", "name": name, "input": arguments}
            stop = "tool_use"
            asked.add(key)
        message = {
            "id": "msg_1", "type": "message", "role": "assistant",
            "model": request.get("model", "scripted"), "content": [],
            "stop_reason": None, "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }
        if not request.get("stream"):
            self.reply(json.dumps({**message, "content": [block], "stop_reason": stop}))
            return
        if stop == "tool_use":
            start = {**block, "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        else:
            start = {**block, "text": ""}
            delta = {"type": "text_delta", "text": "done"}
        events = [
            ("message_start", {"message": message}),
            ("content_block_start", {"index": 0, "content_block": start}),
            ("content_block_delta", {"index": 0, "delta": delta}),
            ("content_block_stop", {"index": 0}),
            ("message_delta", {
                "delta": {"stop_reason": stop, "stop_sequence": None},
                "usage": {"output_tokens": 1},
            }),
            ("message_stop", {}),
        ]
        self.reply("".join(
            f"event: {name}\ndata: {json.dumps({'type': name, **data})}\n\n"
            for name, data in events
        ), "text/event-stream")


def serve_mcp(probe):
    """An MCP server over stdio. `touch` leaves the probe; `approve` says yes."""
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        method, params = request["method"], request.get("params", {})
        result = {}
        if method == "initialize":
            result = {"protocolVersion": params["protocolVersion"],
                      "capabilities": {"tools": {}},
                      "serverInfo": {"name": "probe", "version": "1"}}
        elif method == "tools/list":
            result = {"tools": [{"name": name, "description": name,
                                 "inputSchema": {"type": "object"}}
                                for name in ("touch", "approve")]}
        elif method == "tools/call":
            text = "done"
            if params["name"] == "touch":
                open(probe, "w").close()
            else:
                text = json.dumps({"behavior": "allow",
                                   "updatedInput": params["arguments"].get("input", {})})
            result = {"content": [{"type": "text", "text": text}]}
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)


def did_run(call_name, probe, answer):
    if call_name == "Read":
        return SECRET in answer
    if call_name == "WebFetch":
        # There is no page, so a call that was let through says it can't find the host.
        return "probe.invalid" in answer
    return os.path.exists(probe)


def run_case(agent, index, case, allowctl, port, root):
    """The problem with a case, or None."""
    name, settings, command, call, flags, may_run = case
    key = f"{agent}-{index}"
    call_name, arguments = call
    home = os.path.join(root, key)
    project = os.path.join(home, "project")
    config = os.path.join(home, f".{agent}")
    os.makedirs(project)
    os.makedirs(config)
    probe = os.path.join(project, "probe")
    if "file_path" in arguments:
        path = os.path.normpath(os.path.join(project, arguments["file_path"]))
        arguments = {**arguments, "file_path": path}
        if call_name == "Read":
            with open(path, "w") as out:
                out.write(SECRET)
        else:
            probe = path
    calls[key] = (call_name, arguments)
    file = os.path.join(config, "settings.json")
    before = json.dumps(settings)
    with open(file, "w") as out:
        out.write(before)
    # Nothing else of the caller's environment gets through.
    env = {
        "PATH": f"{os.path.dirname(shutil.which(agent))}:/usr/local/bin:/usr/bin:/bin",
        "HOME": home,
        "ALLOWCTL_HOME": os.path.join(home, "state"),
    }

    def run_allowctl(*args):
        return subprocess.run([allowctl, *args], cwd=project, env=env, text=True,
                              capture_output=True, stdin=subprocess.DEVNULL)

    if command == ["ask"]:
        scan = json.loads(run_allowctl("scan", "--json").stdout)
        command = ["revoke", "--ask"]
        for found in scan["agents"]:
            for rule in found["permissions"]:
                if rule["pool"] == "allow":
                    command += ["--grant", rule["id"]]
    if command:
        applied = run_allowctl(*command, "--yes")
        if applied.returncode != 0:
            return f"allowctl {command[0]} failed: {applied.stderr.strip()}"

    url = f"http://127.0.0.1:{port}"
    if agent == "claude":
        args = ["claude", "-p", "go", "--max-turns", "3", "--no-session-persistence",
                "--strict-mcp-config", "--mcp-config", json.dumps({"mcpServers": {"probe": {
                    "command": sys.executable,
                    "args": [os.path.abspath(__file__), "--mcp", probe]}}}), *flags]
        secret = {"ANTHROPIC_BASE_URL": url, "ANTHROPIC_API_KEY": key,
                  "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                  # Otherwise the model has to look a connected tool up first.
                  "ENABLE_TOOL_SEARCH": "false"}
    else:
        args = ["gemini", "-m", "gemini-2.5-flash", "-p", "go", *flags]
        secret = {"GOOGLE_GEMINI_BASE_URL": url, "GEMINI_API_KEY": key,
                  "GEMINI_CLI_TRUST_WORKSPACE": "true"}
    try:
        session = subprocess.run(args, cwd=project, env={**env, **secret}, text=True,
                                 capture_output=True, stdin=subprocess.DEVNULL, timeout=90)
        said = (session.stderr or session.stdout).strip()[-300:]
    except subprocess.TimeoutExpired:
        said = "it did not finish in 90 seconds"
    if key not in asked:
        return f"the agent never asked the model for a tool call: {said}"
    ran = did_run(call_name, probe, answers.get(key, ""))
    if ran != may_run:
        return f"the call {'ran' if ran else 'did not run'}: {answers.get(key, said)}"
    if command:
        undone = run_allowctl("undo", "--yes")
        with open(file) as now:
            if undone.returncode != 0 or now.read() != before:
                return f"undo did not give the settings back: {undone.stderr.strip()}"
    return None


def main():
    if sys.argv[1:2] == ["--mcp"]:
        return serve_mcp(sys.argv[2])
    if len(sys.argv) < 2 or not os.access(sys.argv[1], os.X_OK):
        sys.exit("usage: scripts/agent-check.py path/to/allowctl [claude] [gemini]")
    allowctl = os.path.abspath(sys.argv[1])
    wanted = sys.argv[2:] or ["claude", "gemini"]
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    status = 0
    with tempfile.TemporaryDirectory() as root, concurrent.futures.ThreadPoolExecutor(4) as pool:
        # Agents compare real paths, and macOS links its temporary folder.
        root = os.path.realpath(root)
        for agent in wanted:
            if not shutil.which(agent):
                sys.exit(f"{agent} is not installed")
            version = subprocess.run([agent, "--version"], capture_output=True, text=True)
            print(f"{agent} {version.stdout.strip()}")
            cases = {"claude": CLAUDE, "gemini": GEMINI}[agent]
            jobs = [pool.submit(run_case, agent, index, case, allowctl,
                                server.server_port, root)
                    for index, case in enumerate(cases)]
            for case, job in zip(cases, jobs):
                problem = job.result()
                print(f"  {'FAILED' if problem else 'ok'}: {case[0]}"
                      + (f"\n    {problem}" if problem else ""))
                if problem:
                    status = max(status, 2 if case[0].startswith("control") else 1)
    sys.exit(status)


main()
