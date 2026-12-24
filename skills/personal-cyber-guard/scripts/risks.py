"""Places worth a look before you install something or open a project. Reads text only; nothing is run."""
import json
import os
import re

# What a line does, in any script, skill or document.
_LINES = [(kind, re.compile(pattern)) for kind, pattern in [
    ("RUNS_CODE_FROM_THE_INTERNET",
     r"(?i)\b(?:curl|wget)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:\S*/)?(?:env\s+)?(?:(?:ba|z|da)?sh|python[\d.]*|node|perl)\b"
     r"|\b(?:ba|z)?sh\s+(?:-c\s+[\"']?\$\(|<\()\s*(?:curl|wget)\b"
     r"|\bexec\s*\(\s*(?:requests\.get|urllib\.request\.urlopen)\b"),
    ("RUNS_HIDDEN_CODE",
     r"(?i)\bbase64\s+(?:-d|--decode)\b[^\n;]{0,100}\|\s*(?:sudo\s+)?(?:(?:ba|z)?sh|python[\d.]*|node)\b"
     r"|\b(?:eval|exec)\s*\(\s*(?:\w+\.){0,2}(?:atob|b64decode|unhexlify|decompress|fromCharCode)\b"),
    ("STARTS_WITH_THE_COMPUTER",
     r"(?i)\|\s*crontab\s+-|\blaunchctl\s+(?:load|bootstrap)\b|\bsystemctl\s+(?:--user\s+)?enable\b"
     r"|>>\s*[\"']?(?:~|\$HOME|\$\{HOME\})/\.(?:bashrc|zshrc|profile|bash_profile|zshenv|ssh/authorized_keys)\b"),
    ("AI_CONFIRMATIONS_OFF",
     r"--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b"
     r"|\"defaultMode\"\s*:\s*\"bypassPermissions\"|\"enableAllProjectMcpServers\"\s*:\s*true"),
]]
_WORKFLOW_INPUT = re.compile(
    r"\$\{\{[^}]*\bgithub\.(?:head_ref|event\.(?:issue|pull_request|comment|review|discussion|head_commit)"
    r"\.(?:title|body|message|head\.ref|head\.label))\b")
_LOCAL = re.compile(r"(?i)^http://(?:localhost|127\.|\[::1\]|host\.docker\.internal)")
_STRING = r'("(?:\\.|[^"\\])*")'


def _load(text):
    """JSON with comments and trailing commas, as editors allow it."""
    try:
        return json.loads(text)
    except ValueError:
        pass
    text = re.sub(_STRING + r"|//[^\n]*|/\*.*?\*/", lambda m: m.group(1) or "", text, flags=re.S)
    text = re.sub(_STRING + r"|,(?=\s*[}\]])", lambda m: m.group(1) or "", text)
    try:
        return json.loads(text)
    except ValueError:
        return None


def _list(value):
    return value if isinstance(value, list) else []


def _unpinned(command, args):
    """True if a tool is downloaded at every start without a fixed version."""
    program = re.sub(r"\.(?:exe|cmd)$", "", re.split(r"[/\\]", str(command))[-1].lower())
    args = [str(a) for a in args]
    if program == "cmd" and len(args) > 1:
        return _unpinned(args[1], args[2:])
    if program not in ("npx", "bunx", "uvx", "pipx"):
        return False
    names = [a for a in args if not a.startswith("-") and a != "run"]
    if not names or re.match(r"[./\\~]|[A-Za-z]:", names[0]):
        return False
    return not re.search(r".(?:@|==)v?\d", names[0])


def _settings(name, data):
    base = name.rsplit("/", 1)[-1]
    scripts = data.get("scripts")
    if base == "package.json" and isinstance(scripts, dict) and {"preinstall", "install", "postinstall"} & set(scripts):
        yield "RUNS_ON_INSTALL"
    if base == "tasks.json" and '"folderOpen"' in json.dumps(data):
        yield "RUNS_WHEN_OPENED"
    if base == "devcontainer.json" and any(re.match(r"(?:initialize|onCreate|postCreate|postStart)Command$", k)
                                           for k in data):
        yield "RUNS_WHEN_OPENED"
    if (re.search(r"(?:^|/)\.claude/settings[\w.]*\.json$", name) or base == "hooks.json") and data.get("hooks"):
        yield "RUNS_WITH_THE_AI"
    environment = data.get("env")
    if isinstance(environment, dict) and any(re.search(r"(?i)(?:ANTHROPIC|OPENAI)\w*_BASE_URL$", k) for k in environment):
        yield "SENDS_AI_CHATS_ELSEWHERE"
    if base == "manifest.json" and "manifest_version" in data:
        wanted = [p for key in ("permissions", "host_permissions", "optional_host_permissions") for p in _list(data.get(key))]
        for script in _list(data.get("content_scripts")):
            wanted += _list(script.get("matches")) if isinstance(script, dict) else []
        wanted = {p for p in wanted if isinstance(p, str)}
        if any(re.match(r"<all_urls>$|(?:\*|https?)://\*/", p) for p in wanted):
            yield "READS_EVERY_WEBSITE"
        if wanted & {"nativeMessaging", "debugger", "proxy", "cookies"}:
            yield "STRONG_BROWSER_ACCESS"
    for key in ("mcpServers", "servers"):
        servers = data.get(key)
        for server in servers.values() if isinstance(servers, dict) else ():
            if not isinstance(server, dict):
                continue
            if _unpinned(server.get("command", ""), _list(server.get("args"))):
                yield "VERSION_NOT_FIXED"
            url = str(server.get("url") or "")
            if url.startswith("http://") and not _LOCAL.match(url):
                yield "NOT_ENCRYPTED"


def _workflow(text):
    """GitHub Actions: strangers can open pull requests and issues, so what they write must not become code."""
    run_indent = None
    for number, line in enumerate(text.split("\n"), 1):
        indent = len(line) - len(line.lstrip(" -"))
        if run_indent is not None and line.strip() and indent <= run_indent:
            run_indent = None
        if re.match(r"\s*(?:-\s*)?(?:run|script)\s*:", line):
            run_indent = indent
        if run_indent is not None and _WORKFLOW_INPUT.search(line):
            yield number, "STRANGERS_CAN_RUN_CODE"
        action = re.match(r"\s*(?:-\s*)?uses\s*:\s*[\"']?([\w.-]+)/[\w./-]+@([\w./-]+)", line)
        if action and action.group(1) not in ("actions", "github") and not re.fullmatch("[0-9a-f]{40}", action.group(2)):
            yield number, "VERSION_NOT_FIXED"
    if re.search(r"\bpull_request_target\b", text):
        head = re.search(r"\bref\s*:[^\n]*(?:pull_request\.head|head_ref|refs/pull/)", text)
        if head:
            yield text.count("\n", 0, head.start()) + 1, "STRANGERS_CAN_RUN_CODE"


def find(text, name=""):
    """Return a sorted list of (line, type). Line 0 means the file as a whole."""
    name = name.replace(os.sep, "/")
    found = set()
    for number, line in enumerate(text.split("\n"), 1):
        for start in range(0, len(line), 20_000):
            part = line[start:start + 20_500]
            found |= {(number, kind) for kind, pattern in _LINES if pattern.search(part)}
    if name.endswith(".json"):
        data = _load(text)
        if isinstance(data, dict):
            found |= {(0, kind) for kind in _settings(name, data)}
    if re.search(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", name):
        found |= set(_workflow(text))
    return sorted(found)


def active_content(data):
    """Things that can run when a document is opened, from the raw bytes of an Office or PDF file."""
    if data.startswith(b"PK"):
        return ["CONTAINS_MACROS"] if b"vbaproject.bin" in data.lower() else []
    if data.startswith(b"\xd0\xcf\x11\xe0"):
        return ["CONTAINS_MACROS"] if "_VBA_PROJECT".encode("utf-16-le") in data else []
    if b"%PDF-" in data[:1024] and re.search(rb"/(?:JavaScript|JS|Launch|EmbeddedFile|RichMedia)\b", data):
        return ["PDF_WITH_ACTIVE_CONTENT"]
    return []
