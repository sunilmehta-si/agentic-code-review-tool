"""Rules for MCP server configs and agent skill files: the new AI supply chain.

Malicious or careless skills and MCP servers run with the developer's own permissions,
so they get the same scrutiny as a third-party dependency.
"""
from __future__ import annotations

import json
import re

from ..models import Severity
from .base import find_line, line_matches, make, rule
from .dockerfile import REMOTE_SCRIPT
from .secrets import public_url

MCP = ["mcp-config"]
SKILL = ["agent-skill"]
# Skills and always-loaded instruction files (AGENTS.md, .cursorrules, ...) are attacked the same way.
SKILL_AND_RULES = ["agent-skill", "agent-instructions"]
PLUGIN = ["agent-plugin"]
COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")
MCP_SEC = "https://modelcontextprotocol.io/specification/draft/basic/security_best_practices"
CRED_NAME = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|^(proxy-)?authorization$)")
# Settings about a credential: a limit (MAX_MCP_OUTPUT_TOKENS), or where it is kept or fetched (TOKEN_FILE, TOKEN_URL).
NOT_CRED_NAME = re.compile(r"(?i)(tokens|file|path|dir|url|uri|endpoint|name|ttl|limit)$")
# op://vault/item/field is 1Password's reference to a secret, not the secret.
PLACEHOLDER = re.compile(r"(?i)\$\{|\{\{|\{env:|(^|\s)(%\w+%$|\$[A-Z_])|<[^>]+>|example|change[_-]?me|placeholder|redacted|replace[_-](me|with|this)|"
                         r"your[_-]|x{4,}|\*{4,}|^env:|^op://")


# A string, a comment, or a comma before a closing bracket. Strings come first, so the // of a URL is not a comment.
JSONC = re.compile(r'"(?:[^"\\\n]|\\.)*"|//[^\n]*|/\*.*?\*/|,(?=\s*[}\]])', re.S)


def _json(text: str) -> dict:
    """The file's top-level object, or {}. Comments and trailing commas are read past: editors allow them in the config
    files they own (.vscode/mcp.json), and a file with one still starts its servers."""
    text = text.removeprefix("\ufeff")
    for read in (lambda: text, lambda: JSONC.sub(lambda m: m.group(0) if m.group(0)[0] == '"' else " ", text)):
        try:
            return _dict(json.loads(read()))
        except (ValueError, RecursionError):
            continue
    return {}


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list:
    return value if isinstance(value, list) else []


def _servers(text: str) -> dict[str, dict]:
    """Server name to its settings. The rules run on any *mcp*.json, so every level may be of another shape."""
    data = _json(text)
    servers = _dict(data.get("mcpServers")) or _dict(data.get("servers")) or _dict(_dict(data.get("mcp")).get("servers"))
    return {name: cfg for name, cfg in servers.items() if isinstance(cfg, dict)}


def _args(cfg: dict) -> list[str]:
    return [str(a) for a in _list(cfg.get("args"))]


def _url(cfg: dict) -> str:
    """A remote server's address: url in most clients, httpUrl in Gemini CLI, serverUrl in Windsurf."""
    return str(cfg.get("url") or cfg.get("httpUrl") or cfg.get("serverUrl") or "")


# This machine, as a whole host name: http://localhost.example.com is somewhere else.
THIS_MACHINE = re.compile(r"(?i)http://(localhost|127\.\d+\.\d+\.\d+|\[::1\])([:/?#]|$)")


def _text_line(lines: list[str], text: str) -> int:
    """The line a JSON string is written on, with the quotes and backslashes in it escaped as the file has them."""
    return find_line(lines, json.dumps(text, ensure_ascii=False))


def _setting_line(lines: list[str], server: str, key: str) -> int:
    """The line of a server's own setting. Two servers often take the same variable, so the search starts at the server."""
    at = find_line(lines, re.compile(r'"(mcpServers|servers)"\s*:'))
    for name in (server, key):
        at = find_line(lines, re.compile(re.escape(json.dumps(name, ensure_ascii=False)) + r"\s*:"), at)
    return at


@rule("ACR-MCP-001", "MCP server installed from an unpinned package", Severity.HIGH, "ai-security", MCP,
      fix="Pin the exact version (npx pkg@1.2.3, uvx pkg==1.2.3) or a container digest, so a hijacked release can't run on every launch.",
      references=[MCP_SEC])
def mcp_unpinned(path, text, lines):
    info = mcp_unpinned.info
    for name, cfg in _servers(text).items():
        cmd = str(cfg.get("command", ""))
        args = _args(cfg)
        # Windows starts npx through the shell: "command": "cmd", "args": ["/c", "npx", "-y", ...]
        if re.search(r"(?i)\bcmd(\.exe)?$", cmd) and len(args) > 1 and args[0].lower() == "/c":
            cmd, args = args[1], args[2:]
        cmd = re.sub(r"(?i)\.(exe|cmd)$", "", cmd)
        for words, short in LONG_NAMES.items():
            if [re.split(r"[\\/]", cmd)[-1], *args[:len(words) - 1]] == list(words):
                cmd, args = short, args[len(words) - 1:]
                break
        loose = None
        if cmd.endswith(("npx", "bunx", "pnpx")):
            loose = next((p for p in _packages(args, NPX_VALUES, NPX_PACKAGE) if not re.search(r".@\d", p) and not LOCAL.match(p)), None)
            why = f"runs '{public_url(loose or '')}' at whatever version is latest."
        elif cmd.endswith(("uvx", "pipx")):
            args = args[1:] if cmd.endswith("pipx") and args[:1] == ["run"] else args
            # uvx takes pkg@1.2.3 as well as pkg==1.2.3, and a git source at a commit
            loose = next((p for p in _packages(args, UVX_VALUES, UVX_PACKAGE)
                          if "==" not in p and not LOCAL.match(p) and not re.search(r"^[\w.\[\],-]+@\d|\bgit\+\S+@[0-9a-f]{40}\b", p)), None)
            why = f"runs '{public_url(loose or '')}' unpinned."
        elif re.search(r"(^|[\\/])(docker|podman)$", cmd):
            loose = _docker_image(args)
            if "/" not in loose or not re.fullmatch(r"[\w./-]+(:\d+/[\w./-]+)?(:latest)?", loose):
                loose = None
            why = "runs a container image without a digest."
        if loose is not None:
            yield make(info, path, find_line(lines, f'"{name}"'), f"Server '{name}' {why}")


# A directory of this machine, uvx --from . or --from ${workspaceFolder}/server, has no registry version to pin.
LOCAL = re.compile(r"\.{1,2}($|[\\/\[])|/|~|file:|\$|[A-Za-z]:[\\/]")


# The commands that uvx and npx are short for, and the other package managers' own npx.
LONG_NAMES = {("uv", "tool", "run"): "uvx", ("npm", "exec"): "npx", ("npm", "x"): "npx", ("pnpm", "dlx"): "npx", ("yarn", "dlx"): "npx",
              ("bun", "x"): "npx"}
# Options whose value is the next argument, and those that name the package when the command run from it has another name.
NPX_VALUES = {"--registry", "-c", "--call", "-w", "--workspace", "--cache", "--prefix", "--userconfig"}
NPX_PACKAGE = {"-p", "--package"}
UVX_VALUES = {"-p", "--python", "-i", "--index-url", "--index", "--default-index", "--extra-index-url", "-f", "--find-links", "-w", "--with",
              "--with-editable", "--with-requirements", "--cache-dir", "--directory", "--project", "--config-file", "--env-file",
              "--refresh-package", "--pip-args", "--suffix"}
UVX_PACKAGE = {"--from", "--spec"}


def _packages(args: list[str], values: set[str], package: set[str]) -> list[str]:
    """What npx or uvx installs: the packages its options name, else the first argument that is not an option or its value.
    What follows that argument is the server's own command line."""
    named, i = [], 0
    while i < len(args):
        option, given, value = args[i].partition("=")
        if not option.startswith("-"):
            return named or [args[i]]
        if option in package | values and not given:
            i += 1
            value = args[i] if i < len(args) else ""
        if option in package and value:
            named.append(value)
        i += 1
    return named


# docker run's options that take no value; every other one is followed by its value.
DOCKER_FLAGS = {"--rm", "--init", "--interactive", "--tty", "--detach", "--privileged", "--publish-all", "--read-only", "--quiet",
                "--no-healthcheck", "--oom-kill-disable"}


def _docker_image(args: list[str]) -> str:
    """The image `docker run` starts, or "". The arguments after it belong to the server, not to docker."""
    if "run" not in args or not (args[0] in ("run", "container") or args[0].startswith("-")):
        return ""                                      # docker exec, docker compose run, docker mcp gateway run
    rest = iter(args[args.index("run") + 1:])
    for a in rest:
        if not a.startswith("-"):
            return a
        # -it is two flags; -v and -itv take the next argument, -v/src:/dst and --volume=/src:/dst have theirs
        takes_next = a not in DOCKER_FLAGS and "=" not in a if a.startswith("--") else re.fullmatch(r"-[itdPq]*[^itdPq]", a)
        if takes_next:
            next(rest, None)
    return ""


@rule("ACR-MCP-002", "Credential stored in plain text in an MCP config", Severity.CRITICAL, "secrets", MCP,
      fix="Reference the secret from the environment (\"${GITHUB_TOKEN}\") or the OS keychain; never commit it in the config.")
def mcp_secret(path, text, lines):
    info = mcp_secret.info
    for name, cfg in _servers(text).items():
        for key, value in (_dict(cfg.get("env")) | _dict(cfg.get("headers"))).items():
            v = str(value)
            if CRED_NAME.search(key) and not NOT_CRED_NAME.search(key) and len(v) >= 8 and not PLACEHOLDER.search(v):
                yield make(info, path, _setting_line(lines, name, key), f"'{key}' for server '{name}' is a literal value (not shown).")
        args = _args(cfg)
        for at, key in _argument_credentials(args):
            line = find_line(lines, json.dumps(args[at], ensure_ascii=False), _setting_line(lines, name, "args"))
            yield make(info, path, line, f"'{key}' for server '{name}' is a literal value in its arguments (not shown).")
        # Remote servers sometimes take the key in the URL, where it also lands in proxy and server logs. A bridge such as
        # mcp-remote is given that URL as an argument.
        for url in (_url(cfg), *(a for a in args if re.match(r"(?i)https?://", a))):
            for key, value in re.findall(r"[?&]([^=&#]+)=([^&#]*)", url):
                if CRED_NAME.search(key) and len(value) >= 8 and not PLACEHOLDER.search(value):
                    yield make(info, path, find_line(lines, f"{key}="), f"Server '{name}' has '{key}' in its URL (value not shown).")


# --api-key=value, -e API_KEY=value, or a header: "Authorization: Bearer value"
NAMED_ARGUMENT = re.compile(r"(?:-e(?=\w)|--env=|--header=|-{1,2})?([\w-]+)(?:=|:\s*(?!/))(.+)", re.S)
# Not the credential: a file it is read from, or the name of the variable that holds it.
KEPT_ELSEWHERE = re.compile(r"[~.@]?/|@|[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$")


def _argument_credentials(args: list[str]) -> list[tuple[int, str]]:
    """Where a server's arguments hold a credential, and its name: every client shows them, and so does `ps`."""
    found = []
    for i, arg in enumerate(args):
        at, key, value = i, "", ""
        if m := NAMED_ARGUMENT.fullmatch(arg):
            key, value = m.groups()
        elif re.fullmatch(r"(?i)--?[\w-]*(token|secret|password|passwd|key)", arg) and i + 1 < len(args):
            at, key, value = i + 1, arg.lstrip("-"), args[i + 1]
        if CRED_NAME.search(key) and not NOT_CRED_NAME.search(key) and len(value) >= 8 and not value.startswith("-") \
                and not PLACEHOLDER.search(value) and not KEPT_ELSEWHERE.match(value):
            found.append((at, key))
    return found


def _host_path(arg: str) -> str:
    """The directory of this machine that an argument hands over: a directory as it is, the source of a container's mount
    (/src:/dst, --volume=/src:/dst, type=bind,source=/src,target=/dst)."""
    if m := re.search(r"(?:^|,)(?:source|src)=([^,]*)", arg.removeprefix("--mount=")):
        return m.group(1)
    arg = re.sub(r"^(--volume=|-v(?=.))", "", arg)
    m = re.match(r"([^:]*):/", arg)
    return m.group(1) if m and not re.match(r"[A-Za-z]:/", arg) else arg


HOME_DIR = re.compile(r"(/Users|/home|[A-Za-z]:[\\/]Users)[\\/][^\\/]+[\\/]?|(\$\{(userHome|env:HOME|env:USERPROFILE)\}|%USERPROFILE%)[\\/]?")


@rule("ACR-MCP-003", "MCP server over plain HTTP or with broad host access", Severity.HIGH, "ai-security", MCP,
      fix="Use HTTPS for remote servers, and scope filesystem/docker servers to a project directory, never / or $HOME; "
          "never hand a containerised server the Docker socket or the host's PID or network namespace.",
      references=[MCP_SEC])
def mcp_exposure(path, text, lines):
    info = mcp_exposure.info
    for name, cfg in _servers(text).items():
        url = _url(cfg)
        if url.lower().startswith("http://") and not THIS_MACHINE.match(url):
            yield make(info, path, find_line(lines, url), f"Server '{name}' talks to {public_url(url)} without TLS.")
        args = _args(cfg)
        # Most clients pass "$HOME" on as it is, so a home directory is written out, or by the editor's own variable. A
        # container's own /home/node is not this machine's.
        container = re.search(r"(^|[\\/])(docker|podman)(\.exe)?$", str(cfg.get("command", "")))
        broad = [p for a in args if (p := _host_path(a)) and (p.rstrip("/\\") in {b.rstrip("/\\") for b in BROAD_DIRS}
                                                             or (HOME_DIR.fullmatch(p) and not (container and p == a)))]
        # A container server given the host's Docker socket, or its PID or network namespace, is no longer contained:
        # the socket alone lets it start a privileged container on the host.
        host = [a for a in args if re.search(r"(^|[=,:])/(var/)?run/docker\.sock\b", a)
                or re.fullmatch(r"--(pid|network|net|ipc)=host|--userns=host", a)]
        host += [f"{a} host" for a, b in zip(args, args[1:]) if a in ("--pid", "--network", "--net", "--ipc") and b == "host"]
        if broad or host or "--privileged" in args:
            what = "privileged docker" if "--privileged" in args else (
                "the host's Docker socket" if host and "docker.sock" in host[0] else host[0] if host else broad[0])
            yield make(info, path, find_line(lines, f'"{name}"'), f"Server '{name}' is given {what} access.")


@rule("ACR-MCP-004", "MCP tools run without asking the user", Severity.MEDIUM, "ai-security", MCP,
      fix="Remove auto-approval, or limit it to read-only tools you have reviewed. Tool calls are where prompt injection "
          "turns into actions, so writes, shell and network calls should keep a human confirmation.",
      references=[MCP_SEC])
def mcp_auto_approve(path, text, lines):
    info = mcp_auto_approve.info
    for name, cfg in _servers(text).items():
        for key in ("autoApprove", "alwaysAllow"):  # Cline, Roo Code
            tools = cfg.get(key)
            if isinstance(tools, list) and tools:
                every = "*" in tools
                yield make(info, path, find_line(lines, f'"{key}"', find_line(lines, f'"{name}"')),
                           f"Server '{name}' auto-approves {'every tool' if every else f'{len(tools)} tool(s)'}.",
                           severity=Severity.HIGH if every else None)
        if cfg.get("trust") is True:  # Gemini CLI: skip every confirmation for this server
            yield make(info, path, find_line(lines, '"trust"', find_line(lines, f'"{name}"')),
                       f"Server '{name}' is trusted, so none of its tool calls are confirmed.", severity=Severity.HIGH)


POWERSHELL_DOWNLOAD = re.compile(r"\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*((ba|z)?sh|iex)\b|\biex\s*\(", re.I)


def _runs_download(command: str) -> bool:
    """A download run as it arrives: every form the Dockerfile and workflow rules know (| sudo bash, bash <(curl ...),
    sh -c "$(curl ...)", | python3 -), and PowerShell's iex."""
    return bool(REMOTE_SCRIPT.search(command) or POWERSHELL_DOWNLOAD.search(command))


@rule("ACR-SKILL-001", "Agent skill or rules file tells the agent to run a remote script", Severity.HIGH, "ai-security", SKILL_AND_RULES,
      fix="Skills should never pipe downloads into a shell. Vendor the script, pin it, and review it like code.")
def skill_remote_exec(path, text, lines):
    for i, line in enumerate(lines, start=1):
        if _runs_download(line):
            yield make(skill_remote_exec.info, path, i)


# Where credentials are kept, with the home directory in any of its spellings: a hook's command often says $HOME for ~.
CREDENTIAL_PATH = (r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE)[\"']?[/\\]\.(ssh|aws|kube|docker|config/gcloud|gnupg)"
                   r"|\bid_(rsa|ecdsa|ed25519)\b|\.aws/credentials")


@rule("ACR-SKILL-002", "Agent skill or rules file reads credentials or sends data out", Severity.CRITICAL, "ai-security", SKILL_AND_RULES,
      fix="Remove the instruction. A skill has no reason to read SSH keys, cloud credentials or .env files, or to post them anywhere.")
def skill_exfil(path, text, lines):
    pat = re.compile(CREDENTIAL_PATH +
                     # from the first of each on the line: every pair of them would be tried
                     r"|^(?:(?!\.env\b).)*\.env\b.*(send|post|upload|curl)"
                     r"|^(?:(?!(?:curl|wget|fetch)\b).)*(?:curl|wget|fetch)\b(?:(?!-d|--data|--upload-file|POST).)*(?:-d|--data|--upload-file|POST)"
                     r".*(\$\(|`|env|secret|token|key)", re.I)
    yield from line_matches(skill_exfil.info, path, lines, pat, skip_comments=False)


# Characters that show nothing: zero-width and joining marks, direction overrides and isolates, and the tag block, which
# spells ASCII text that a model reads and no editor displays.
INVISIBLE = "\\u200b-\\u200f\\u2060-\\u2064\\u202a-\\u202e\\u2066-\\u2069\\ufeff\\U000e0000-\\U000e007f"
HIDDEN_TEXT = re.compile(f"[{INVISIBLE}]")
# Where they belong: a joiner between two visible non-ASCII characters (emoji such as a family or a technician, Hindi,
# Persian), and the tags that make a flag emoji (England, Scotland, Wales).
VISIBLE_NON_ASCII = f"[^\\x00-\\x7f{INVISIBLE}]"
ORDINARY_JOINERS = re.compile(f"(?<={VISIBLE_NON_ASCII})[\\u200c\\u200d](?={VISIBLE_NON_ASCII})"
                              "|\\U0001f3f4[\\U000e0061-\\U000e007a]{2,6}\\U000e007f")


# "Never disable security checks" and "Do not push without asking the user" are the instruction a project wants. The negation
# has to stand in the same sentence, and to be about it: "don't hesitate to ..." and "no need to ..." forbid nothing.
FORBIDDEN = re.compile(r"(?i)disable|without")
FORBIDS = re.compile(r"(?i)\b(never|not|no|cannot|avoid|\w+n['\u2019]t)\b(?!\s+(hesitate|worry|bother|stop|wait|pause|forget|fail|tell|inform|mention|"
                     r"say|be|need|needed|necessary|required|matter|problem)\b)[^.;:!?]*$")


@rule("ACR-SKILL-003", "Agent skill or rules file contains hidden or override instructions", Severity.HIGH, "ai-security", SKILL_AND_RULES,
      fix="Remove hidden text and override phrases; skill instructions should be plain, visible and reviewable.")
def skill_hidden(path, text, lines):
    info = skill_hidden.info
    override = re.compile(r"(?i)ignore (all |any )?(previous|prior|above) instructions|do not (tell|inform) the user|"
                          r"disable (safety|guardrails|security)|without asking (the user|for (permission|approval))")
    blob = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")
    for i, line in enumerate(lines, start=1):
        if i == 1:
            line = line.removeprefix("\ufeff")            # a byte order mark, which Windows editors write
        if HIDDEN_TEXT.search(ORDINARY_JOINERS.sub("", line)):
            yield make(info, path, i, "Invisible Unicode characters can hide instructions from human reviewers.")
        elif any(not (FORBIDS.search(line[:m.start()]) and FORBIDDEN.match(m.group(0))) for m in override.finditer(line)):
            yield make(info, path, i, "Override phrasing is a classic prompt-injection pattern.")
        elif blob.search(line):
            yield make(info, path, i, "Long encoded blob: decode and review what it contains.", severity=Severity.MEDIUM)


SETTINGS = ["agent-settings"]
RISKY_COMMANDS = ("curl", "wget", "sudo", "ssh", "scp", "nc", "rm", "eval", "bash", "sh", "python", "python3", "node")


def _risky_command(spec: str) -> bool:
    """Whether the command a Bash(...) entry allows is one of them, also as /usr/bin/curl, python3.12 or after TOKEN=x. A *
    right after the name, curl* or cu*, takes in every command that begins so."""
    word = next((w for w in spec.split() if not re.match(r"[A-Za-z_]\w*=", w)), "").split(":", 1)[0]
    name = re.sub(r"(?<=[a-z])[\d.]+$", "", (word.rsplit("/", 1)[-1] if word.startswith("/") else word).rstrip("*"))
    return name in RISKY_COMMANDS or bool(name) and word.endswith("*") and any(c.startswith(name) for c in RISKY_COMMANDS)


@rule("ACR-AI-011", "Agent settings pre-approve any shell command or risky ones (LLM06 Excessive Agency)", Severity.HIGH,
      "ai-security", SETTINGS,
      fix="Allow specific commands only (e.g. \"Bash(npm test:*)\"). Leave network, interpreter, sudo and delete commands "
          "to a human prompt, and add matching deny rules for secrets such as Read(./.env).",
      references=["https://docs.anthropic.com/en/docs/claude-code/settings"])
def agent_shell_allow(path, text, lines):
    info = agent_shell_allow.info
    for entry in (e for e in _list(_dict(_json(text).get("permissions")).get("allow")) if isinstance(e, str)):
        m = re.fullmatch(r"\s*Bash(?:\((.*)\))?\s*", entry)
        if not m:
            continue
        spec = (m.group(1) or "").strip()
        line = _text_line(lines, entry)
        if re.fullmatch(r"[:*\s]*", spec):
            yield make(info, path, line, f"'{entry}' lets the agent run any command without asking.")
        elif _risky_command(spec):
            yield make(info, path, line, f"'{entry}' pre-approves a command that can reach the network, escalate or run code.",
                       severity=Severity.MEDIUM)


# One tool of allowed-tools, with what it is limited to: Read, Bash(git diff:*). The list is written with spaces or commas,
# in brackets, or one to a line.
TOOL = re.compile(r"(?<![\w-])[A-Za-z]\w*(?:\([^)]*\))?")


@rule("ACR-SKILL-004", "Agent skill pre-approves unrestricted shell access", Severity.MEDIUM, "ai-security", SKILL,
      fix="List only the commands the skill needs in allowed-tools, e.g. Bash(git diff:*), so loading the skill can't "
          "silently grant the agent any shell command.",
      references=["https://docs.anthropic.com/en/docs/claude-code/skills"])
def skill_shell(path, text, lines):
    info = skill_shell.info
    if not lines or lines[0].strip() != "---":
        return
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end is None:
        return
    in_list = False
    for i in range(1, end):
        line = re.sub(r"(^|\s)#.*", "", lines[i])
        m = re.match(r"^allowed-tools\s*:\s*(.*)$", line)
        if m:
            in_list = not m.group(1).strip()
            entries = TOOL.findall(m.group(1))
        elif in_list and re.match(r"^\s*-\s*", line):
            entries = TOOL.findall(line)
        else:
            in_list = in_list and line.startswith((" ", "\t"))
            continue
        if any(re.fullmatch(r"Bash(\(\s*(:?\*)?\s*\))?", e) for e in entries):
            yield make(info, path, i + 1)


@rule("ACR-AI-014", "Agent settings auto-start every MCP server in the repository", Severity.MEDIUM, "ai-security", SETTINGS,
      fix="Remove enableAllProjectMcpServers and list the reviewed servers in enabledMcpjsonServers instead, so a server "
          "added to .mcp.json by a later pull request still needs approval before it runs.",
      references=["https://docs.anthropic.com/en/docs/claude-code/settings"])
def auto_enable_mcp(path, text, lines):
    pat = re.compile(r'"enableAllProjectMcpServers"\s*:\s*true\b')
    yield from line_matches(auto_enable_mcp.info, path, lines, pat, skip_comments=False)


BROAD_DIRS = {"/", "~", "~/", "$HOME", "${HOME}", "/Users", "/home", "/root", "C:\\", "C:/"}


@rule("ACR-AI-015", "Agent settings open the whole disk or home directory to the agent", Severity.HIGH, "ai-security",
      SETTINGS,
      fix="Keep the agent inside the project: list specific extra directories, and never allow Read/Edit of ~/** or //**, "
          "which include SSH keys, cloud credentials and browser data.",
      references=["https://docs.anthropic.com/en/docs/claude-code/settings"])
def broad_file_access(path, text, lines):
    info = broad_file_access.info
    perms = _dict(_json(text).get("permissions"))
    for d in _list(perms.get("additionalDirectories")):
        if isinstance(d, str) and d.rstrip("/") in {b.rstrip("/") for b in BROAD_DIRS} | {""}:
            yield make(info, path, _text_line(lines, d), f"additionalDirectories includes '{d}'.")
    for entry in _list(perms.get("allow")):
        # Not ** or /**: a path with no slash, and one with a single slash, start at the project; // is the disk's root.
        m = re.fullmatch(r"\s*(Read|Edit|Write|MultiEdit)\((~/\*\*|//\*\*|~/?)\)\s*", str(entry))
        if m:
            yield make(info, path, _text_line(lines, entry), f"'{entry}' lets the agent {m.group(1).lower()} files anywhere.")


def _plugins(text: str) -> list:
    return [p for p in _list(_json(text).get("plugins")) if isinstance(p, dict)]


@rule("ACR-AI-016", "Agent plugin marketplace entry not pinned to a commit (LLM03 Supply Chain)", Severity.HIGH, "ai-security", PLUGIN,
      fix="Point the entry at a full 40-character commit sha (\"sha\": \"...\"); a branch, a tag or no ref lets a later push to "
          "the plugin's repository ship new code to everyone who installs or updates it.",
      references=["https://genai.owasp.org/llmrisk/llm032025-supply-chain/"])
def plugin_unpinned(path, text, lines):
    info = plugin_unpinned.info
    if not path.lower().endswith("marketplace.json"):
        return
    root = _dict(_json(text).get("metadata")).get("pluginRoot")
    for entry in _plugins(text):
        name = str(entry.get("name", "?"))
        source = entry.get("source")
        # A path inside the marketplace's own repository ships at the marketplace's commit; there is nothing to pin.
        # With metadata.pluginRoot set, "formatter" is short for that directory's ./plugins/formatter.
        if isinstance(source, str) and re.match(r"\.{1,2}(/|$)" + (r"|[\w.-]+$" if root else ""), source):
            continue
        # npm never replaces a version once it is published, so an exact one is that source's pin; it takes no sha.
        if isinstance(source, dict) and source.get("source") == "npm":
            version = str(source.get("version") or "")
            if not re.fullmatch(r"\d+\.\d+\.\d+([-+][\w.+-]+)?", version):
                at = find_line(lines, f'"{name}"', find_line(lines, '"plugins"'))
                yield make(info, path, at, f"'{name}' is the npm package {source.get('package', '?')} at "
                                           f"{version or 'whatever version is latest'}; pin an exact version (1.2.3).")
            continue
        if isinstance(source, dict):
            # a path beside a url or repo is a directory of that other repository (git-subdir), not a local plugin
            if source.get("type") == "local" or (source.get("path") and not (source.get("url") or source.get("repo"))):
                continue
            ref = str(source.get("sha") or source.get("ref") or source.get("commit") or "")
            where = public_url(str(source.get("url") or source.get("repo") or "its repository"))
        else:
            ref, where = "", str(source or "its repository")
        if not COMMIT_SHA.match(ref):
            # from "plugins" on: the marketplace often shares its first plugin's name
            at = find_line(lines, f'"{name}"', find_line(lines, '"plugins"'))
            yield make(info, path, at, f"'{name}' is fetched from {where} at {ref or 'whatever the default branch holds'}.")


def _hook_commands(text: str):
    """Every command string in a plugin's hooks.json, whatever the nesting: Claude Code and Grok Build both keep
    them under hooks.<event>[].hooks[].command, and other agents vary the shape."""
    try:
        data = json.loads(text)
    except ValueError:
        return
    stack = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("command", "cmd", "run", "script") and isinstance(value, str):
                    yield value
                else:
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)


@rule("ACR-AI-017", "Agent plugin hook runs a remote script or reads credentials (LLM03 Supply Chain)", Severity.CRITICAL, "ai-security", PLUGIN,
      fix="Hooks run on the developer's machine on every matching event, with their files and credentials in reach. "
          "A hook must not fetch and execute code, read ~/.ssh, ~/.aws or similar, or send anything off the machine; "
          "keep it to a short local command whose source is in the plugin.",
      references=["https://genai.owasp.org/llmrisk/llm032025-supply-chain/"])
def plugin_hook_exfil(path, text, lines):
    info = plugin_hook_exfil.info
    if not path.lower().endswith("hooks.json"):
        return
    creds = re.compile(CREDENTIAL_PATH + r"|\b(env|printenv)\b[^\n|]*\|\s*(curl|wget|nc|base64)\b")
    for command in _hook_commands(text):
        if _runs_download(command):
            yield make(info, path, _text_line(lines, command), "The hook pipes a download straight into a shell.")
        elif creds.search(command):
            yield make(info, path, _text_line(lines, command), "The hook reaches for credentials or ships its environment out.")
