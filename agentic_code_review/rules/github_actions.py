"""GitHub Actions rules: the CI/CD supply chain is part of the attack surface."""
from __future__ import annotations

import re
from typing import Iterator

import yaml

from ..models import Severity
from .base import ignored, line_matches, make, rule
from .dockerfile import PIP_INSTALL, REMOTE_SCRIPT, VERIFICATION_OFF
from .secrets import public_url

GHA = ["github-actions"]
HARDENING = "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions"
# A workflow_run started by a fork's pull request carries the fork's branch name and commit message (head_branch,
# head_commit.message, display_title), and a fork chooses its own default branch's name. GitHub's list of endings:
# docs/content/actions/concepts/security/script-injections.md (body, default_branch, email, head_ref, label, message,
# name, page_name, ref, title).
UNTRUSTED = re.compile(r"\bgithub\.event\.(issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages"
                       r"|workflow_run)[^\s,()|&}]*\.(title|body|message|name|label|ref|email|head_ref|head_branch|display_title"
                       r"|default_branch|page_name)|\bgithub\.head_ref\b")
# The base branch of a pull request is one of the repository's own branches, chosen from a list, not typed by the
# author; KServe's workflows merge it in a run step, and that is not an injection.
BASE_REF = re.compile(r"\bgithub\.event\.pull_request\.base\.(ref|sha)\b")
# The event printed whole, or one object of it, with every title and body it holds.
WHOLE_EVENT = re.compile(r"\btoJSON\(\s*github(?:\.event(?:\.(?:issue|pull_request|comment|review|discussion|head_commit|commits|workflow_run))?)?\s*\)", re.I)
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}")
# What an expression uses without printing it: the arguments of a check, both sides of a comparison, what ! negates, and
# the condition of `condition && value`.
CHECK_CALL = re.compile(r"\b(contains|startsWith|endsWith|hashFiles)\s*\([^()]*\)", re.I)
OTHER_CALL = re.compile(r"\b\w+\s*\(([^()]*)\)")
OPERAND = r"[\w.*'\[\]-]+"
NOT_PRINTED = re.compile(rf"{OPERAND}\s*(?:[=!]=|[<>]=?)\s*{OPERAND}|!\s*{OPERAND}|{OPERAND}\s*(?=&&)")
FIRST_PARTY = ("actions/", "github/")
# Redirected into the file or through tee, by its variable or as ${{ github.env }}.
ENV_FILE_WRITE = re.compile(r"(?:>>?|\btee\s(?:\s*-\S+\s)*)\s*\"?(?:\$\{?(?:GITHUB_ENV|GITHUB_PATH)\b|\$\{\{\s*github\.(?:env|path)\s*\}\})")


def _printed(expression: str) -> str:
    """The part of an expression that can end up in its value: github.event.issue.title == 'x' is only true or false;
    toJSON() of the title, or the title after a condition, is the title. One too long to be written by hand is taken whole."""
    if len(expression) > 1000 or "github." not in expression:
        return expression
    expression, before = re.sub(r"'(?:[^']|'')*'", "''", expression), None
    while expression != before:                                         # from the innermost brackets outwards
        before = expression
        expression = NOT_PRINTED.sub("true", CHECK_CALL.sub("true", expression))
        expression = OTHER_CALL.sub(lambda call: next((a.strip() for a in call.group(1).split(",") if UNTRUSTED.search(a)), "''"),
                                    expression)
        expression = re.sub(r"\(([^()|&]*)\)", r"\1", expression)
    return expression


def _dotted(expression: str) -> str:
    """The expression with each github.event['issue'] written as github.event.issue, which is the same field."""
    return re.sub(r"(?<=[\w\])*])\[\s*'([\w-]+)'\s*\]", r".\1", expression)


def _untrusted(text: str) -> bool:
    """Whether a ${{ }} in `text` prints something an outsider wrote."""
    return any(UNTRUSTED.search(_printed(WHOLE_EVENT.sub("github.head_ref", BASE_REF.sub("''", _dotted(m.group(1))))))
               for m in EXPRESSION.finditer(text))


def _run_block_lines(lines: list[str]) -> set[int]:
    """Line numbers that belong to a `run:` script (inline or block scalar)."""
    out, indent = set(), None
    for i, line in enumerate(lines, start=1):
        if indent is not None:
            # Every deeper line belongs to the script, one that says run: too (a workflow the script writes to a file).
            if line.strip() == "" or _indent(line) > indent:
                out.add(i)
                continue
            indent = None
        m = re.match(r"^(\s*)(-\s*)?run\s*:\s*(.*)$", line)
        if m:
            value = m.group(3).split(" #", 1)[0].strip()
            nxt = next((lines[n] for n in range(i, len(lines)) if lines[n].strip()), "")
            # `defaults: run:` and a job called `run` are mappings, not scripts: their next line is a `key: value`.
            if value == "" and re.match(r"^\s*[\w-]+\s*:(\s|$)", nxt):
                continue
            out.add(i)
            indent = len(m.group(1)) + len(m.group(2) or "")
    return out


def _load(text: str) -> dict:
    """The workflow as a mapping, or {} for a file that is not YAML."""
    try:
        flow = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, RecursionError):       # ValueError: a date that does not exist
        return {}
    return flow if isinstance(flow, dict) else {}


def _child(node, key: str):
    """The value node under `key` of a composed YAML mapping, or None."""
    pairs = node.value if isinstance(node, yaml.MappingNode) else []
    return next((value for name, value in pairs if name.value == key), None)


def _uses_steps(text: str) -> Iterator[tuple[object, dict, dict, int]]:
    """(job name, job, step, line of its uses:) for every step that uses an action, in order. The lines come from the YAML
    parser: counting the lines that say `uses:` goes wrong at a commented-out step or one quoted in a script."""
    jobs = _load(text).get("jobs")
    if not isinstance(jobs, dict):
        return
    nodes = _child(yaml.compose(text), "jobs")
    for name, job in jobs.items():
        steps = job.get("steps") if isinstance(job, dict) else None
        step_nodes = getattr(_child(_child(nodes, str(name)), "steps"), "value", [])
        for step, node in zip(steps if isinstance(steps, list) else [], step_nodes):
            if isinstance(step, dict) and step.get("uses"):
                at = _child(node, "uses")
                yield name, job, step, at.start_mark.line + 1 if at else 1


def _with(step: dict) -> dict:
    return step["with"] if isinstance(step.get("with"), dict) else {}


def _starts_on(text: str, *events: str) -> bool:
    """Whether any of `events` starts the workflow, in each form `on:` takes: one name, a list on one line or over
    several, or a mapping. A file that does not parse is searched for a line that names the event."""
    if triggers := _triggers(_load(text)):
        return any(event in triggers for event in events)
    names = "|".join(events)
    return bool(re.search(rf"^[ \t]*(-[ \t]*)?({names})\s*(:|$)|^on\s*:[^\n]*\b({names})\b", text, re.M))


# A pull request's code, as a ref to check out.
PR_CODE = r"github\.(event\.pull_request\.(head\.(sha|ref)|merge_commit_sha)|head_ref|event\.workflow_run\.head_(sha|branch))"
# The same in a script: what fills the workspace, not a fetch or a diff, and not a new branch that only takes the name.
PR_CHECKOUT = re.compile(r"(?:^|[;&|(]|\brun\s*:\s*['\"]?)\s*(?:(?:if|then|do|!|sudo)\s+)*(?:gh\s+pr\s+checkout\b"
                         r"|git\s+(?:checkout|switch|merge|pull|reset)\s[^\n;&|]*?(?<!-[bBcC] )['\"]?\$\{\{\s*" + PR_CODE + ")")
REF_INPUT = re.compile(r"^\s*(?:-\s+)?ref\s*:\s*['\"]?\$\{\{(.*?)\}\}")
# Conditions that keep a fork's code out: the unprivileged event, or a head in this very repository.
NO_FORK = re.compile(r"event_name\s*==\s*'pull_request'|full_name\s*==\s*github\.repository\b|github\.repository\s*==\s*[\w.]*full_name")


def _checks_out_pr(line: str) -> bool:
    """Whether a ref: input takes the PR's code from behind a condition (a && head.sha || github.sha) or from format()."""
    m = REF_INPUT.match(line)
    return bool(m and not NO_FORK.search(m.group(1))
                and (re.search(PR_CODE, _printed(m.group(1))) or re.search(r"\bformat\(\s*'refs/pull/", m.group(1))))


@rule("ACR-GHA-001", "Privileged workflow checks out untrusted PR code", Severity.CRITICAL, "ci-cd", GHA,
      fix="Use pull_request for builds. pull_request_target, issue_comment and workflow_run run with secrets and a write "
          "token: never check out or run the PR's head there, or split the job and pass only data between them.",
      references=[HARDENING, "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/"])
def prt_checkout(path, text, lines):
    if not _starts_on(text, "pull_request_target", "issue_comment", "workflow_run"):
        return
    # The PR's code is reachable as its head (sha, ref, head_ref), its test merge commit (merge_commit_sha holds the
    # PR's changes merged into the base), refs/pull/N/head or /merge, or the fork itself through checkout's repository:.
    pat = re.compile(r"ref\s*:\s*['\"]?(\$\{\{\s*" + PR_CODE + r"(?!\s*[=!]=)|refs/pull/\$\{\{)"
                     r"|repository\s*:\s*['\"]?\$\{\{\s*github\.event\.(pull_request\.head\.repo\.full_name"
                     r"|workflow_run\.head_repository\.full_name)")
    info = prt_checkout.info
    found = [make(info, path, i) for i, line in enumerate(lines, start=1)
             if not line.lstrip().startswith("#") and not ignored(line, info.rule_id) and (pat.search(line) or _checks_out_pr(line))]
    found += [make(info, path, start) for start, _, command in _commands(lines)
              if PR_CHECKOUT.search(command) and not ignored(lines[start - 1], info.rule_id)]
    refs = {f.line for f in found if "repository" not in lines[f.line - 1].split(":", 1)[0]}
    # One checkout that names both the fork and its head is one finding, at the ref.
    yield from (f for f in found if f.line in refs or not refs & set(range(f.line - 4, f.line + 5)))


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _script_block_lines(lines: list[str]) -> set[int]:
    """Line numbers of the `script:` input of actions/github-script steps: JavaScript, where an interpolated value is
    code exactly as it is in a shell `run:` block."""
    out: set[int] = set()
    dashes: list[tuple[int, int]] = []           # (indent, line) of each `- ` above that no later one at its indent or less replaces
    steps: dict[int, bool] = {}
    for i, line in enumerate(lines, start=1):
        if re.match(r"^\s*-\s", line):
            while dashes and dashes[-1][0] >= _indent(line):
                dashes.pop()
            dashes.append((_indent(line), i))
        m = re.match(r"^(\s*)script\s*:", line)
        if not m:
            continue
        block = [i]
        for j in range(i + 1, len(lines) + 1):
            if lines[j - 1].strip() and _indent(lines[j - 1]) <= len(m.group(1)):
                break
            block.append(j)
        # The step this input belongs to: the nearest `- ` above it at a smaller indent, up to the next line at or
        # left of that dash.
        dash, start = next((above for above in reversed(dashes) if above[0] < len(m.group(1))), (0, None))
        if start is None:
            continue
        if start not in steps:
            end = next((j for j in range(start + 1, len(lines) + 1)
                        if lines[j - 1].strip() and _indent(lines[j - 1]) <= dash), len(lines) + 1)
            steps[start] = any(re.search(r"\buses\s*:\s*['\"]?actions/github-script@", lines[k - 1]) for k in range(start, end))
        if steps[start]:
            out.update(block)
    return out


@rule("ACR-GHA-002", "Untrusted event data interpolated into a shell script", Severity.HIGH, "ci-cd", GHA,
      fix="Pass the value through an env: variable and quote it in the script, e.g. env: TITLE: ${{ github.event.issue.title }} "
          "then run: echo \"$TITLE\". In actions/github-script, read it from context.payload instead of interpolating it.",
      references=[HARDENING])
def script_injection(path, text, lines):
    run_lines = _run_block_lines(lines)
    js_lines = _script_block_lines(lines) if "github-script@" in text else set()
    for i, line in enumerate(lines, start=1):
        if (i in run_lines or i in js_lines) and _untrusted(line):
            yield make(script_injection.info, path, i,
                       "Interpolated into actions/github-script JavaScript." if i in js_lines else "")


@rule("ACR-GHA-003", "Third-party action not pinned to a commit SHA", Severity.MEDIUM, "ci-cd", GHA,
      fix="Pin to the full 40-character commit SHA and keep the version in a comment: uses: org/action@<sha> # v1.2.3. "
          "Tags can be moved to malicious code.",
      references=[HARDENING])
def unpinned_action(path, text, lines):
    info = unpinned_action.info
    for i, line in enumerate(lines, start=1):
        if line.lstrip().startswith("#"):
            continue                                   # a commented-out step runs nothing
        m = re.search(r"uses\s*:\s*['\"]?([^'\"\s#]+)@([^'\"\s#]+)", line)
        if not m:
            continue
        action, ref = m.group(1), m.group(2)
        # docker:// steps are ACR-GHA-013's: image@sha256:... is pinned, and is not a git ref
        if action.startswith(FIRST_PARTY + ("./", "docker://")) or re.fullmatch(r"[0-9a-f]{40}", ref):
            continue
        yield make(info, path, i, f"'{action}@{ref}' follows a mutable ref.")


@rule("ACR-GHA-004", "Workflow token has broad or default permissions", Severity.MEDIUM, "ci-cd", GHA,
      fix="Declare least privilege at the top: permissions: { contents: read } and widen per job only where needed.",
      references=[HARDENING])
def permissions(path, text, lines):
    info = permissions.info
    write_all = list(line_matches(info, path, lines, re.compile(r"^\s*permissions\s*:\s*['\"]?write-all\b")))
    yield from write_all
    if not write_all and not re.search(r"^[ \t]*permissions\s*:", text, re.M):
        yield make(info, path, 1, "No permissions block, so the token gets the repository default (often read/write).",
                   severity=Severity.LOW)


def _command_before(line: str, pos: int) -> tuple[str, str]:
    """The shell command that reaches `pos`, from the last ;, && or | that no quotes hold: all of it, and its unquoted part."""
    masked = re.sub(r"\$\{\{.*?\}\}", lambda m: "_" * len(m.group(0)), line[:pos])       # || inside an expression
    start = re.match(r"\s*(-\s*)?run\s*:\s*[\"']?", masked)                             # a quote there is YAML's, not the shell's
    first = start.end() if start else 0
    bare, quote = [], ""
    for i in range(first, len(masked)):
        ch = masked[i]
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "\"'":
            quote = ch
        elif ch in ";|" or masked[i - 1:i + 1] == "&&":
            first, bare = i + 1, []
        else:
            bare.append(ch)
    return masked[first:], "".join(bare)


@rule("ACR-GHA-005", "Secret printed to the workflow log", Severity.HIGH, "ci-cd", GHA,
      fix="Never echo secrets. Pass them via env: to the single step that needs them.", references=[HARDENING])
def secret_echo(path, text, lines):
    secret = re.compile(r"\$\{\{\s*secrets(?:\.|\[\s*')(?!GITHUB_TOKEN\b)")
    pat = re.compile(r"\b(?:echo|printf|cat)\b[^\n]*" + secret.pattern)
    for f in line_matches(secret_echo.info, path, lines, pat):
        line = lines[f.line - 1]
        # Only what echo, printf or cat is given is printed: in `echo deploying && curl -H "${{ secrets.X }}" ...` the
        # secret goes to curl. A command whose output already goes to a file (cat > key <<< "${{ ... }}") prints nothing.
        printed = [m.end() for m in secret.finditer(line) for command, bare in [_command_before(line, m.start())]
                   if re.search(r"\b(echo|printf|cat)\b", command) and not re.search(r"(?<!&)>(?!&)", bare)]
        if not printed:
            continue
        after = re.split(r"&&|\|\||;", line[printed[-1]:])[0]
        # Written to a file (> key.pem, >> "$GITHUB_ENV") or piped into a command (| base64 -d > kubeconfig,
        # | docker login --password-stdin) it never reaches the log; through tee, or to stderr (>&2), it does.
        # ::add-mask:: is how a value is hidden from the log, not printed to it.
        if "::add-mask::" in line or (re.search(r"(?<![>&])>(?!&)|(?<!\|)\|(?!\|)", after) and not re.search(r"\|\s*tee\b", after)):
            continue
        yield f


@rule("ACR-GHA-006", "Deprecated workflow command", Severity.LOW, "ci-cd", GHA,
      fix="Write to $GITHUB_OUTPUT / $GITHUB_STATE instead of ::set-output / ::save-state.")
def deprecated_cmd(path, text, lines):
    yield from line_matches(deprecated_cmd.info, path, lines, re.compile(r"::(set-output|save-state|add-path|set-env)\b"))


@rule("ACR-GHA-007", "Cloud OIDC token granted to every job in the workflow", Severity.MEDIUM, "ci-cd", GHA,
      fix="Keep top-level permissions read-only and add `id-token: write` only to the deploy job that exchanges it for cloud credentials.",
      references=["https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect"])
def workflow_oidc(path, text, lines):
    info = workflow_oidc.info
    in_top = False
    for i, line in enumerate(lines, start=1):
        code = re.sub(r"(^|\s)#.*$", "", line)
        if re.match(r"^permissions\s*:", line):
            in_top = True
            if re.search(r"write-all", code):
                return  # covered by ACR-GHA-004
        elif code.strip() and not line.startswith((" ", "\t")):
            in_top = False
        # on a line of its own, or on one line: permissions: {contents: read, id-token: write}
        if in_top and re.search(r"(^\s+|[{,]\s*)['\"]?id-token['\"]?\s*:\s*['\"]?write\b", code):
            yield make(info, path, i)


def _job_uses(lines: list[str], line: int, indent: int) -> str:
    """What the job that holds `line` calls. Its `uses:` is a sibling key: the same indentation, above or below, before a
    line further left ends the job."""
    for span in (range(line - 2, max(-1, line - 300), -1), range(line, min(len(lines), line + 300))):
        for j in span:
            if not lines[j].strip() or lines[j].lstrip().startswith("#"):
                continue
            if _indent(lines[j]) < indent:
                break
            m = re.match(r"^\s*uses\s*:\s*['\"]?([^'\"\s#]+)", lines[j])
            if m and _indent(lines[j]) == indent:
                return m.group(1)
    return ""


@rule("ACR-GHA-008", "Every repository secret handed to an external reusable workflow", Severity.MEDIUM, "ci-cd", GHA,
      fix="Pass only the secrets that workflow needs (secrets: { NPM_TOKEN: ${{ secrets.NPM_TOKEN }} }) and pin it to a commit SHA.",
      references=["https://docs.github.com/en/actions/sharing-automations/reusing-workflows#passing-secrets-to-nested-workflows"])
def secrets_inherit(path, text, lines):
    info = secrets_inherit.info
    for i, line in enumerate(lines, start=1):
        m = re.match(r"^(\s*)secrets\s*:\s*([\"']?)inherit\2\s*(#.*)?$", line)
        if not m:
            continue
        uses = _job_uses(lines, i, len(m.group(1)))
        if uses and not uses.startswith("./"):
            yield make(info, path, i, f"'{uses}' receives every secret in this repository.")


@rule("ACR-GHA-009", "Self-hosted runner used by a pull-request workflow", Severity.MEDIUM, "ci-cd", GHA,
      fix="Run pull-request jobs on GitHub-hosted or ephemeral, isolated runners. On a persistent self-hosted runner, a PR "
          "(from a fork, in public repositories) can run code on your machine and leave something behind for the next job.",
      references=["https://docs.github.com/en/actions/hosting-your-own-runners/managing-self-hosted-runners/about-self-hosted-runners#self-hosted-runner-security"])
def self_hosted_pr(path, text, lines):
    if not _starts_on(text, "pull_request", "pull_request_target"):
        return
    info = self_hosted_pr.info
    runs_on = None                                       # the indentation of the runs-on: whose value goes on below it
    for i, line in enumerate(lines, start=1):
        code = re.sub(r"(^|\s)#.*$", "", line)
        if m := re.match(r"^(\s*)runs-on\s*:(.*)$", code):
            runs_on = len(m.group(1))
            code = m.group(2)
        elif not code.strip():
            continue
        elif runs_on is not None and _indent(code) <= runs_on and not (_indent(code) == runs_on and code.lstrip().startswith("-")):
            runs_on = None
        # A label, a list of them, or labels: under a runner group.
        if runs_on is not None and "self-hosted" in code:
            yield make(info, path, i)


@rule("ACR-GHA-010", "Insecure workflow commands re-enabled (ACTIONS_ALLOW_UNSECURE_COMMANDS)", Severity.HIGH, "ci-cd", GHA,
      fix="Remove the variable and write to $GITHUB_ENV / $GITHUB_PATH. With it on, any log line that prints untrusted "
          "text can set environment variables such as LD_PRELOAD for later steps.",
      references=["https://github.blog/changelog/2020-10-01-github-actions-deprecating-set-env-and-add-path-commands/"])
def unsecure_commands(path, text, lines):
    pat = re.compile(r"ACTIONS_ALLOW_UNSECURE_COMMANDS\s*[:=]\s*['\"]?(true|1)\b", re.I)
    yield from line_matches(unsecure_commands.info, path, lines, pat)


@rule("ACR-GHA-011", "Every secret serialised into one value with toJSON(secrets)", Severity.HIGH, "ci-cd", GHA,
      fix="Pass each secret the step needs by name (env: TOKEN: ${{ secrets.TOKEN }}). toJSON(secrets) exposes all of them, "
          "including ones added later, to whatever runs in that step.",
      references=[HARDENING])
def all_secrets(path, text, lines):
    yield from line_matches(all_secrets.info, path, lines, re.compile(r"toJSON\(\s*secrets\s*\)", re.I))


@rule("ACR-GHA-012", "Workflow pipes a remote script straight into a shell", Severity.HIGH, "ci-cd", GHA,
      fix="Download to a file, verify a pinned checksum (sha256sum -c) or signature, then run it; or use a pinned action "
          "or package. The script runs with this job's token and secrets.",
      references=[HARDENING])
def workflow_curl_pipe(path, text, lines):
    info = workflow_curl_pipe.info
    for start, end, command in _commands(lines):
        alone = [i for i in range(start, end + 1) if REMOTE_SCRIPT.search(lines[i - 1]) and not lines[i - 1].lstrip().startswith("#")]
        yield from (make(info, path, i) for i in alone)
        # One command over several lines: curl -fsSL https://x/install.sh \ then | bash on the next line, or the | first.
        if not alone and end > start and REMOTE_SCRIPT.search(command):
            f = make(info, path, start)
            f.end_line = end
            yield f


@rule("ACR-GHA-013", "Container action not pinned to an image digest", Severity.MEDIUM, "ci-cd", GHA,
      fix="Pin docker:// steps by digest (uses: docker://alpine:3.20@sha256:...); a tag can be repointed to a different image.",
      references=[HARDENING])
def docker_action_pin(path, text, lines):
    info = docker_action_pin.info
    pat = re.compile(r"""uses\s*:\s*['"]?docker://([^'"\s#]+)""")
    for f in line_matches(info, path, lines, pat):
        ref = pat.search(lines[f.line - 1]).group(1)
        if "@sha256:" not in ref:
            f.detail = f"'{ref}' is pulled by tag."
            yield f


# Hosts a workflow legitimately talks to with its own token, and the machine it runs on (a service the job started);
# anything else receiving a secret is exfiltration.
OWN_HOSTS = re.compile(r"https?://(localhost|127\.0\.0\.1|\[::1\])([:/?#]|$)|https?://([\w.-]+\.)?(github\.com|githubusercontent\.com|githubassets\.com|github\.io|ghcr\.io|pkg\.github\.com|npm\.pkg\.github\.com)(/|\s|$|\")")
NETWORK_CMD = re.compile(r"\b(curl|wget|nc|ncat|socat|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b", re.I)
SECRET_REF = re.compile(r"\$\{\{\s*secrets\.|\$\{?(GITHUB_TOKEN|ACTIONS_RUNTIME_TOKEN|ACTIONS_ID_TOKEN_REQUEST_TOKEN)\b", re.I)
# env, printenv or set as a command of its own, its output piped (through sort or grep, say) into one of these. With
# arguments they do something else: set -euo pipefail, env NAME=value command, printenv HOME.
ENV_DUMP = re.compile(r"(?:^|[;&|({`\"']|\brun\s*:)\s*(?:sudo\s+)?(?:env|printenv|set)\s*(?:(?:-0|--null|2>\S+)\s*)?\|(?:[^\n;&]*\|)?"
                      r"\s*(?:sudo\s+)?(?:\S*/)?(?:curl|wget|nc|ncat|socat|base64)\b")
# The API and server addresses GitHub sets for every job, and the same in expressions.
GITHUB_URL_VAR = re.compile(r"\$\{?(GITHUB_API_URL|GITHUB_SERVER_URL|GITHUB_GRAPHQL_URL)\b|\$\{\{\s*github\.(api_url|server_url|graphql_url)\b")


@rule("ACR-GHA-014", "Secret sent to an external host from a workflow step", Severity.CRITICAL, "ci-cd", GHA,
      fix="Secrets only go to the service that issued them, through a pinned action or official CLI. A step that posts "
          "${{ secrets.* }} or the job's token to another host, or pipes the environment into curl, is the shape of the "
          "GhostAction credential-theft workflows; remove it, rotate every secret the job could read, and check who pushed it.",
      references=[HARDENING])
def secret_exfil(path, text, lines):
    info = secret_exfil.info
    for start, end, command in _commands(lines):
        if ENV_DUMP.search(command):
            f = make(info, path, start, "The step dumps its environment, secrets included, into a network command or an encoder.")
        elif NETWORK_CMD.search(command) and SECRET_REF.search(command):
            urls = re.findall(r"https?://[^\s\"\'\)]+", re.sub(r"\$\{\{.*?\}\}", "***", command))
            # The host is what follows user:password@.
            external = [u for u in urls if not OWN_HOSTS.match(re.sub(r"(://)[^/?#\\]*@", r"\1", u))]
            if not external and (urls or GITHUB_URL_VAR.search(command)):
                continue
            f = make(info, path, start, f"A secret is sent to {public_url(external[0]) if external else 'a host named outside the script'}.")
        else:
            continue
        f.end_line = end if end > start else None
        yield f


def _commands(lines: list[str]) -> Iterator[tuple[int, int, str]]:
    """(first line, last line, text) of each command line of the run: scripts. A line that ends in a backslash or a
    pipe goes on with the next: curl is usually written with its address on one line and its headers and data on others."""
    run_lines = _run_block_lines(lines)
    i = 1
    while i <= len(lines):
        start = end = i
        i += 1
        command = lines[start - 1]
        # `run: |` opens the script; its | is YAML's, not a pipe
        if start not in run_lines or command.lstrip().startswith("#") or re.match(r"^\s*(-\s*)?run\s*:\s*[|>][-+0-9]*\s*(#.*)?$", command):
            continue
        parts = [command]
        while end < len(lines) and end + 1 in run_lines and parts[-1].rstrip().endswith(("\\", "|")):
            end += 1
            parts[-1] = parts[-1].rstrip().removesuffix("\\")
            parts.append(lines[end - 1].strip())
        i = end + 1
        yield start, end, " ".join(parts)[:20_000]                # as much as is read of a line


def _untrusted_env_names(lines: list[str]) -> set[str]:
    """Names of env: variables whose value is untrusted event data, so a script that writes them somewhere is
    writing attacker-controlled text."""
    names, in_env, indent = set(), False, 0
    for line in lines:
        m = re.match(r"^(\s*)(-\s*)?env\s*:\s*$", line)
        if m:
            in_env, indent = True, len(m.group(1)) + len(m.group(2) or "")
            continue
        if in_env:
            if line.strip() and len(line) - len(line.lstrip()) <= indent:
                in_env = False
                continue
            kv = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$", line)
            if kv and _untrusted(kv.group(2)):
                names.add(kv.group(1))
    return names


@rule("ACR-GHA-015", "Untrusted event data written into GITHUB_ENV or GITHUB_PATH", Severity.HIGH, "ci-cd", GHA,
      fix="A value appended to $GITHUB_ENV becomes an environment variable for every later step, and a line in "
          "$GITHUB_PATH a directory searched for every command, so a crafted title or branch name can inject "
          "variables (LD_PRELOAD, NODE_OPTIONS) or a binary. Validate the value first, write it with a delimiter "
          "(name<<EOF), or pass it to the step that needs it as its own env: entry.",
      references=[HARDENING])
def env_file_injection(path, text, lines):
    info = env_file_injection.info
    run_lines = _run_block_lines(lines)
    names = _untrusted_env_names(lines)
    for i, line in enumerate(lines, start=1):
        if i not in run_lines or not ENV_FILE_WRITE.search(line) or line.lstrip().startswith("#"):
            continue
        if _untrusted(line):
            yield make(info, path, i, "Event data is written straight into the file.")
        elif names.intersection(re.findall(r"\$\{?(\w+)", line)):
            yield make(info, path, i, "The variable written here holds untrusted event data.")


MOVING_GIT_INSTALL = re.compile(
    PIP_INSTALL + r"[^\n]*\bgit\+(https?|ssh)://(?![^\s]*@[0-9a-f]{40}\b)[^\s]+"
    r"|\buv\s+pip\s+install\b[^\n]*\bgit\+(https?|ssh)://(?![^\s]*@[0-9a-f]{40}\b)[^\s]+"
    r"|\bnpm\s+(install|i|add)\b[^\n]*\s(github:|git\+https?://|https?://github\.com/)(?![^\s]*#[0-9a-f]{40}\b)[^\s]+"
    r"|\bgo\s+install\s+[^\s]+@(latest|main|master|HEAD)\b"
    r"|\bcargo\s+install\b(?![^\n]*--rev[\s=]+[0-9a-f]{7,}\b)[^\n]*--git[\s=]")
MOVING_REF = re.compile(r"^(?!.*[@#][0-9a-f]{40}\b).*(\bgit\+|\bgithub:|https?://github\.com/|--git\b|@(latest|main|master|HEAD)\b)")


@rule("ACR-GHA-016", "Dependency installed from a moving git ref in a workflow", Severity.MEDIUM, "dependency", GHA,
      fix="Pin the commit: pip install git+https://host/org/repo@<40-char sha>, npm install github:org/repo#<sha>, "
          "go install pkg@v1.2.3, cargo install --git url --rev <sha>. A branch or 'latest' ships whatever the upstream "
          "repository holds on the day the job runs, including a compromised commit.",
      references=[HARDENING])
def moving_git_install(path, text, lines):
    info = moving_git_install.info
    for start, end, command in _commands(lines):
        if MOVING_GIT_INSTALL.search(command):
            # In a command over several lines, the line that names the repository is the one to change.
            yield make(info, path, next((i for i in range(start, end + 1) if MOVING_REF.search(lines[i - 1])), start))


WORKSPACE_PATHS = {".", "./", "*", "**", "./*", "./**", "${{ github.workspace }}", "${{ github.workspace }}/"}


def _upload_leaks_git(uses_line: str, with_: dict) -> str:
    """Why this upload-artifact step would include .git/config, or "" if it would not."""
    paths = [p.strip() for p in str(with_.get("path", "")).splitlines() if p.strip()]
    if any(re.search(r"(^|[/\s])\.git(/|$)", p) for p in paths):
        return "The artifact names .git directly."
    if not WORKSPACE_PATHS & set(paths):
        return ""
    if str(with_.get("include-hidden-files", "")).lower() == "true":
        return "It uploads the whole workspace with include-hidden-files: true, so .git/config goes with it."
    # Before v4.4 upload-artifact included hidden files by default; a SHA pin says its version in the comment. A bare
    # major tag (@v4) moves to that major's latest release.
    version = re.search(r"@v(\d+)(?:\.(\d+))?|#\s*v(\d+)(?:\.(\d+))?", uses_line)
    if version:
        major, minor = int(version.group(1) or version.group(3)), version.group(2) or version.group(4)
        if major < 4 or (major == 4 and minor is not None and int(minor) < 4):
            shown = f"v{major}" if minor is None else f"v{major}.{minor}"
            return f"upload-artifact {shown} includes hidden files by default, so .git/config goes with the workspace."
    return ""


@rule("ACR-GHA-017", "Checkout credentials uploaded in a workflow artifact", Severity.HIGH, "ci-cd", GHA,
      fix="Set `persist-credentials: false` on actions/checkout (a later push step can authenticate explicitly), and "
          "upload only the files the artifact needs, never the workspace with hidden files.",
      references=["https://unit42.paloaltonetworks.com/github-repo-artifacts-leak-tokens/",
                  "https://github.com/actions/checkout#usage"])
def artifact_token_leak(path, text, lines):
    """actions/checkout writes the job's token into .git/config unless persist-credentials is false; an artifact
    built from the workspace with hidden files carries it to anyone who can download the run's artifacts."""
    info = artifact_token_leak.info
    persisted: set[object] = set()                 # jobs with the token in their checkout
    for name, _, step, line in _uses_steps(text):
        uses, with_ = str(step["uses"]), _with(step)
        if uses.startswith("actions/checkout@") and str(with_.get("persist-credentials", "true")).lower() != "false":
            persisted.add(name)
        elif uses.startswith("actions/upload-artifact@") and name in persisted:
            reason = _upload_leaks_git(lines[line - 1], with_)
            if reason and not ignored(lines[line - 1], info.rule_id):
                yield make(info, path, line, reason)


# Owners whose actions almost every workflow uses; a look-alike owner is how a typosquatted action gets installed.
WELL_KNOWN_OWNERS = ("actions", "github", "docker", "aws-actions", "azure", "google-github-actions", "hashicorp",
                     "codecov", "softprops", "peter-evans", "dependabot", "pypa", "astral-sh", "golangci", "sigstore",
                     "helm", "kubernetes-sigs", "slsa-framework")


def _edits(a: str, b: str) -> int:
    """Edit distance counting a swap of two adjacent letters as one edit (the common typo), small inputs only."""
    rows = [list(range(len(b) + 1))] + [[i] + [0] * len(b) for i in range(1, len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            rows[i][j] = min(rows[i - 1][j] + 1, rows[i][j - 1] + 1, rows[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                rows[i][j] = min(rows[i][j], rows[i - 2][j - 2] + 1)
    return rows[-1][-1]


def _look_alike(owner: str) -> str | None:
    low = owner.lower()
    if low in WELL_KNOWN_OWNERS:
        return None
    plain = low.replace("-", "").replace("_", "")
    for known in WELL_KNOWN_OWNERS:
        if plain == known.replace("-", "") or (len(known) >= 6 and _edits(low, known) == 1):
            return known
    return None


@rule("ACR-GHA-018", "Action from an owner that looks like a well-known one (typosquat)", Severity.HIGH, "ci-cd", GHA,
      fix="Check the owner against the action's documentation and use the real one, pinned to a commit SHA. A "
          "name one letter away from actions, docker or aws-actions is how a malicious copy gets into a workflow.",
      references=[HARDENING])
def look_alike_action(path, text, lines):
    info = look_alike_action.info
    for i, line in enumerate(lines, start=1):
        m = re.search(r"uses\s*:\s*['\"]?([\w.-]+)/([\w.-]+)(/[^@'\"\s]+)?@", line)
        if not m or line.lstrip().startswith("#"):
            continue
        real = _look_alike(m.group(1))
        if real:
            yield make(info, path, i, f"'{m.group(1)}/{m.group(2)}' is one edit away from '{real}/'; is that the action you meant?")


ACTOR_BOT_CHECK = re.compile(r"github\.(actor|triggering_actor)\s*==\s*['\"][\w-]+\[bot\]['\"]"
                             r"|['\"][\w-]+\[bot\]['\"]\s*==\s*github\.(actor|triggering_actor)")


@rule("ACR-GHA-019", "Privileged workflow trusts a bot by github.actor", Severity.HIGH, "ci-cd", GHA,
      fix="Check who opened the pull request, not who triggered this run: github.event.pull_request.user.login == "
          "'dependabot[bot]' (or the workflow_run's actor). github.actor is whoever caused the latest event, so anyone "
          "can make it Dependabot by getting Dependabot to rebase or update their branch, then reach the secrets.",
      references=["https://securitylab.github.com/resources/github-actions-new-patterns-and-mitigations/",
                  "https://www.synacktiv.com/en/publications/github-actions-exploitation-dependabot"])
def actor_bot_check(path, text, lines):
    """In pull_request_target and workflow_run, a check that the actor is a bot gates a job that has secrets."""
    if not _starts_on(text, "pull_request_target", "workflow_run"):
        return
    yield from line_matches(actor_bot_check.info, path, lines, ACTOR_BOT_CHECK)


def _triggers(flow: dict) -> dict:
    """The workflow's `on:` as a mapping of event to its settings (PyYAML reads the bare key `on` as True)."""
    on = flow.get("on", flow.get(True))
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {str(e): None for e in on}
    return on if isinstance(on, dict) else {}


def _publishes(flow: dict) -> str:
    """Why the workflow counts as a release: a release event or a push of tags."""
    on = _triggers(flow)
    if "release" in on:
        return "runs on release"
    push = on.get("push")
    if isinstance(push, dict) and (push.get("tags") or push.get("tags-ignore")):
        return "runs on a pushed tag"
    return ""


def _restores_cache(uses: str, with_: dict, uses_line: str = "") -> str:
    """What cache the step restores, or ''."""
    action, _, version = uses.partition("@")
    flag = lambda key: str(with_.get(key, "")).strip().lower()   # noqa: E731
    if action in ("actions/cache", "actions/cache/restore"):
        return action
    if action in ("actions/setup-node", "actions/setup-python", "actions/setup-java") and flag("cache"):
        return f"{action} cache: {with_['cache']}"
    if action == "actions/setup-go" and flag("cache") != "false" and (flag("cache") == "true" or _major(version, uses_line) >= 4):
        return "actions/setup-go (caches by default since v4)"
    if action == "astral-sh/setup-uv" and flag("enable-cache") == "true":
        return "astral-sh/setup-uv enable-cache"
    if action.startswith("docker/build-push-action") and "type=gha" in flag("cache-from"):
        return "docker/build-push-action cache-from type=gha"
    return ""


def _major(ref: str, uses_line: str) -> int:
    """The major version an action runs at: its tag (v4, v5.1.0) or, pinned to a commit, the version in the comment
    beside the sha. A sha or a branch that says nothing is taken for a current release: the digits a sha happens to
    start with are not a version."""
    tag = re.fullmatch(r"v?(\d+)(\.\d+)*", ref) or re.search(r"#\s*v?(\d+)(?:\.\d+)*\b", uses_line)
    return int(tag.group(1)) if tag else 10 ** 6


@rule("ACR-GHA-020", "Release workflow restores a cache other workflows can write", Severity.MEDIUM, "ci-cd", GHA,
      fix="Build releases without a cache (cache: false, or drop actions/cache from the release job). The Actions cache "
          "is shared by every workflow on the default branch, so code that runs in any of them, even a pull request "
          "build's test step after merge, can plant an entry the release then restores into its build.",
      references=["https://adnanthekhan.com/2024/05/06/the-monsters-in-your-build-cache-github-actions-cache-poisoning/",
                  "https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching#restrictions-for-accessing-a-cache"])
def release_cache(path, text, lines):
    info = release_cache.info
    flow = _load(text)
    if not (why := _publishes(flow)):
        return
    for _, job, step, line in _uses_steps(text):
        # A job that can publish: it holds a write permission or a secret. A tag-triggered license check holds neither,
        # and what it restores goes nowhere.
        perms = job.get("permissions", flow.get("permissions"))
        writes = perms == "write-all" or (isinstance(perms, dict) and "write" in map(str, perms.values()))
        if not writes and not re.search(r"secrets\.(?!GITHUB_TOKEN\b)", str(job)):
            continue
        if cache := _restores_cache(str(step["uses"]), _with(step), lines[line - 1]):
            yield make(info, path, line, f"The workflow {why} and restores {cache}.")


# Node's switch for every HTTPS request a JavaScript tool makes (npm, actions run on node), and kubectl's.
WORKFLOW_VERIFICATION_OFF = re.compile(VERIFICATION_OFF.pattern + r"|NODE_TLS_REJECT_UNAUTHORIZED\W+0\b"
                                       r"|--insecure-skip-tls-verify(?!=false)\b", re.I)


@rule("ACR-GHA-021", "Workflow step turns off TLS or package signature checks", Severity.MEDIUM, "ci-cd", GHA,
      fix="Keep verification on. Trust a private CA explicitly (curl --cacert, NODE_EXTRA_CA_CERTS, pip --cert) rather "
          "than skipping checks; on a runner that holds release credentials, a swapped download runs with them.",
      references=[HARDENING])
def workflow_verification_off(path, text, lines):
    info = workflow_verification_off.info
    for f in line_matches(info, path, lines, WORKFLOW_VERIFICATION_OFF):
        if not lines[f.line - 1].lstrip().startswith("#"):
            yield f


# Where an artifact lands on top of the checked-out repository: the workspace root, however it is written.
WORKSPACE_ROOT = {"", ".", "./", "${{ github.workspace }}", "${{ github.workspace }}/", "$GITHUB_WORKSPACE",
                  "${GITHUB_WORKSPACE}"}


@rule("ACR-GHA-022", "workflow_run job unpacks the triggering run's artifact into its workspace", Severity.HIGH,
      "ci-cd", GHA,
      fix="Download into ${{ runner.temp }}/artifact (path: on actions/download-artifact, -D for gh run download) and read "
          "it as data: parse the one file you expect, never run or source it. A pull request's build wrote that artifact, "
          "and unpacked over the checkout it can replace a script or config this privileged job then runs.",
      references=["https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/",
                  "https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_run"])
def workflow_run_artifact(path, text, lines):
    info = workflow_run_artifact.info
    flow = _load(text)
    if "workflow_run" not in _triggers(flow):
        return
    # Only a job with the repository checked out has anything an artifact could overwrite and the job then run.
    checked_out = {name: job for name, job, step, _ in _uses_steps(text) if str(step["uses"]).startswith("actions/checkout@")}
    for name, _, step, line in _uses_steps(text):
        uses, with_ = str(step["uses"]), _with(step)
        if name in checked_out and uses.startswith(("actions/download-artifact@", "dawidd6/action-download-artifact@")):
            # actions/download-artifact reads another run only with run-id; dawidd6's action always does.
            other_run = uses.startswith("dawidd6/") or "run-id" in with_
            if other_run and str(with_.get("path", "")).strip() in WORKSPACE_ROOT:
                yield make(info, path, line, f"{uses.split('@')[0]} unpacks over the checkout.")
    for job in checked_out.values():
        for step in job["steps"]:
            if not isinstance(step, dict) or not isinstance(step.get("run"), str):
                continue
            script = re.sub(r"\\\n\s*", " ", step["run"])          # join continued lines
            for m in re.finditer(r"\bgh\s+run\s+download\b[^\n;&|]*", script):
                if not re.search(r"\s(-D|--dir)[\s=]", m.group(0)):
                    first = m.group(0).split("\\")[0].strip()[:40]
                    at = next((i for i, line in enumerate(lines, start=1) if first in line), 1)
                    yield make(info, path, at, "gh run download unpacks over the checkout.")
