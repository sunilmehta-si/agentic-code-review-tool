"""Read-only, repository-confined tools the review agent may call.

The code under review is untrusted input and may contain prompt-injection text aimed at
the agent. These tools therefore can only read, never write or execute; they refuse paths
outside the repository (including via `..` or symlinks) and cap how much they return.
"""
from __future__ import annotations

import fnmatch
import json
import re
import subprocess
from collections.abc import Collection
from pathlib import Path

from ..diff import source_text, unquote
from ..engine import MAX_BYTES
from .redact import redact

MAX_FILE_LINES = 400
MAX_LINE = 1000           # characters of one line: 400 lines of a minified bundle or a notebook's image are megabytes
MAX_SEARCH_RESULTS = 40
MAX_PATTERN = 200
# Files that usually hold credentials. Their contents would otherwise be sent to the model provider.
SECRET_FILES = (".env", ".env.*", "*.env", ".envrc", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "id_rsa*", "id_dsa*", "id_ecdsa*",
                "id_ed25519*", ".npmrc", ".pypirc", ".netrc", ".pgpass", ".my.cnf", ".htpasswd", ".dockercfg", ".git-credentials", "*.tfstate", "*.tfstate.*", "*.kdbx",
                "credentials", "credentials.json", "kubeconfig", "*.kubeconfig", "service-account*.json", "*.tfvars", "*.tfvars.json")
SAFE_TEMPLATES = (".env.example", ".env.sample", ".env.template", ".env.dist", "example.env", "sample.env", "template.env")


def is_secret_file(rel: str) -> bool:
    name = Path(rel).name.lower()
    return name not in SAFE_TEMPLATES and any(fnmatch.fnmatch(name, pat) for pat in SECRET_FILES)


HUNK_SIZES = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")


def hide_files(diff_text: str, reviewed: Collection[str] | None = None) -> str:
    """The diff with the lines of files such as .env left out, as read_file refuses them: redaction knows the shape of
    provider keys and quoted passwords, not that every line of these files is a value to keep. With `reviewed`, so are the
    lines of every other file: one the settings exclude is not for the reviewer, and a vendored or generated one would
    take the room of the code."""
    out: list[str] = []
    secret, old, new = "", 0, 0           # why this file's lines are left out; old and new lines left in the current hunk
    for line in diff_text.split("\n"):
        if old > 0 or new > 0:            # counted, so that a removed "-- x" is not taken for a "--- x" header
            if not line.startswith("\\"):
                old, new = old - (line[:1] != "+"), new - (line[:1] != "-")
            if not secret:
                out.append(line)
            continue
        if line.startswith(("diff --git ", "--- ")):
            secret = ""
        if line.startswith(("--- ", "+++ ")):
            name = line[4:].strip()
            name = unquote(name) if name.startswith('"') else name.split("\t", 1)[0].strip()
            if is_secret_file(name):
                secret = "this file usually holds credentials"
            elif line[0] == "+" and reviewed is not None and name != "/dev/null" \
                    and name not in reviewed and re.sub(r"^[a-z]/", "", name) not in reviewed:
                secret = secret or "this file is not part of the review"
        elif m := HUNK_SIZES.match(line):
            old, new = int(m.group(1) or 1), int(m.group(2) or 1)
            if secret:
                line = f"[lines not shown: {secret}]"
                if out[-1] == line:                # once for a file, not for each of its hunks
                    continue
        elif secret:
            continue
        out.append(line)
    return "\n".join(out)

# Provider-neutral JSON Schemas; each provider wraps them in its own tool format.
TOOL_SPECS = [
    {
        "name": "read_file",
        "description": "Read lines from a file in the repository under review. Use it to see the code around a finding "
                       f"before deciding. Returns at most {MAX_FILE_LINES} numbered lines, "
                       "and the start of a very long one.",
        "schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Repository-relative path, e.g. src/app.py"},
                "start_line": {"type": "integer", "description": "First line to return (1-based)."},
                "end_line": {"type": "integer", "description": "Last line to return (inclusive)."},
            },
            "required": ["path", "start_line", "end_line"],
            "additionalProperties": False,
        },
    },
    {
        "name": "search_repo",
        "description": "Search tracked files with a regular expression (git grep). Use it to find where a value is "
                       f"defined, validated or sanitised. Returns at most {MAX_SEARCH_RESULTS} matching lines.",
        "schema": {
            "type": "object",
            "properties": {"pattern": {"type": "string", "description": "Extended regular expression."}},
            "required": ["pattern"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_changed_files",
        "description": "List the files changed in this pull request and the kind of each (app, kubernetes, ai-code, ...).",
        "schema": {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
    },
]


def _cut(line: str) -> str:
    return line if len(line) <= MAX_LINE else f"{line[:MAX_LINE]} ... [{len(line) - MAX_LINE} more characters]"


class RepoTools:
    def __init__(self, root: Path, changed: dict[str, set[str]]):
        self.root = root.resolve()
        self.changed = changed
        self._masked: dict[Path, list[str]] = {}

    # -- dispatch ---------------------------------------------------------------------
    def call(self, name: str, args: dict) -> tuple[str, bool]:
        """Run a tool by name. Returns (text, is_error); never raises."""
        try:
            if name == "read_file":
                return self.read_file(str(args["path"]), int(args.get("start_line", 1)), int(args.get("end_line", 0) or 0)), False
            if name == "search_repo":
                return self.search_repo(str(args["pattern"])), False
            if name == "list_changed_files":
                return json.dumps({p: sorted(k) for p, k in sorted(self.changed.items())}), False
            return f"Unknown tool: {name}", True
        except (KeyError, ValueError, TypeError, OverflowError) as exc:
            return f"Invalid arguments for {name}: {exc}", True
        except subprocess.TimeoutExpired:
            return "The search took too long; use a simpler pattern.", True
        except OSError as exc:  # a refusal (PermissionError), an unreadable file, a name too long
            return str(exc), True

    # -- tools ------------------------------------------------------------------------
    def _safe(self, rel: str) -> Path:
        candidate = (self.root / rel).resolve()
        if Path(rel).is_absolute() or (candidate != self.root and self.root not in candidate.parents):
            raise PermissionError(f"Refused: '{rel}' is outside the repository.")
        return candidate

    def read_file(self, rel: str, start: int, end: int) -> str:
        path = self._safe(rel)
        inside = path.relative_to(self.root)          # where the path leads: a link may give a credentials file another name
        if ".git" in (part.lower() for part in inside.parts):
            raise PermissionError(f"Refused: '{rel}' is git's own data (its config can hold the checkout token), not the code under review.")
        if is_secret_file(rel) or is_secret_file(inside.name):
            raise PermissionError(f"Refused: '{rel}' usually holds credentials, so it is never sent to the model.")
        if not path.is_file():
            return f"No such file: {rel}"
        if path.stat().st_size > MAX_BYTES:
            return f"{rel} is over {MAX_BYTES} bytes: too large to read here, and not part of the review."
        lines = self._lines(path)
        start = max(1, start)
        end = min(len(lines), end if end >= start else start + MAX_FILE_LINES - 1, start + MAX_FILE_LINES - 1)
        body = "\n".join(f"{n:>5}  {_cut(lines[n - 1])}" for n in range(start, end + 1))
        return f"{rel} (lines {start}-{end} of {len(lines)})\n{body}"

    def _lines(self, path: Path) -> list[str]:
        """A file's lines with credentials masked. The whole file is masked before any of it is cut out: lines from the
        middle of a private key, or the first half of a token, no longer look like one."""
        if path not in self._masked:
            self._masked[path] = redact(source_text(path.read_bytes())).splitlines()
        return self._masked[path]

    def search_repo(self, pattern: str) -> str:
        if not pattern or len(pattern) > MAX_PATTERN:
            return f"Pattern must be 1-{MAX_PATTERN} characters."
        # -z prints names as they are: git otherwise quotes one with a non-ASCII letter, and `"caf\303\251/.env"` or a name
        # with a colon in it did not look like a credentials file. The settings stop the user's git config adding to a line or
        # naming a file from the top of the repository, where --root may be a directory in it.
        proc = subprocess.run(["git", "-C", str(self.root), "-c", "color.grep=false", "-c", "grep.column=false",
                               "-c", "grep.fullName=false", "grep", "-z", "-n", "-I", "-E", "--max-count", "5", "-e", pattern], capture_output=True, timeout=30)
        if proc.returncode not in (0, 1):
            return f"Search failed: {proc.stderr.decode(errors='replace').strip()[:200]}"
        hits = []
        for hit in proc.stdout.decode(errors="replace").split("\n"):
            m = re.match(r"([^\0]+)\0(\d+)[\0:]", hit)
            if m and not is_secret_file(m.group(1)):
                hits.append((m.group(1), int(m.group(2))))
        shown = []
        for name, number in hits[:MAX_SEARCH_RESULTS]:
            path = self.root / name
            lines = self._lines(path) if path.stat().st_size <= MAX_BYTES else ["(the file is too large to show)"] * number
            shown.append(f"{name}:{number}:{lines[number - 1] if number <= len(lines) else ''}"[:300])
        more = f"\n... {len(hits) - len(shown)} more" if len(hits) > len(shown) else ""
        return "\n".join(shown) + more if shown else "No matches."
