#!/usr/bin/env python3
"""Dependency-free secret scanner used locally, in the pre-commit hook and in CI.

Modes:
  --staged   scan lines added to the git index (pre-commit hook)
  --all      scan every tracked file in the working tree
  --history  scan every line ever added in any commit

Exit code 1 when a finding exists. Add the marker ``secret-scan:allow`` to a line
that is a deliberate, harmless fixture.
"""
from __future__ import annotations

import argparse
import codecs
import fnmatch
import hashlib
import re
import subprocess
import sys
from dataclasses import dataclass

ALLOW_MARKER = "secret-scan:allow"

# Where a token starts and ends. Not at a \b: _ is a word character, and so is the last one of an escape before the token:
# \n, \r and \t in a notebook or a JSON log, \u003d there and %3D in a URL.
START = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=\\u[0-9A-Fa-f]{4})|(?<=%[0-9A-Fa-f]{2}))"
END = r"(?![A-Za-z0-9])"

RULES: list[tuple[str, re.Pattern[str]]] = [
    ("aws-access-key-id", re.compile(START + r"(AKIA|ASIA)[0-9A-Z]{16}" + END)),
    ("github-token", re.compile(START + r"gh[pousr]_[A-Za-z0-9]{36,}" + END)),
    ("github-fine-grained-token", re.compile(START + r"github_pat_[A-Za-z0-9_]{50,}" + END)),
    ("slack-token", re.compile(START + r"xox[abprs]-[A-Za-z0-9-]{10,}" + END)),
    ("google-api-key", re.compile(START + r"AIza[0-9A-Za-z_\-]{35}(?!\w)")),
    ("anthropic-api-key", re.compile(START + r"sk-ant-[A-Za-z0-9_\-]{20,}" + END)),
    ("openai-api-key", re.compile(START + r"sk-(?:proj-)?[A-Za-z0-9_\-]{32,}" + END)),
    ("stripe-live-key", re.compile(START + r"[sr]k_live_[A-Za-z0-9]{16,}" + END)),
    ("huggingface-token", re.compile(START + r"hf_[A-Za-z0-9]{30,}" + END)),
    ("private-key-block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY")),
    ("jwt", re.compile(START + r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}" + END)),
    (
        "hardcoded-credential",
        re.compile(
            # What comes before the word is not needed, and what follows it is bounded: each start would otherwise read
            # to the end of a long line without a space again.
            r"(?i)(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[a-z0-9_.-]{0,80}"
            # the name may be in quotes: "password": in JSON, config["password"] = in Python
            r"['\"]?\]?\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]"
        ),
    ),
]

PLACEHOLDER = re.compile(r"(?i)(example|changeme|placeholder|dummy|your[_-]|<[^>]+>|\$\{|\$\(|x{4,}|\*{4,}|redacted)")

# Made-up values in tests and in the demo that were committed before quoted names were read, so --history reads them in
# every run and a marker cannot be added to them. Each is one exact line of one file, named by the line's SHA-256.
# A new sample does not belong here: build it by concatenation in the test, or mark its line.
ALLOWED_LINES = {
    ("examples/insecure-app/.mcp.json", "bc301aa98de3da42ed50cd45a84a6ffb3f0d976febdbc77e4f241c64f661d606"),
    ("tests/test_rules_core.py", "1c0f7d5ac51a816aa81619cf17843bdb441bc4c0a4d2d56554efb3ca6acef8bb"),
    ("tests/test_rules_core.py", "25c934584f246304c4543468ee6aa900c7f069be865c7d3105617156c64aa255"),
    ("tests/test_rules_core.py", "f00d0d001fc79e2a08e8d5ec71428e13566896543324fa8fa834f330ee365b89"),
    ("tests/test_rules_core.py", "f849113d63337c6d88c847b8e1f5eb240402107d0dfc6a9e230bd45a141efc53"),
    ("tests/test_rules_k8s_more.py", "fbf90570fcebf45872389ecafc219c482a9c249a50d391d93d3497802c2c2c57"),
    ("tests/test_rules_mcp_more.py", "338379f6ed1e3f40010ab58e4aa4b2e186db205b81dd7059abdff872ec635b04"),
    ("tests/test_rules_mcp_more.py", "9dc01eaea0547a5878742250a2bb39040541b99c28f28f0e9a0eb006e33d8ef4"),
}

FORBIDDEN_FILES = [
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "id_rsa*", "id_ed25519*",
    "*.tfstate", "*.tfstate.*", "kubeconfig", "*.kubeconfig", "credentials.json", ".npmrc", ".pypirc", ".netrc",
]
FORBIDDEN_ALLOW = {".env.example"}


@dataclass(frozen=True)
class Finding:
    rule: str
    where: str
    line: str

    def render(self) -> str:
        # Never echo the offending line: a CI log must not become a second leak.
        return f"  [{self.rule}] {self.where}"


def scan_line(line: str) -> list[str]:
    if ALLOW_MARKER in line:
        return []
    hits = []
    for name, pattern in RULES:
        # A placeholder can come before a real value on one line.
        if any(name != "hardcoded-credential" or not PLACEHOLDER.search(m.group(1)) for m in pattern.finditer(line)):
            hits.append(name)
    return hits


def allowed_line(path: str, line: str) -> bool:
    return (path, hashlib.sha256(line.rstrip("\r\n").encode()).hexdigest()) in ALLOWED_LINES


def forbidden_name(path: str) -> bool:
    base = path.rsplit("/", 1)[-1]
    if base in FORBIDDEN_ALLOW:
        return False
    return any(fnmatch.fnmatch(base, pat) for pat in FORBIDDEN_FILES)


# Over the user's own settings, which can leave out all of the first commit, and every file that is not below the current
# directory.
SETTINGS = ("-c", "log.showRoot=true", "-c", "diff.relative=false")


def git(*args: str) -> str:
    # Decoded here: text=True would make a line break of a lone carriage return inside a line.
    return subprocess.run(["git", *SETTINGS, *args], check=True, capture_output=True).stdout.decode("utf-8", errors="replace")


def names(*args: str) -> list[str]:
    """The paths a git command lists, as they are: -z keeps git from quoting a name with a non-ASCII letter
    ("caf\\303\\251.pem") and keeps a name with a space in one piece."""
    return [name for name in git(*args, "-z").split("\0") if name]


def _name(header: str) -> str:
    """The path in a `+++ b/path` line. git quotes one with a quote, a backslash or a non-ASCII letter in it, and ends one
    with a space in it with a tab."""
    if header.startswith('"'):
        header = codecs.escape_decode(header[1:header.rindex('"')].encode())[0].decode("utf-8", errors="replace")
    return header.rstrip("\t").removeprefix("b/")


def added_lines(diff: str) -> list[tuple[str, str]]:
    current, header, out = "?", True, []
    for raw in diff.split("\n"):                 # not splitlines(), which also breaks at a form feed or U+2028
        if raw.startswith("diff "):
            header = True
        elif raw.startswith("@@"):               # from here to the next file, +++ is an added line that starts with ++
            header = False
        elif header and raw.startswith("+++ "):
            current = _name(raw[4:])
        elif not header and raw.startswith("+"):
            out.append((current, raw[1:]))
    return out


def scan_added(diff: str, label: str = "") -> list[Finding]:
    findings = []
    for path, line in added_lines(diff):
        for rule in scan_line(line):
            if not allowed_line(path, line):
                findings.append(Finding(rule, f"{label}{path}", line))
    return findings


# The added lines as they are in the files: not what an external diff tool (diff.external) or a textconv filter prints,
# and not "Binary files differ" for a path that .gitattributes marks -diff or binary. Names start with a/ and b/ whatever
# diff.noprefix and diff.mnemonicPrefix say.
AS_TEXT = ("-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text", "--src-prefix=a/", "--dst-prefix=b/")


def run_staged() -> list[Finding]:
    findings = [Finding("forbidden-file", p, p) for p in names("diff", "--cached", "--name-only", "--diff-filter=ACMR") if forbidden_name(p)]
    return findings + scan_added(git("diff", "--cached", *AS_TEXT))


def run_all() -> list[Finding]:
    findings = []
    for path in names("ls-files"):
        if forbidden_name(path):
            findings.append(Finding("forbidden-file", path, path))
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                for number, line in enumerate(handle, 1):
                    findings += [Finding(r, f"{path}:{number}", line) for r in scan_line(line) if not allowed_line(path, line)]
        except (IsADirectoryError, FileNotFoundError):
            continue
    return findings


def run_history() -> list[Finding]:
    findings = []
    for commit in git("rev-list", "--all").split():
        short = commit[:8]
        for path in names("show", "--name-only", "--format=", commit):
            if forbidden_name(path):
                findings.append(Finding("forbidden-file", f"{short}:{path}", path))
        findings += scan_added(git("show", *AS_TEXT, "--format=", commit), f"{short}:")
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--all", action="store_true")
    mode.add_argument("--history", action="store_true")
    args = parser.parse_args(argv)
    findings = run_staged() if args.staged else run_all() if args.all else run_history()
    if findings:
        print(f"Secret scan FAILED: {len(findings)} finding(s)", file=sys.stderr)
        for finding in findings:
            print(finding.render(), file=sys.stderr)
        return 1
    print("Secret scan passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
