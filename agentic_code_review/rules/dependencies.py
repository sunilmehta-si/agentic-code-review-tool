"""Rules for lock files and pip pins: what the exact versions a project installs say about its supply chain.

Each lock format is read with a small line scanner rather than a parser, so a finding points at the line that
pins the version, and a malformed or half-merged lock still gets checked.
"""
from __future__ import annotations

import fnmatch
import re
from typing import Iterable, Iterator

import yaml

from ..models import Finding, Severity
from .base import ignored, line_matches, make, rule
from .secrets import public_url

LOCK = {"lockfile"}
DEPENDABOT = {"dependabot"}
# Days a release must have been out before Dependabot proposes it. A compromised release is usually found and
# withdrawn within days; anything shorter than this proposes it while it is still the newest thing on the registry.
MIN_COOLDOWN_DAYS = 7
UPDATE_ITEM = re.compile(r"^\s*-\s*package-ecosystem\s*:")
SEMVER_DAYS = ("semver-major-days", "semver-minor-days", "semver-patch-days")
DEPENDABOT_OPTIONS = "https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference"

TOML_NAME = re.compile(r'^name\s*=\s*"([^"]+)"\s*$')
TOML_VERSION = re.compile(r'^version\s*=\s*"([^"]+)"\s*$')
PIPFILE_ENTRY = re.compile(r'^\s*"([A-Za-z0-9_.-]+)"\s*:\s*\{')
PIPFILE_VERSION = re.compile(r'^\s*"version"\s*:\s*"==([^"]+)"')
PIP_PIN = re.compile(r"^\s*([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*==\s*([^\s;#\\]+)")


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pinned_versions(path: str, lines: list[str]) -> Iterator[tuple[str, str, int]]:
    """(package, version, line) for every exact pin in a uv/Poetry/PDM lock, a Pipfile.lock or a pip file."""
    name = path.rsplit("/", 1)[-1].lower()
    if name.endswith(".lock") and name != "pipfile.lock":            # uv.lock, poetry.lock, pdm.lock: TOML tables
        current = None
        for i, text in enumerate(lines, start=1):
            stripped = text.strip()
            if stripped.startswith("[["):
                current = None
            elif m := TOML_NAME.match(stripped):
                current = m.group(1)
            elif current and (m := TOML_VERSION.match(stripped)):
                yield _canonical(current), m.group(1), i
                current = None
    elif name == "pipfile.lock":
        current = None
        for i, text in enumerate(lines, start=1):
            if m := PIPFILE_ENTRY.match(text):
                current = m.group(1)
            elif current and (m := PIPFILE_VERSION.match(text)):
                yield _canonical(current), m.group(1), i
                current = None
    elif name.endswith((".txt", ".in")):
        for i, text in enumerate(lines, start=1):
            if m := PIP_PIN.match(text):
                yield _canonical(m.group(1)), m.group(3), i


def _calendar(version: str) -> tuple[int, ...] | None:
    parts = version.split(".")
    return tuple(int(p) for p in parts) if all(p.isdigit() for p in parts) else None


# 2026.10.18 dropped every emSign root and 2026.10.19 restored all but "emSign ECC Root CA - G3", the one whose
# intermediates' keys were compromised (GHSA-6q48-6c7w-9gw2); the bundles were compared to confirm it.
CERTIFI_FIXED = (2026, 10, 18)


@rule("ACR-DEP-001", "certifi pinned before 2026.10.18, which still trusts the compromised emSign ECC root",
      Severity.HIGH, "dependency", LOCK,
      fix="Upgrade certifi to 2026.10.19 or later (`uv lock --upgrade-package certifi`, `poetry update certifi`, or "
          "bump the pin), using the same uv or Poetry version your CI checks the lock with.",
      references=("https://github.com/advisories/GHSA-6q48-6c7w-9gw2", "https://github.com/certifi/python-certifi"))
def certifi_with_compromised_roots(path: str, text: str, lines: list[str]) -> Iterable[Finding]:
    info = certifi_with_compromised_roots.info
    for package, version, line in pinned_versions(path, lines):
        when = _calendar(version)
        if package == "certifi" and when and when < CERTIFI_FIXED and not ignored(lines[line - 1], info.rule_id):
            yield make(info, path, line, f"certifi {version}: any TLS connection that trusts this bundle also trusts "
                                         "certificates issued under emSign ECC Root CA - G3.")


# A package URL or index over plain http, except on this machine (a local mirror or a test server).
INSECURE_SOURCE = re.compile(
    r"""(registry\s*=\s*"|url\s*=\s*"|"resolved"\s*:\s*"|--(?:extra-)?index-url[=\s]+|(?:^|\s)-i\s+|--find-links[=\s]+|-f\s+)"""
    r"""(http://[^\s"']+)""")
# A requirement that is itself a URL: pkg @ http://host/pkg.whl, the URL alone, -e git+http://host/repo.
INSECURE_REQUIREMENT = re.compile(r"""^(\s*(?:(?:-e|--editable)[=\s]+|[\w.\[\], -]+@\s*)?["']?(?:(?:git|hg|svn|bzr)\+)?)(http://[^\s"']+)""")
THIS_MACHINE = {"localhost", "127.0.0.1", "[::1]"}


def _host(url: str) -> str:
    """The host a URL connects to: what follows user:password@, so http://localhost:80@pypi.example is not local and
    http://ci:secret@localhost:3141 is."""
    return re.match(r"\w+://(?:[^/?#]*@)?(\[[^\]]*\]|[^:/?#]*)", url).group(1).lower()


# pip reads several options on one line; what follows a space and a # is a comment.
COMMENT = re.compile(r"(^|\s)#.*$")
TRUSTED_HOST = re.compile(r"(?<!\S)--trusted-host[=\s]+(\S+)")


@rule("ACR-DEP-002", "Packages fetched over plain HTTP or from a host exempted from TLS checks",
      Severity.HIGH, "dependency", LOCK,
      fix="Serve the index over HTTPS and drop `--trusted-host`; a mirror behind a private CA can use "
          "`--cert` or `UV_NATIVE_TLS` instead of turning verification off.",
      references=("https://pip.pypa.io/en/stable/topics/https-certificates/",))
def insecure_package_source(path: str, text: str, lines: list[str]) -> Iterable[Finding]:
    info = insecure_package_source.info
    pip = path.lower().endswith((".txt", ".in"))
    if path.rsplit("/", 1)[-1].lower() == "pipfile.lock":
        yield from _insecure_pipfile_sources(info, path, lines)
        return
    for i, line in enumerate(lines, start=1):
        if line.lstrip().startswith("#") or ignored(line, info.rule_id):
            continue
        urls = [*INSECURE_SOURCE.finditer(line), *(INSECURE_REQUIREMENT.finditer(line) if pip else ())]
        if url := next((m.group(2) for m in urls if _host(m.group(2)) not in THIS_MACHINE), None):
            yield make(info, path, i, f"{public_url(url)}: anyone on the network path can serve a different package.")
        elif host := next((h for h in TRUSTED_HOST.findall(COMMENT.sub("", line)) if _host(f"https://{h}") not in THIS_MACHINE), None):
            yield make(info, path, i, f"--trusted-host {host} accepts any certificate, or none, from that host.")


PIPFILE_URL = re.compile(r'^\s*"(?:url|file)"\s*:\s*"([^"]+)"')


def _insecure_pipfile_sources(info, path: str, lines: list[str]) -> Iterable[Finding]:
    """A Pipfile.lock names its indexes under _meta.sources, as "url" and "verify_ssl", and a package from a URL as "file"."""
    url = ""
    for i, line in enumerate(lines, start=1):
        if m := PIPFILE_URL.match(line):
            url = m.group(1)
            if url.startswith("http://") and _host(url) not in THIS_MACHINE:
                yield make(info, path, i, f"{public_url(url)}: anyone on the network path can serve a different package.")
        elif re.match(r'\s*"verify_ssl"\s*:\s*false\b', line) and url.startswith("https://") and _host(url) not in THIS_MACHINE:
            yield make(info, path, i, f"verify_ssl is off for {public_url(url)}, so any certificate is accepted from that host.")


EXTRA_INDEX = re.compile(r"(?<!\S)--extra-index-url[=\s]+(\S+)")


@rule("ACR-DEP-003", "Extra package index next to PyPI, open to dependency confusion",
      Severity.MEDIUM, "dependency", LOCK,
      fix="Serve internal packages through one index that proxies PyPI (`--index-url` only), or use uv's index "
          "pinning (`[tool.uv.sources]` with `explicit = true`) so each internal package comes from one index only.",
      references=("https://docs.astral.sh/uv/configuration/indexes/",
                  "https://pip.pypa.io/en/stable/cli/pip_install/#finding-packages"))
def extra_index_confusion(path: str, text: str, lines: list[str]) -> Iterable[Finding]:
    """pip treats every index as equal and installs the highest version it finds, so a public package that takes an
    internal package's name and a higher version number wins; pinning the version does not help if the attacker
    publishes the same one."""
    info = extra_index_confusion.info
    if not path.lower().endswith((".txt", ".in")):
        return
    for i, line in enumerate(lines, start=1):
        if (m := EXTRA_INDEX.search(COMMENT.sub("", line))) and not ignored(line, info.rule_id):
            yield make(info, path, i, f"{public_url(m.group(1))} is searched alongside the default index for every package.")


NPM_RESOLVED = re.compile(r'^\s*"resolved"\s*:\s*"((?:git\+[a-z]+://|git://|github:|https://codeload\.github\.com/)[^"]+)"')
NPM_INTEGRITY = re.compile(r'^\s*"integrity"\s*:\s*"sha(256|384|512)-')


def _npm_entry(lines: list[str], line: int) -> list[str]:
    """The lines of the package around `line`: up and down to its own braces, since the next package's integrity is a few
    lines away, and no further than any package goes. An older lock nests a package's own dependencies in it, after the package's fields."""
    first, last = max(0, line - 500), min(len(lines), line + 500)
    start = next((i for i in range(line - 1, first, -1) if lines[i].rstrip().endswith("{")), first)
    end = next((i for i in range(line, last) if lines[i].lstrip().startswith("}") or lines[i].rstrip().endswith("{")), last)
    return lines[start:end]


@rule("ACR-DEP-004", "npm lock installs a package from git with no integrity hash", Severity.LOW, "dependency", LOCK,
      fix="Depend on a published registry version, whose tarball the lock pins by hash; if the git source is needed, "
          "vendor it or publish it to your own registry.",
      references=("https://docs.npmjs.com/cli/configuring-npm/package-lock-json",))
def npm_git_without_integrity(path: str, text: str, lines: list[str]) -> Iterable[Finding]:
    """npm checks a registry tarball against the lock's integrity hash; a git dependency has none, so the code that
    installs is whatever the remote serves for that commit, unverified."""
    info = npm_git_without_integrity.info
    if not path.lower().endswith(("package-lock.json", "npm-shrinkwrap.json")):
        return
    for i, line in enumerate(lines, start=1):
        if not (m := NPM_RESOLVED.match(line)) or ignored(line, info.rule_id):
            continue
        if not any(NPM_INTEGRITY.match(other) for other in _npm_entry(lines, i)):
            yield make(info, path, i, f"{public_url(m.group(1))[:120]} is installed without a hash to check it against.")


# The ref follows the last @ of the path; one before the first / belongs to the host (git@github.com, TOKEN@github.com).
MOVING_GIT_REQUIREMENT = re.compile(
    r"^\s*(?:-e\s+|--editable[=\s]+|[\w.\[\],-]+\s*@\s*)?[\"']?git\+(?:https?|ssh|git)://[^\s#/]+(?:/[^\s#@\"']*)?"
    r"(?:@(?P<ref>[^\s#\"']+))?(?:[\"'#]|\s|$)")


@rule("ACR-DEP-005", "pip requirement installed from a moving git ref", Severity.MEDIUM, "dependency",
      ["lockfile"],
      fix="Pin the commit: `pkg @ git+https://host/org/repo@<40-char sha>`. A branch, a tag or no ref at all installs "
          "whatever the repository holds on the day pip runs, including a force-pushed or compromised commit, and a "
          "lock file cannot record it.",
      references=("https://pip.pypa.io/en/stable/topics/vcs-support/",))
def moving_git_requirement(path: str, text: str, lines: list[str]) -> Iterable[Finding]:
    info = moving_git_requirement.info
    if not path.lower().endswith((".txt", ".in")):       # every pip file, requirements/dev.txt too; not a lock file
        return
    for i, line in enumerate(lines, start=1):
        m = MOVING_GIT_REQUIREMENT.match(line)
        if not m or ignored(line, info.rule_id):
            continue
        ref = m.group("ref") or ""
        if re.fullmatch(r"[0-9a-f]{40}", ref):
            continue
        yield make(info, path, i, f"ref '{ref}' moves" if ref else "no ref: the default branch's tip at install time")


def _days(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def cooldown_days(update: dict) -> int:
    """The shortest wait Dependabot applies to this update: 0 without a cooldown block. Without default-days Dependabot
    waits 3 days, and each semver-*-days sets the wait for that kind of bump alone, so the default only matters while
    one of the three is missing."""
    cooldown = update.get("cooldown")
    if not isinstance(cooldown, dict):
        return 0
    levels = [_days(cooldown.get(k)) for k in SEMVER_DAYS]
    waits = [w for w in levels if w is not None]
    if len(waits) < len(SEMVER_DAYS):
        default = _days(cooldown.get("default-days", 3))
        if default is not None:
            waits.append(default)
    return min(waits, default=0)


def _cooldown_only_for(update: dict) -> list[str]:
    """The packages the cooldown's include: list limits it to, or [] when it covers all that the update may propose: every
    package, or each one its own allow: list names."""
    include, allow = update["cooldown"].get("include"), update.get("allow")
    include = [str(p) for p in include] if isinstance(include, list) else []
    allow = [a.get("dependency-name") if isinstance(a, dict) else None for a in allow] if isinstance(allow, list) and allow else ["*"]
    covered = all(any(fnmatch.fnmatchcase(str(name or "*"), p) for p in include) for name in allow)
    return [] if covered or "*" in include else include


@rule("ACR-DEP-006", "Dependabot proposes a release the day it is published", Severity.LOW, "dependency", DEPENDABOT,
      fix=f"Add `cooldown:` with `default-days: {MIN_COOLDOWN_DAYS}` or more to the update. Security updates ignore the cooldown, so "
          "an urgent fix still arrives at once, while a release that is compromised and withdrawn within days is never proposed.",
      references=[DEPENDABOT_OPTIONS])
def dependabot_cooldown(path, text, lines):
    info = dependabot_cooldown.info
    try:
        config = yaml.safe_load(text)
    except yaml.YAMLError:
        return
    updates = config.get("updates") if isinstance(config, dict) else None
    if not isinstance(updates, list):
        return
    starts = [i for i, line in enumerate(lines, start=1) if UPDATE_ITEM.match(line)]
    fallback = next((i for i, line in enumerate(lines, start=1) if re.match(r"^updates\s*:", line)), 1)
    for n, update in enumerate(updates):
        # A limit of 0 turns version updates off and leaves the security updates, which wait for no cooldown.
        if not isinstance(update, dict) or _days(update.get("open-pull-requests-limit")) == 0:
            continue
        line = starts[n] if len(starts) == len(updates) else fallback
        days = cooldown_days(update)
        only = _cooldown_only_for(update) if days >= MIN_COOLDOWN_DAYS else []
        if (days >= MIN_COOLDOWN_DAYS and not only) or ignored(lines[line - 1], info.rule_id):
            continue
        what = "has no cooldown" if "cooldown" not in update else f"waits {days} day{'s' if days != 1 else ''}"
        if only:
            what = f"has a cooldown for {', '.join(only[:3])}{' and more' if len(only) > 3 else ''} only"
        yield make(info, path, line, f"The '{update.get('package-ecosystem', '?')}' update {what}; a release that is "
                                     f"less than {MIN_COOLDOWN_DAYS} days old can be proposed.")


@rule("ACR-DEP-007", "uv told to pick packages from any index (unsafe index strategy)", Severity.MEDIUM, "dependency",
      ["python-project", "dockerfile", "shell", "github-actions", "compose", "kubernetes"],
      fix="Drop the unsafe strategy and keep uv's default, first-index, which takes each package from the first index "
          "that has it. If an internal package must come from a private index, pin it there with [tool.uv.sources] and "
          "an explicit = true index.",
      references=["https://docs.astral.sh/uv/concepts/indexes/#searching-across-multiple-indexes"])
def unsafe_index_strategy(path: str, text: str, lines: list[str]) -> Iterable[Finding]:
    """unsafe-best-match (pip's behaviour) and unsafe-first-match search every index for every package, so a public
    package with an internal package's name can win; uv's documentation names the dependency-confusion risk. Set on
    the command line, in UV_INDEX_STRATEGY, or as index-strategy in pyproject.toml or uv.toml."""
    pat = re.compile(r"""(--index-strategy[\s=]+|UV_INDEX_STRATEGY['"]?\s*[:=]\s*|^\s*ENV\s+UV_INDEX_STRATEGY\s+|^\s*index-strategy\s*=\s*)['"]?"""
                     r"""unsafe-(best|first)-match\b""", re.M)
    # A container's env entry, whose name and value are keys of their own on one line or on two.
    name = re.compile(r"""\bname['"]?\s*:\s*['"]?UV_INDEX_STRATEGY\b""")
    value = re.compile(r"""\bvalue['"]?\s*:\s*['"]?unsafe-(best|first)-match\b""")
    for i, line in enumerate(lines, start=1):
        if line.lstrip().startswith("#"):
            continue
        if pat.search(line):
            yield make(unsafe_index_strategy.info, path, i)
        elif name.search(line):
            entry = [i]                                              # a line that starts with a dash opens the next entry
            if i < len(lines) and not lines[i].lstrip().startswith("-"):
                entry.append(i + 1)
            if i > 1 and not line.lstrip().startswith("-"):
                entry.append(i - 1)
            yield from (make(unsafe_index_strategy.info, path, n) for n in entry if value.search(lines[n - 1]))


@rule("ACR-DEP-008", "Dependabot allowed to run code from the manifests it updates", Severity.MEDIUM, "dependency",
      DEPENDABOT,
      fix="Remove `insecure-external-code-execution: allow`. If the update fails without it, vendor or pin what setup.py "
          "or the Gemfile runs, or update that ecosystem by hand. GitHub's reference warns that the option lets a "
          "compromised package steal the credentials of the registries the update uses.",
      references=[DEPENDABOT_OPTIONS + "#insecure-external-code-execution"])
def dependabot_code_execution(path, text, lines):
    """Supported for bundler, mix and pip: Dependabot runs setup.py, a Gemfile or mix.exs while it updates, with that
    update's registry credentials in reach."""
    pat = re.compile(r"""^\s*insecure-external-code-execution\s*:\s*['"]?allow\b""")
    yield from line_matches(dependabot_code_execution.info, path, lines, pat)
