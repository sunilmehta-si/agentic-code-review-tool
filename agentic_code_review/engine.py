"""The deterministic review pipeline: changed lines -> rules + scanners -> one de-duplicated list.

The AI layer (added separately) takes this list as its starting point. Keeping the
deterministic part first means every finding is reproducible and placed on an exact line.
"""
from __future__ import annotations

import fnmatch
import os
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import diff
from .classify import LOCKFILES
from .classify import kinds as classify
from .models import ChangedFile, Finding, Severity, fingerprint
from .rules import base as rules_base
from .scanners import available_scanners

DEFAULT_EXCLUDES = ("node_modules/*", "vendor/*", "third_party/*", "dist/*", "build/*", ".venv/*", "venv/*", "*.min.js", "*.lock",
                    "*.png", "*.jpg", "*.gif", "*.pdf", "*.zip", "*.svg")
MAX_BYTES = 1_000_000
# A line this long is a minified or generated bundle, not code anyone reads: swagger-ui's one-line bundle matched two
# rules in KubeRay. Real source and data files, including a base64 private key, stay far below it.
MAX_LINE_CHARS = 20_000


@dataclass
class ReviewResult:
    findings: list[Finding]
    files: dict[str, ChangedFile]
    file_kinds: dict[str, set[str]]
    scanners_run: list[str] = field(default_factory=list)
    scanners_missing: list[str] = field(default_factory=list)
    scanners_failed: dict[str, str] = field(default_factory=dict)   # name -> reason
    ai_provider: str = ""
    ai_summary: str = ""
    ai_error: str = ""
    ai_usage: dict = field(default_factory=dict)
    baselined: int = 0
    occurrences: dict[str, int] = field(default_factory=dict)   # fingerprint -> lines of the whole file it was found on
    merged: list[Finding] = field(default_factory=list)   # reported by another tool too, and named in that finding's detail
    skipped: list[str] = field(default_factory=list)   # binary, oversized or unreadable files
    below_floor: int = 0                                # findings dropped by --min-severity
    ai_unverified: int = 0                              # findings over --ai-max-findings, not sent to the model
    timings: dict[str, float] = field(default_factory=dict)   # seconds: "rules", "scanner:<name>"
    file_lines: dict[str, list[str]] = field(default_factory=dict)   # the text that was reviewed, for the AI layer
    full: bool = False   # every line of every file was reviewed (--all), not a change
    prefix: str = ""   # where --root is in the repository ("services/api/"): findings' paths start at --root, GitHub's do not

    def counts(self) -> dict[str, int]:
        out = {s.label(): 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            out[f.severity.label()] += 1
        return out

    def blocking(self, threshold: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity >= threshold and f.ai_verdict != "false_positive"]


def _timed(fn, *args):
    start = time.perf_counter()
    return fn(*args), time.perf_counter() - start


def _covers(pattern: str, rule_id: str) -> bool:
    """Whether a rule id or glob from .acr.yml names the rule, in any case, as `acr:ignore[...]` and `acr explain` read it."""
    return fnmatch.fnmatchcase(rule_id.upper(), pattern.strip().upper())


def _override(rule_id: str, overrides: dict[str, Severity]) -> Severity | None:
    """Exact rule id first, then the most specific matching glob (longest pattern), e.g. 'hadolint:*'."""
    for pat in sorted(overrides, key=lambda pat: (pat.upper() == rule_id.upper(), len(pat)), reverse=True):
        if _covers(pat, rule_id):
            return overrides[pat]
    return None


def _is_lock(path: str) -> bool:
    return path.rsplit("/", 1)[-1].lower() in LOCKFILES


def apply_policy(findings: list[Finding], disable: tuple[str, ...], overrides: dict[str, Severity]) -> list[Finding]:
    """Repository policy: drop disabled rules (ids or globs) and apply per-rule severity overrides."""
    findings = [f for f in findings if not any(_covers(pat, f.rule_id) for pat in disable)]
    for f in findings:
        level = _override(f.rule_id, overrides)
        if level is not None:
            f.severity = level
    return findings


def order(f: Finding) -> tuple:
    """Sort key of every report: most severe first."""
    return (-f.severity, f.path, f.line, f.rule_id)


def _excluded(path: str, extra: tuple[str, ...]) -> bool:
    # The dependency rules and trivy read uv.lock and the other formats in LOCKFILES; the rest (Cargo.lock) stay out.
    defaults = tuple(p for p in DEFAULT_EXCLUDES if p != "*.lock") if _is_lock(path) else DEFAULT_EXCLUDES
    return any(fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(path, f"*/{pat}") for pat in defaults + extra)


def _read(root: Path, path: str) -> str | None:
    p = root / path
    try:
        if p.is_symlink():                       # as git shows it: a file of one line, the path it leads to
            return os.readlink(p)
        if not p.is_file() or p.stat().st_size > MAX_BYTES:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None  # binary
    return _unless_minified(diff.source_text(data))


def _unless_minified(text: str | None) -> str | None:
    return None if text is not None and any(len(line) > MAX_LINE_CHARS for line in text.splitlines()) else text


def _suppressed(file_lines: dict[str, list[str]], f: Finding) -> bool:
    return rules_base.suppressed(file_lines.get(f.path) or [], f)


def _run_custom(custom_rules, path: str, lines: list[str]) -> list[Finding]:
    """Team-defined line patterns from .acr.yml (config.CustomRule), reported like built-in rules."""
    out: list[Finding] = []
    name = path.rsplit("/", 1)[-1]
    for cr in custom_rules:
        if cr.files and not any(fnmatch.fnmatch(path, g) or fnmatch.fnmatch(name, g) for g in cr.files):
            continue
        for i, line in enumerate(lines, start=1):
            if cr.pattern.search(line):
                f = Finding(rule_id=cr.rule_id, title=cr.title, severity=cr.severity, path=path, line=i, tool="acr",
                            category=cr.category, fix=cr.fix, references=list(cr.references))
                if not rules_base.suppressed(lines, f):         # notes a marker whose date has passed
                    out.append(f)
    return out


def dedupe(findings: list[Finding], merged: list[Finding] | None = None) -> list[Finding]:
    """Merge the same issue reported by *different* tools on the same line; keep the most severe and credit the others.

    Two different rules from the same tool are different issues and are both kept. Those left out are added to `merged`.
    """
    out: list[Finding] = []
    seen_exact: set[tuple] = set()
    for f in sorted(findings, key=lambda f: -f.severity):
        exact = (f.tool, f.rule_id, f.path, f.line)
        if exact in seen_exact:
            continue
        seen_exact.add(exact)
        twin = next((g for g in out if g.path == f.path and g.line == f.line and g.category == f.category and g.tool != f.tool), None)
        if twin is not None:
            credit = f"Also reported by {f.tool} ({f.rule_id})."
            if credit not in twin.detail:            # each rule: trivy names several CVEs on the one line of a package
                twin.detail = f"{twin.detail} {credit}".strip()
            if merged is not None:
                merged.append(f)
            continue
        out.append(f)
    return sorted(out, key=order)


def review(root: Path, base: str | None = None, head: str | None = None, full: bool = False,
           use_scanners: bool = True, only_scanners: set[str] | None = None, excludes: tuple[str, ...] = (),
           disable: tuple[str, ...] = (), severity_overrides: dict[str, Severity] | None = None,
           staged: bool = False, includes: tuple[str, ...] = (), custom_rules: tuple = (),
           diff_text: str | None = None) -> ReviewResult:
    root = root.resolve()
    if diff_text is not None:  # a patch from any source (another VCS, a CI artifact, stdin)
        files = diff.parse_unified_diff(diff_text)
    else:
        files = diff.all_files(root) if full else diff.changed_files(root, base, head, staged=staged)
    files = {p: cf for p, cf in files.items() if not _excluded(p, excludes)}
    if includes:  # e.g. one service in a monorepo; '*' also matches '/', so 'services/api/*' covers subfolders
        files = {p: cf for p, cf in files.items() if any(fnmatch.fnmatch(p, pat) for pat in includes)}

    findings: list[Finding] = []
    file_kinds: dict[str, set[str]] = {}
    file_lines: dict[str, list[str]] = {}
    skipped: list[str] = []
    timings: dict[str, float] = {}
    started = time.perf_counter()
    # A range's line numbers are those of its last commit, which need not be what is on disk.
    commit = (head or "HEAD") if base and not (staged or full or diff_text is not None) else None
    elsewhere = diff.differing(root, commit) & files.keys() if commit else set()
    if elsewhere:
        print(f"acr: {len(elsewhere)} changed file(s) are not on disk as they are in {commit}. The rules read {commit}; "
              "scanners and the AI reviewer's tools read the disk.", file=sys.stderr)
    if staged and use_scanners and available_scanners(only_scanners) and (edited := diff.differing(root) & files.keys()):
        print(f"acr: {len(edited)} staged file(s) have edits that are not staged. The rules read what is staged; scanners read "
              "the disk, so their findings can be about the unstaged edits or on another line.", file=sys.stderr)
    for path in sorted(files):
        # In staged mode rules read what will be committed, not unstaged edits in the working tree.
        if staged or path in elsewhere:
            text = _unless_minified(diff.staged_text(root, path, MAX_BYTES, commit or ""))
        else:
            text = _read(root, path)
        if text is None:
            skipped.append(path)
            continue
        k = classify(path, text)
        file_kinds[path] = k
        file_lines[path] = text.splitlines()
        found = rules_base.run_rules(path, text, k)
        if _is_lock(path):  # names there are packages: what follows `tokenizers =` is a version range, not a token
            found = [f for f in found if f.rule_id != "ACR-SEC-002"]
        findings.extend(found)
        findings.extend(_run_custom(custom_rules, path, file_lines[path]))

    timings["rules"] = time.perf_counter() - started
    ran, missing, failed = [], [], {}
    if use_scanners:
        wanted = only_scanners
        from .scanners.tools import ALL_SCANNERS, TIMEOUT, ScannerError, env_count
        installed = {s.name for s in available_scanners(wanted)}
        missing = [s.name for s in ALL_SCANNERS if (wanted is None or s.name in wanted) and s.name not in installed]
        all_kinds = set().union(*file_kinds.values()) if file_kinds else set()
        jobs = []
        for scanner in available_scanners(wanted):
            targets = [p for p, k in file_kinds.items() if "*" in scanner.kinds or scanner.kinds & k]
            if targets and ("*" in scanner.kinds or scanner.kinds & all_kinds):
                jobs.append((scanner, targets))
        # Scanners are separate processes, so threads run them concurrently; results keep a stable order.
        workers = max(1, min(len(jobs), env_count("ACR_SCANNER_WORKERS", 4)))
        env_count("ACR_SCANNER_TIMEOUT", TIMEOUT)  # a mistake in it stops the run here, not every scanner in turn
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [(scanner, pool.submit(_timed, scanner.run, root, targets)) for scanner, targets in jobs]
            for scanner, fut in futures:
                try:
                    found, timings[f"scanner:{scanner.name}"] = fut.result()
                except ScannerError as exc:
                    failed[scanner.name] = str(exc)
                    continue
                except Exception as exc:  # a field missing or of another type, in a version the adapter does not know
                    failed[scanner.name] = f"unexpected output ({type(exc).__name__}: {exc})"[:200]
                    continue
                # Built-in rules already honour `acr:ignore`; scanner findings get the same treatment here.
                findings.extend(f for f in found if not _suppressed(file_lines, f))
                ran.append(scanner.name)

    findings = apply_policy(findings, disable, severity_overrides or {})

    # A rule that crashed says nothing about a line, so it is placed on one that is kept: at line 1 the note was dropped
    # from every review whose change starts further down, and the check was missing without a word.
    for f in findings:
        if f.rule_id == "ACR-INTERNAL" and f.path in files:
            f.line = min(files[f.path].added_lines, default=1)

    findings = [f for f in findings if f.path in files]
    for f in findings:
        lines = file_lines.get(f.path) or []
        f.fingerprint = fingerprint(f.rule_id, f.path, lines[f.line - 1] if 0 < f.line <= len(lines) else "")
    # Counted before the change is considered: whether a line is one copy more than the baseline lists shows only here.
    occurrences = Counter(fp for fp, _ in {(f.fingerprint, f.line) for f in findings})

    # Keep only findings on lines this change touches (every line counts in full mode).
    kept = [f for f in findings if files[f.path].touches(f.line, f.end_line)]
    merged: list[Finding] = []
    return ReviewResult(findings=dedupe(kept, merged), merged=merged, files=files, file_kinds=file_kinds, scanners_run=ran, scanners_missing=missing, scanners_failed=failed, timings=timings,
                        skipped=skipped, file_lines=file_lines, full=full and diff_text is None, prefix=diff.prefix(root), occurrences=dict(occurrences))
