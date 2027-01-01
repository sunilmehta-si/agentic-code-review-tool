"""Baseline: accept today's findings so only new problems fail pull requests.

A fingerprint is the rule, the file and the normalised text of the flagged line (not its number),
so a known finding stays suppressed when code above it moves, and reappears if the line changes.
Lines with the same text in one file share a fingerprint, so an entry also counts them: one copy more is a new finding.
An entry without a count comes from a version that did not write one, and covers every copy as it did then.
"""
from __future__ import annotations

import json
from pathlib import Path

from .engine import ReviewResult, dedupe
from .models import Finding
from .models import fingerprint as _fingerprint

DEFAULT_PATH = ".acr-baseline.json"


def _line(root: Path, path: str, line: int) -> str:
    try:
        lines = (root / path).read_text(errors="replace").splitlines()
    except OSError:
        return ""
    return lines[line - 1] if 0 < line <= len(lines) else ""


def fingerprint(root: Path, f: Finding) -> str:
    return f.fingerprint or _fingerprint(f.rule_id, f.path, _line(root, f.path, f.line))


def _found(result: ReviewResult) -> list[Finding]:
    """Every finding of the review, those merged into another tool's included: a run without that tool, such as the
    pre-commit hook, reports them by themselves."""
    return [*result.findings, *result.merged]


def write(root: Path, result: ReviewResult, path: str = DEFAULT_PATH) -> int:
    entries = sorted({(fingerprint(root, f), f.rule_id, f.path) for f in _found(result)})
    copies = result.occurrences
    doc = {"version": 1, "note": "Findings accepted as existing debt. Regenerate with `acr baseline`.",
           "findings": [{"fingerprint": fp, "rule": rule, "path": p, "count": copies.get(fp, 1)} for fp, rule, p in entries]}
    (root / path).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return len(entries)


def _read(root: Path, path: str) -> tuple[list, str]:
    """What stands under "findings" in the file, of whatever type each item is, and what is wrong with the file, if
    anything is. A missing file is an empty baseline."""
    p = root / path
    if not p.is_file():
        return [], ""
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as exc:                              # text that is not UTF-8, too
        return [], f"not JSON ({exc})"
    except RecursionError:
        return [], "nested too deeply"
    found = doc.get("findings", []) if isinstance(doc, dict) else None
    return (found, "") if isinstance(found, list) else ([], 'no list of "findings" in it')


def _listed(root: Path, path: str) -> list:
    return _read(root, path)[0]


def problem(root: Path, path: str = DEFAULT_PATH) -> str:
    """Why the file cannot be read as a baseline, or "". Such a file suppresses nothing."""
    return _read(root, path)[1]


def _usable(entry: object) -> bool:
    if not isinstance(entry, dict) or not isinstance(entry.get("fingerprint"), str):
        return False
    return "count" not in entry or type(entry["count"]) is int and entry["count"] > 0


def entries(root: Path, path: str = DEFAULT_PATH) -> list[dict]:
    """The baseline's entries as written (fingerprint, rule, path, count); [] if missing or unreadable."""
    return [e for e in _listed(root, path) if _usable(e)]


def unusable(root: Path, path: str = DEFAULT_PATH) -> list[int]:
    """The places, from 1, of entries that cannot be read (a merge or an edit by hand went wrong). They are skipped."""
    return [i for i, e in enumerate(_listed(root, path), start=1) if not _usable(e)]


def _unmatched(root: Path, result: ReviewResult, path: str) -> tuple[list[dict], list[dict]]:
    """Entries no finding matches: those that are stale, and those of a scanner that did not run here (not installed,
    failed, --no-scanners), about which this run can say nothing while their file is still there."""
    current = {fingerprint(root, f) for f in _found(result)}
    gone, unknown = [], []
    for e in entries(root, path):
        if e["fingerprint"] in current:
            continue
        tool, scanner_rule, _ = str(e.get("rule", "")).partition(":")
        (unknown if scanner_rule and tool not in result.scanners_run and e.get("path") in result.files else gone).append(e)
    return gone, unknown


def stale(root: Path, result: ReviewResult, path: str = DEFAULT_PATH) -> list[dict]:
    """Baseline entries that no longer match any finding: the problem was fixed or the line changed."""
    return _unmatched(root, result, path)[0]


def lowered(root: Path, result: ReviewResult, path: str = DEFAULT_PATH) -> list[dict]:
    """Entries that count more copies of their line than are left, each with the number `left`. One without a count
    stands for any number."""
    current = {fingerprint(root, f) for f in _found(result)}
    return [{**e, "left": left} for e in entries(root, path)
            if e["fingerprint"] in current and (left := result.occurrences.get(e["fingerprint"], 0)) < e.get("count", 0)]


def unchecked(root: Path, result: ReviewResult, path: str = DEFAULT_PATH) -> list[dict]:
    """Entries of a scanner that did not run, so neither confirmed nor stale."""
    return _unmatched(root, result, path)[1]


def prune(root: Path, result: ReviewResult, path: str = DEFAULT_PATH) -> tuple[int, int, int]:
    """Drop stale entries, lower the count of those with fewer copies left and keep the rest exactly; never adds new
    findings. Returns (removed, lowered, kept)."""
    gone = {e["fingerprint"] for e in stale(root, result, path)}
    fewer = {e["fingerprint"]: e["left"] for e in lowered(root, result, path)}
    keep = [{**e, "count": min(e["count"], fewer[e["fingerprint"]])} if e["fingerprint"] in fewer and "count" in e else e
            for e in entries(root, path) if e["fingerprint"] not in gone]
    p = root / path
    doc = json.loads(p.read_text()) if p.is_file() else {"version": 1}
    doc["findings"] = keep
    p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return len(gone), len(fewer), len(keep)


def load(root: Path, path: str = DEFAULT_PATH) -> dict[str, int | None]:
    """The accepted fingerprints, each with the number of lines it stands for (None: as many as there are)."""
    known: dict[str, int | None] = {}
    for e in entries(root, path):                          # the same entry twice, from a merge, is still one
        fp, count = e["fingerprint"], e.get("count")
        known[fp] = None if count is None or known.get(fp, 0) is None else max(count, known.get(fp, 0))
    return known


def apply(root: Path, result: ReviewResult, known: dict[str, int | None]) -> int:
    """Remove baselined findings from the result; return how many were suppressed. When the file has more copies of a
    line than the baseline lists, that many are reported, from the end of the file: which copy is the older one cannot be
    told from the text, and a review of a change has only the changed lines among its findings."""
    if not known:
        return 0
    new: dict[str, int] = {}
    for fp, count in known.items():
        if count is not None:
            new[fp] = max(0, result.occurrences.get(fp, 0) - count)
    drop, older = set(), set()
    for f in sorted(_found(result), key=lambda f: -f.line):
        fp = fingerprint(root, f)
        if fp not in known:
            continue
        if new.get(fp, 0) > 0:
            new[fp] -= 1
        else:
            drop.add(id(f))
            if known[fp] is None:
                older.add((f.path, f.line, f.category))
    suppressed = sum(id(f) in drop for f in result.findings)
    # A finding merged into an accepted one is reported by itself, unless it is accepted too. The versions that wrote no
    # count did not list the merged ones either, so an entry of theirs still covers them.
    left = [f for f in result.findings if id(f) not in drop]
    left += [f for f in result.merged if id(f) not in drop and (f.path, f.line, f.category) not in older]
    result.merged = []
    result.findings = dedupe(left, result.merged)
    result.baselined = suppressed
    return suppressed
