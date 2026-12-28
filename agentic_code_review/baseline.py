"""Baseline: accept today's findings so only new problems fail pull requests.

A fingerprint is the rule, the file and the normalised text of the flagged line (not its number),
so a known finding stays suppressed when code above it moves, and reappears if the line changes.
"""
from __future__ import annotations

import json
from pathlib import Path

from .engine import ReviewResult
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


def write(root: Path, result: ReviewResult, path: str = DEFAULT_PATH) -> int:
    entries = sorted({(fingerprint(root, f), f.rule_id, f.path) for f in result.findings})
    doc = {"version": 1, "note": "Findings accepted as existing debt. Regenerate with `acr baseline`.",
           "findings": [{"fingerprint": fp, "rule": rule, "path": p} for fp, rule, p in entries]}
    (root / path).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return len(entries)


def _listed(root: Path, path: str) -> list:
    """What stands under "findings" in the file, of whatever type each item is; [] if missing or unreadable."""
    p = root / path
    if not p.is_file():
        return []
    try:
        found = json.loads(p.read_text()).get("findings", [])
    except (ValueError, AttributeError):
        return []
    return found if isinstance(found, list) else []


def _usable(entry: object) -> bool:
    return isinstance(entry, dict) and isinstance(entry.get("fingerprint"), str)


def entries(root: Path, path: str = DEFAULT_PATH) -> list[dict]:
    """The baseline's entries as written (fingerprint, rule, path); [] if missing or unreadable."""
    return [e for e in _listed(root, path) if _usable(e)]


def unusable(root: Path, path: str = DEFAULT_PATH) -> list[int]:
    """The places, from 1, of entries that name no finding (a merge or an edit by hand went wrong). They are skipped."""
    return [i for i, e in enumerate(_listed(root, path), start=1) if not _usable(e)]


def _unmatched(root: Path, result: ReviewResult, path: str) -> tuple[list[dict], list[dict]]:
    """Entries no finding matches: those that are stale, and those of a scanner that did not run here (not installed,
    failed, --no-scanners), about which this run can say nothing while their file is still there."""
    current = {fingerprint(root, f) for f in result.findings}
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


def unchecked(root: Path, result: ReviewResult, path: str = DEFAULT_PATH) -> list[dict]:
    """Entries of a scanner that did not run, so neither confirmed nor stale."""
    return _unmatched(root, result, path)[1]


def prune(root: Path, result: ReviewResult, path: str = DEFAULT_PATH) -> tuple[int, int]:
    """Drop stale entries and keep the rest exactly; never adds new findings. Returns (removed, kept)."""
    gone = {e["fingerprint"] for e in stale(root, result, path)}
    keep = [e for e in entries(root, path) if e["fingerprint"] not in gone]
    p = root / path
    doc = json.loads(p.read_text()) if p.is_file() else {"version": 1}
    doc["findings"] = keep
    p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return len(gone), len(keep)


def load(root: Path, path: str = DEFAULT_PATH) -> set[str]:
    return {e["fingerprint"] for e in entries(root, path)}


def apply(root: Path, result: ReviewResult, known: set[str]) -> int:
    """Remove baselined findings from the result; return how many were suppressed."""
    if not known:
        return 0
    keep = [f for f in result.findings if fingerprint(root, f) not in known]
    removed = len(result.findings) - len(keep)
    result.findings = keep
    result.baselined = removed
    return removed
