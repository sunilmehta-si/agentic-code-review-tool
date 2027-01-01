"""Run the AI layer over a deterministic ReviewResult and merge its verdicts back in."""
from __future__ import annotations

from pathlib import Path

from .. import diff as diff_mod
from ..engine import ReviewResult, order
from ..models import CATEGORIES, Finding, Severity, fingerprint
from ..rules.base import suppressed
from .review import AgentError, build_user_message
from .tools import RepoTools, hide_files

PROVIDERS = ("claude", "openai")


def make_reviewer(provider: str, model: str | None = None, max_steps: int = 12):
    if provider == "claude":
        from .claude import ClaudeReviewer
        return ClaudeReviewer(model=model, max_steps=max_steps)
    if provider == "openai":
        from .openai_compat import OpenAICompatReviewer
        return OpenAICompatReviewer(model=model, max_steps=max_steps)
    raise AgentError(f"Unknown AI provider '{provider}'. Choose one of: {', '.join(PROVIDERS)}.")


def build_request(result: ReviewResult, root: Path, base: str | None = None, head: str | None = None, full: bool = False,
                  staged: bool = False, diff_text: str | None = None, max_findings: int | None = None) -> str:
    """The exact (redacted) first message the model receives; `--ai-dry-run` prints it without calling anyone."""
    # The rule's own fix guidance keeps the model's suggested fix consistent with the rule.
    payload = [{"id": i, "rule": f.rule_id, "title": f.title, "severity": f.severity.label(), "category": f.category,
                "path": f.path, "line": f.line, "detail": f.detail, "rule_fix": f.fix[:400]}
               for i, f in enumerate(result.findings)]
    if max_findings is not None and len(payload) > max_findings:
        # Findings are sorted most severe first, so the cap keeps the ones that matter and bounds the cost.
        result.ai_unverified = len(payload) - max_findings
        payload = payload[:max_findings]
    diff_text = "(full-repository audit: no diff; use the tools to inspect files)" if full else \
        hide_files(diff_text if diff_text is not None else diff_mod.unified_text(root, base, head, staged=staged), result.file_kinds)
    return build_user_message(payload, diff_text)


def _entries(data: dict, key: str) -> list[dict]:
    """The objects in one list of the model's answer; endpoints without structured output return null, or a mix."""
    value = data.get(key) if isinstance(data, dict) else None
    return [e for e in value if isinstance(e, dict)] if isinstance(value, list) else []


def _number(value) -> int | None:
    """A line or an id of the model's answer, which an endpoint without structured output may write as text. Digits only:
    findings[-1] would hand the last finding a verdict meant for none of them, and True is not line 1."""
    text = str(value).strip()
    return int(text) if text.isascii() and text.isdigit() and len(text) < 10 else None


def apply_ai(result: ReviewResult, root: Path, reviewer, base: str | None = None, head: str | None = None,
             full: bool = False, staged: bool = False, diff_text: str | None = None,
             max_findings: int | None = None) -> ReviewResult:
    """Ask the agent to verify every finding; on any failure keep the deterministic result and record why."""
    result.ai_provider = type(reviewer).__name__
    try:
        message = build_request(result, root, base=base, head=head, full=full, staged=staged, diff_text=diff_text,
                                max_findings=max_findings)
        data = reviewer.review(message, RepoTools(root, result.file_kinds))
    except AgentError as exc:
        result.ai_error = str(exc)
        return result
    except Exception as exc:  # an HTML error page, a dropped connection: whatever it is, the review goes out without the AI
        result.ai_error = f"{type(exc).__name__}: {exc}"[:300]
        return result

    sent = result.findings[:max_findings]
    for v in _entries(data, "verdicts"):
        number = _number(v.get("id"))
        if number is None or number >= len(sent):
            continue
        f = sent[number]
        if v.get("verdict") in ("confirmed", "false_positive", "uncertain"):
            f.ai_verdict = v["verdict"]
        f.ai_explanation = str(v.get("explanation") or "")[:1500]
        f.ai_fix = str(v.get("fix") or "")[:3000]

    for n in _entries(data, "new_findings")[:5]:
        path, line = str(n.get("path", "")), _number(n.get("line"))
        if line is None:
            continue
        changed = result.files.get(path)
        if not changed or not changed.touches(line):
            continue  # the agent may only add findings on lines this PR changes
        category = n.get("category") if n.get("category") in CATEGORIES else "other"
        found = Finding(rule_id="ACR-AGENT", title=str(n.get("title", "Issue found by the AI reviewer"))[:200],
                        severity=Severity.parse(n.get("severity"), Severity.MEDIUM), path=path, line=line, tool="agent",
                        category=category, ai_verdict="confirmed", ai_explanation=str(n.get("explanation") or "")[:1500],
                        ai_fix=str(n.get("fix") or "")[:3000])
        lines = result.file_lines.get(path) or []
        if suppressed(lines, found):  # acr:ignore silences the line for the reviewer too
            continue
        # Without a fingerprint its inline comment was posted again on every push.
        found.fingerprint = fingerprint(found.rule_id, path, lines[line - 1] if 0 < line <= len(lines) else "")
        result.findings.append(found)
    result.findings.sort(key=order)
    result.ai_summary = str(data.get("summary") or "")[:2000] if isinstance(data, dict) else ""
    result.ai_usage = dict(getattr(reviewer, "usage", {}) or {})
    return result
