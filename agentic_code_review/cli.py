"""`acr` command line: review a change, list rules, print the version."""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

from . import __version__, report
from .engine import ReviewResult, apply_policy, order, review
from .models import CATEGORIES, Severity
from .rules import base as rules_base

FAIL_LEVELS = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}
# Order and names of the areas in the README's rule catalogue.
RULE_AREAS = {"secrets": "Secrets", "app-security": "Application code", "ai-security": "AI / LLM / agent code",
              "kubernetes": "Kubernetes", "container": "Containers (Dockerfile, Compose)", "ci-cd": "GitHub Actions", "iac": "Terraform",
              "dependency": "Dependencies"}


def _at_least_one(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError(f"must be 1 or more, not {n}")
    return n


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="acr", description="Agentic, scanner-grounded code review for the whole pull request.")
    p.add_argument("--version", action="version", version=f"agentic-code-review-tool {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("review", help="Review changed code (default: working tree vs HEAD).")
    r.add_argument("--root", default=".", help="Repository root (default: current directory).")
    r.add_argument("--base", help="Base ref, e.g. origin/main. Reviews base...head (merge-base) like a PR.")
    r.add_argument("--head", help="Head ref (default: HEAD).")
    r.add_argument("--all", dest="full", action="store_true", help="Review every tracked file, not just the change.")
    r.add_argument("--diff-file", metavar="PATH",
                   help="Review the changed lines of a unified diff file ('-' for stdin) against the files in --root.")
    r.add_argument("--staged", action="store_true", help="Review only staged changes, as they will be committed (for git hooks).")
    r.add_argument("--format", choices=("markdown", "json", "sarif", "github", "gitlab", "junit"), default="markdown",
                   help="github prints workflow-command annotations; gitlab writes a GitLab Code Quality report.")
    r.add_argument("--output", "-o", help="Write the report to a file instead of stdout.")
    r.add_argument("--sarif", metavar="PATH", help="Also write SARIF to PATH (same run, no re-scan).")
    r.add_argument("--json", dest="json_out", metavar="PATH", help="Also write JSON to PATH (same run, no re-scan).")
    r.add_argument("--markdown", dest="md_out", metavar="PATH", help="Also write Markdown to PATH (same run, no re-scan).")
    r.add_argument("--fail-on", choices=(*FAIL_LEVELS, "never"), default=None,
                   help="Exit 1 if a finding at or above this severity remains (default: .acr.yml, else high).")
    r.add_argument("--min-severity", choices=("critical", "high", "medium", "low", "info"), default=None,
                   help="Leave out findings below this severity (default: .acr.yml, else show everything).")
    r.add_argument("--no-scanners", action="store_true", help="Built-in rules only; skip external scanners.")
    r.add_argument("--timings", action="store_true", help="Print how long the rules and each scanner took (stderr).")
    r.add_argument("--scanners", help="Comma-separated subset, e.g. semgrep,trivy.")
    r.add_argument("--exclude", action="append", default=[], help="Glob to skip (repeatable).")
    r.add_argument("--include", action="append", default=[], help="Only review paths matching this glob (repeatable).")
    r.add_argument("--ai", choices=("none", "claude", "openai"), default=os.environ.get("ACR_AI") or None,
                   # falls back to `ai:` in .acr.yml
                   help="Have an LLM agent verify findings and explain fixes (claude needs the [claude] extra); none turns off the `ai:` of .acr.yml.")
    r.add_argument("--model", help="Model override (default: claude-opus-5-5 for claude; ACR_MODEL for openai).")
    r.add_argument("--max-steps", type=_at_least_one, default=12, help="Maximum agent tool-use steps (default: 12).")
    r.add_argument("--ai-dry-run", action="store_true",
                   help="Print the redacted request the AI reviewer would receive, then exit without calling a model.")
    r.add_argument("--ai-max-findings", type=_at_least_one, default=50,
                   help="Send at most this many findings (most severe first) to the AI reviewer (default: 50).")
    r.add_argument("--github-review", action="store_true",
                   help="Post a summary and inline comments to the current pull request (needs GITHUB_TOKEN).")
    r.add_argument("--pr", type=int, help="Pull request number (default: from the GitHub Actions event).")
    r.add_argument("--baseline", help="Baseline file to suppress known findings (default: .acr.yml, else .acr-baseline.json if present).")

    b = sub.add_parser("baseline", help="Accept every current finding so only new ones fail future reviews.")
    b.add_argument("--root", default=".", help="Repository root (default: current directory).")
    b.add_argument("--output", default=None, help="Baseline file (default: .acr.yml 'baseline', else .acr-baseline.json).")
    b.add_argument("--no-scanners", action="store_true", help="Built-in rules only.")
    b.add_argument("--check", action="store_true",
                   help="Don't write; exit 1 if the baseline lists findings that no longer exist (so it can be pruned).")
    b.add_argument("--prune", action="store_true",
                   help="Remove entries for findings that no longer exist; never adds new findings.")

    i = sub.add_parser("init", help="Write a starter .acr.yml in the repository root.")
    i.add_argument("--root", default=".", help="Repository root (default: current directory).")
    i.add_argument("--force", action="store_true", help="Overwrite an existing config file.")

    rl = sub.add_parser("rules", help="List built-in rules and the repository's custom rules.")
    rl.add_argument("--category", choices=CATEGORIES, help="Only list rules in this category, e.g. ai-security.")
    rl.add_argument("--root", default=".", help="Repository whose .acr.yml custom rules to include (default: current directory).")
    rl.add_argument("--format", choices=("text", "markdown", "json"), default="text",
                    help="markdown prints the README catalogue table; json suits other tools.")
    c = sub.add_parser("classify", help="Show how files are classified and which built-in rules apply to them.")
    c.add_argument("paths", nargs="+", help="Files to classify.")
    e = sub.add_parser("explain", help="Explain a built-in rule: why it matters and how to fix it.")
    e.add_argument("rule_id", help="Rule id, e.g. ACR-AI-002 (case-insensitive).")
    e.add_argument("--root", default=".", help="Repository whose .acr.yml custom rules to search (default: current directory).")
    return p


def _custom(root: str) -> list:
    """The repository's custom rules; a broken config is reported by `acr review`, not here."""
    from .config import ConfigError, load
    try:
        return load(Path(root)).custom_rules
    except ConfigError as exc:
        print(f"acr: ignoring custom rules: {exc}", file=sys.stderr)
        return []


def _cmd_rules(fmt: str = "text", root: str = ".", category: str | None = None) -> int:
    custom = {c.rule_id: c for c in _custom(root)}
    infos = sorted([info for info, _ in rules_base.REGISTRY] +
                   [rules_base.RuleInfo(c.rule_id, c.title, c.severity, c.category, frozenset(c.files or ("*",)), c.fix,
                                        c.references) for c in custom.values()], key=lambda i: i.rule_id)
    if category:
        infos = [i for i in infos if i.category == category]
    if fmt == "json":
        import json
        print(json.dumps([{"id": i.rule_id, "title": i.title, "severity": i.severity.label(), "category": i.category,
                           "applies_to": sorted(i.applies_to), "fix": i.fix, "references": list(i.references),
                           "custom": i.rule_id in custom} for i in infos], indent=2))
        return 0
    if fmt == "markdown":
        order = list(RULE_AREAS)
        print("| Area | Rule | Severity | What it catches |\n|---|---|---|---|")
        for i in sorted(infos, key=lambda i: (order.index(i.category) if i.category in order else len(order), i.rule_id)):
            title = i.title.replace("|", "\\|")
            print(f"| {RULE_AREAS.get(i.category, i.category)} | `{i.rule_id}` | {i.severity.label()} | {title} |")
        return 0
    for info in infos:
        print(f"{info.rule_id:<16} {info.severity.label():<9} {info.category:<13} {info.title}"
              + ("  (custom)" if info.rule_id in custom else ""))
    if category:
        print(f"\n{len(infos)} rule(s) in {category}")
    else:
        print(f"\n{len(rules_base.REGISTRY)} built-in rules" + (f", {len(custom)} custom" if custom else ""))
    return 0


def _cmd_explain(rule_id: str, root: str = ".") -> int:
    wanted = rule_id.strip().upper()
    for c in _custom(root):
        if c.rule_id == wanted:
            print(f"{c.rule_id}  ·  {c.severity.label()}  ·  {c.category}  (custom rule from .acr.yml)")
            print(f"\n{c.title}\n\nPattern: {c.pattern.pattern}\nFiles: {', '.join(c.files) or 'every file'}")
            if c.fix:
                print(f"\nHow to fix:\n  {c.fix}")
            if c.references:
                print("\nReferences:\n" + "\n".join(f"  {r}" for r in c.references))
            return 0
    for info, fn in rules_base.REGISTRY:
        if info.rule_id == wanted:
            doc = " ".join((fn.__module__.rsplit(".", 1)[-1] + " rules").split())
            print(f"{info.rule_id}  ·  {info.severity.label()}  ·  {info.category}  ({doc})")
            print(f"\n{info.title}\n")
            print(f"Applies to: {', '.join(sorted(info.applies_to))}")
            if info.fix:
                print(f"\nHow to fix:\n  {info.fix}")
            if info.references:
                print("\nReferences:\n" + "\n".join(f"  {r}" for r in info.references))
            print("\nSuppress one reviewed line with an inline `acr:ignore` comment, or disable the rule in .acr.yml.")
            return 0
    close = [i.rule_id for i, _ in rules_base.REGISTRY if wanted.split("-")[:2] == i.rule_id.split("-")[:2]]
    hint = f" Did you mean: {', '.join(sorted(close)[:6])}?" if close else " Run `acr rules` for the list."
    print(f"acr: unknown rule '{rule_id}'.{hint}", file=sys.stderr)
    return 2


def _cmd_init(args: argparse.Namespace) -> int:
    from .config import FILENAMES, STARTER
    root = Path(args.root)
    existing = next((root / n for n in FILENAMES if (root / n).is_file()), None)
    if existing and not args.force:
        print(f"acr: {existing.name} already exists; use --force to overwrite it.", file=sys.stderr)
        return 1
    target = existing or root / FILENAMES[0]
    target.write_text(STARTER, encoding="utf-8")
    print(f"acr: wrote {target.name}. Edit it, then commit it with the repository.")
    return 0


def _cmd_classify(paths: list[str]) -> int:
    from .classify import kinds as classify
    status = 0
    for p in paths:
        try:
            text = Path(p).read_text(errors="replace")
        except OSError as exc:
            print(f"{p}: cannot read ({exc.strerror})", file=sys.stderr)
            status = 2
            continue
        k = classify(Path(os.path.relpath(p)).as_posix(), text)  # paths are classified relative to the repo root
        applies = sorted(i.rule_id for i, _ in rules_base.REGISTRY if i.applies_to & k or "*" in i.applies_to)
        print(f"{p}\n  kinds: {', '.join(sorted(k)) or '(none: only any-file rules apply)'}\n  rules: {len(applies)} ({', '.join(applies)})")
    return status


def _drop_below(result: ReviewResult, floor: str | None) -> None:
    """Leave out findings below --min-severity and count them."""
    if floor:
        level = Severity.parse(floor)
        kept = [f for f in result.findings if f.severity >= level]
        result.below_floor += len(result.findings) - len(kept)
        result.findings = kept


# How a file's part of a diff begins, also one without changed lines (a new mode, a binary file).
DIFF_HEADER = re.compile(r"^(diff |\+\+\+ |Index: |Binary files |Only in )", re.M)


# Hunks of the formats that are not unified: a merge commit against all its parents, `diff -c`, and diff without options.
COMBINED_HUNK = re.compile(r"^@@@+ -", re.M)
UNIFIED_HUNK = re.compile(r"^@@ -", re.M)
OTHER_HUNK = re.compile(r"^(\*{15}|\d+(,\d+)?[acd]\d+(,\d+)?)\r?$", re.M)


def _wrong_diff(text: str, root: Path) -> str:
    """Why a patch gives nothing to review although it is not empty, or "". It would pass as a change without findings."""
    from .diff import parse_unified_diff
    if text.strip() and not DIFF_HEADER.search(text):
        return "not a unified diff in UTF-8 (an error page, or a file PowerShell's > wrote as UTF-16?)."
    if COMBINED_HUNK.search(text):
        return "it has the combined diff of a merge (@@@), which is not reviewed. Compare with one side: git diff BASE...HEAD."
    if OTHER_HUNK.search(text) and not UNIFIED_HUNK.search(text):
        return "not a unified diff; make it with git diff or diff -u."
    changed = [path for path, file in parse_unified_diff(text).items() if file.added_lines]
    if changed and not any(os.path.lexists(root / path) for path in changed):
        return (f"none of its files is under --root {root}, e.g. {changed[0]}. Its paths must start at --root, and the "
                "change must be applied there.")
    return ""


def _write(path: str, report_text: str) -> None:
    Path(path).write_text(report_text + "\n", encoding="utf-8", errors="backslashreplace")   # a file name need not be UTF-8


def _cmd_review(args: argparse.Namespace) -> int:
    from .config import ConfigError, check_scanners, load
    try:
        cfg = load(Path(args.root))
    except ConfigError as exc:
        print(f"acr: config error: {exc}", file=sys.stderr)
        return 2
    if args.base is not None and not args.base.strip():
        # An unset CI variable: the clean checkout would be reviewed against HEAD, find nothing and pass.
        print("acr: --base is empty; pass the branch to compare with, e.g. --base origin/main.", file=sys.stderr)
        return 2
    if args.diff_file is not None and not args.diff_file.strip():                     # the same mistake
        print("acr: --diff-file is empty; pass the path of a unified diff, or - for stdin.", file=sys.stderr)
        return 2
    if args.head and not args.base:
        # Without --base there is no range: the working tree would be reviewed and --head quietly ignored.
        print("acr: --head needs --base (review base...head), e.g. --base origin/main --head HEAD.", file=sys.stderr)
        return 2
    if args.staged and (args.full or args.base):
        print("acr: --staged cannot be combined with --all or --base.", file=sys.stderr)
        return 2
    if args.full and args.base:
        # Every file was reviewed, as it is on disk, and the range was quietly ignored.
        print("acr: --all cannot be combined with --base: it reviews every file, not what changed since a branch.", file=sys.stderr)
        return 2
    diff_text = None
    if args.diff_file:
        if args.staged or args.full or args.base:
            print("acr: --diff-file cannot be combined with --staged, --all or --base.", file=sys.stderr)
            return 2
        data = sys.stdin.buffer.read() if args.diff_file == "-" else Path(args.diff_file).read_bytes()
        diff_text = data.decode("utf-8", errors="replace")  # not text mode: it turns a lone "\r" into a line end
        if wrong := _wrong_diff(diff_text, Path(args.root)):
            print(f"acr: --diff-file {args.diff_file}: {wrong}", file=sys.stderr)
            return 2
    args.fail_on = args.fail_on or cfg.fail_on or "high"
    args.ai = None if args.ai == "none" else args.ai or cfg.ai
    only = set(cfg.scanners) if cfg.scanners is not None else None
    if args.scanners:
        only = {s.strip() for s in args.scanners.split(",") if s.strip()}
        try:
            check_scanners(only)
        except ConfigError as exc:
            print(f"acr: --scanners: {exc}", file=sys.stderr)
            return 2
    result = review(Path(args.root), base=args.base, head=args.head, full=args.full,
                    use_scanners=not args.no_scanners, only_scanners=only, excludes=tuple(args.exclude) + tuple(cfg.exclude),
                    disable=tuple(cfg.disable), severity_overrides=cfg.severity, staged=args.staged,
                    includes=tuple(args.include) or tuple(cfg.include), custom_rules=tuple(cfg.custom_rules),
                    diff_text=diff_text)
    _report_failed(result)
    from . import baseline as baseline_mod
    root, baseline = Path(args.root).resolve(), args.baseline or cfg.baseline or baseline_mod.DEFAULT_PATH
    _report_unusable(root, baseline, named=bool(args.baseline or cfg.baseline))
    baseline_mod.apply(root, result, baseline_mod.load(root, baseline))
    if args.timings:
        for name, secs in sorted(result.timings.items(), key=lambda kv: -kv[1]):
            print(f"acr: {name:<24} {secs * 1000:8.0f} ms", file=sys.stderr)
    floor = args.min_severity or cfg.min_severity
    _drop_below(result, floor)  # before the AI step, so it never spends tokens on findings nobody will see
    if args.ai_dry_run:
        from .agent.review import SYSTEM_PROMPT, SYSTEM_PROMPT_WITH_SCHEMA
        from .agent.run import build_request
        message = build_request(result, Path(args.root).resolve(), base=args.base, head=args.head, full=args.full,
                                staged=args.staged, diff_text=diff_text, max_findings=args.ai_max_findings)
        prompt = SYSTEM_PROMPT_WITH_SCHEMA if args.ai == "openai" else SYSTEM_PROMPT
        print(f"--- system prompt ---\n{prompt}\n\n--- first user message ---\n{message}")
        return 0
    if args.ai:
        from .agent.review import AgentError
        from .agent.run import apply_ai, make_reviewer
        try:
            reviewer = make_reviewer(args.ai, model=args.model, max_steps=args.max_steps)
        except AgentError as exc:
            result.ai_error = str(exc)
        else:
            apply_ai(result, Path(args.root).resolve(), reviewer, base=args.base, head=args.head, full=args.full,
                     staged=args.staged, diff_text=diff_text, max_findings=args.ai_max_findings)
            # The findings the reviewer added are under the same policy as the rest.
            result.findings = sorted(apply_policy(result.findings, tuple(cfg.disable), cfg.severity), key=order)
            _drop_below(result, floor)
        if result.ai_error:
            print(f"acr: AI review skipped: {result.ai_error}", file=sys.stderr)
    threshold = FAIL_LEVELS.get(args.fail_on)
    rendered = {"markdown": lambda: report.to_markdown(result, threshold),
                "json": lambda: report.to_json(result, threshold), "sarif": lambda: report.to_sarif(result),
                "github": lambda: report.to_github(result), "gitlab": lambda: report.to_gitlab(result),
                "junit": lambda: report.to_junit(result, threshold)}[args.format]()
    if args.output:
        _write(args.output, rendered)
    else:
        print(rendered)
    # Extra formats come from the same result, so scanners and the AI agent run only once.
    for path, render in ((args.sarif, lambda: report.to_sarif(result)), (args.json_out, lambda: report.to_json(result, threshold)),
                         (args.md_out, lambda: report.to_markdown(result, threshold))):
        if path:
            _write(path, render())
    if args.github_review:
        from .github import GitHubError, post_review
        try:
            url = post_review(result, threshold, pr=args.pr)
            print(f"acr: review posted {url}".rstrip(), file=sys.stderr)
        except GitHubError as exc:
            print(f"acr: could not post the PR review: {exc}", file=sys.stderr)
    if threshold is not None and result.blocking(threshold):
        return 1
    return 0


def _report_failed(result: ReviewResult) -> None:
    """Said apart from the report: annotations, a Code Quality report and a baseline have no place for it."""
    for name, why in sorted(result.scanners_failed.items()):
        print(f"acr: {name} failed, so its checks did not run: {why}", file=sys.stderr)


def _report_unusable(root: Path, path: str, named: bool) -> bool:
    """Say what keeps the baseline from being used. True when nothing of it can be: it is no baseline, or a file that the
    user `named` is not there. Without the default one there is none, which is fine."""
    from . import baseline as baseline_mod
    if missing := named and not (root / path).is_file():
        print(f"acr: {path}: no such file under --root {root}, so no finding is suppressed.", file=sys.stderr)
    if wrong := baseline_mod.problem(root, path):
        print(f"acr: {path}: not a baseline, so it suppresses nothing: {wrong}.", file=sys.stderr)
    if places := baseline_mod.unusable(root, path):
        one = len(places) == 1
        print(f"acr: {path}: skipped entr{'y' if one else 'ies'} {', '.join(map(str, places))}, which ha{'s' if one else 've'} "
              f"no usable fingerprint or count; {'it suppresses' if one else 'they suppress'} nothing.", file=sys.stderr)
    return missing or bool(wrong)


def _cmd_baseline(args: argparse.Namespace) -> int:
    from . import baseline as baseline_mod
    from .config import ConfigError, load
    root = Path(args.root).resolve()
    try:
        cfg = load(root)
    except ConfigError as exc:
        print(f"acr: config error: {exc}", file=sys.stderr)
        return 2
    result = review(root, full=True, use_scanners=not args.no_scanners, excludes=tuple(cfg.exclude),
                    only_scanners=set(cfg.scanners) if cfg.scanners is not None else None,
                    disable=tuple(cfg.disable), severity_overrides=cfg.severity, includes=tuple(cfg.include),
                    custom_rules=tuple(cfg.custom_rules))
    _report_failed(result)
    path = args.output or cfg.baseline or baseline_mod.DEFAULT_PATH
    if (args.check or args.prune) and _report_unusable(root, path, named=bool(args.output or cfg.baseline)):
        return 2
    if (args.check or args.prune) and (left := len(baseline_mod.unchecked(root, result, path))):
        print(f"acr: {left} entr{'y' if left == 1 else 'ies'} not checked: the scanner that reported "
              f"{'it' if left == 1 else 'them'} did not run.")
    if args.check:
        gone = baseline_mod.stale(root, result, path)
        for e in gone:
            print(f"acr: stale baseline entry {e.get('rule', '?')} in {e.get('path', '?')} (no longer found)")
        fewer = baseline_mod.lowered(root, result, path)
        for e in fewer:
            print(f"acr: stale baseline entry {e.get('rule', '?')} in {e.get('path', '?')} (found {e['left']} "
                  f"time{'' if e['left'] == 1 else 's'}, {e['count']} listed)")
        gone += fewer
        print(f"acr: {len(gone)} stale of {len(baseline_mod.entries(root, path))} baseline entries in {path}.")
        return 1 if gone else 0
    if args.prune:
        removed, fewer, kept = baseline_mod.prune(root, result, path)
        also = f" and lowered the count of {fewer}" if fewer else ""
        print(f"acr: removed {removed} stale entr{'y' if removed == 1 else 'ies'}{also}; {kept} remain in {path}.")
        return 0
    n = baseline_mod.write(root, result, path)
    print(f"acr: wrote {n} known finding(s) to {path}. Commit it; future reviews fail only on new findings.")
    return 0


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        # A terminal or a pipe that is not UTF-8 has no icons: they are printed as \u274c, and the review is not lost.
        sys.stdout.reconfigure(errors="backslashreplace")
    args = _parser().parse_args(argv)
    if args.command in ("review", "baseline", "init") and not Path(args.root).is_dir():
        # `review --all` found no files under a mistyped root and passed.
        print(f"acr: --root {args.root} is not a directory.", file=sys.stderr)
        return 2
    try:
        return _run(args)
    except subprocess.CalledProcessError as exc:  # git, e.g. a base branch that was not fetched
        said = (exc.stderr or "").strip().splitlines()
        print(f"acr: error: {f'git: {said[0]}' if said else exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # surface a clean error in CI logs
        print(f"acr: error: {exc}", file=sys.stderr)
        return 2


def _run(args: argparse.Namespace) -> int:
    if args.command == "rules":
        return _cmd_rules(args.format, args.root, args.category)
    if args.command == "baseline":
        return _cmd_baseline(args)
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "classify":
        return _cmd_classify(args.paths)
    if args.command == "explain":
        return _cmd_explain(args.rule_id, args.root)
    return _cmd_review(args)


if __name__ == "__main__":
    sys.exit(main())
