"""Work out exactly which files and lines a change touches.

Reviewing only added/modified lines is what lets a team adopt the tool on a legacy
codebase without drowning every PR in old findings.
"""
from __future__ import annotations

import codecs
import os
import re
import subprocess
import sys
from pathlib import Path

from .models import ChangedFile

HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
# diff.mnemonicPrefix names the sides i/ (index), w/ (work tree), c/ (commit) and o/ (object) instead of a/ and b/. The two
# letters differ, which is how such a header is told from a directory that is really called w/.
MNEMONIC = re.compile(r'^diff --git "?([ciow])/.* "?(?!\1)([ciow])/')
# The user's git settings must not change what is reviewed: diff.mnemonicPrefix and diff.noprefix change the file names,
# an external diff or a textconv filter prints something other than the file's own lines, and diff.renames=copies shows a
# new file as the lines in which it differs from another one. T is a change of type: a symbolic link replaced by a file,
# whose every line is new.
DIFF = ("diff", "--relative", "--no-color", "--no-ext-diff", "--no-textconv", "--find-renames", "--src-prefix=a/", "--dst-prefix=b/",
        "--diff-filter=ACMRT")
# --text for the diff the changed lines are read from: a `*.py -diff` or `binary` line in .gitattributes, which a pull
# request can add itself, otherwise prints "Binary files differ" and the file's changes go unreviewed. Files that really
# are binary are told apart by their content later, and listed as skipped.
LINES = (*DIFF, "--text", "-U0")


class NotARepository(RuntimeError):
    """The review root is not inside a git work tree, so there is no history to diff against."""


# Directories that hold installed or generated files, not the project: left out when a tree is walked without git.
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}


def _git(root: Path, *args: str) -> str:
    # Every `git diff` here passes --relative: its paths are otherwise relative to the top of the repository, so with
    # --root a subdirectory (one service of a monorepo) no changed file was found under --root and none was reviewed.
    # quotepath=off prints non-ASCII names as-is; names with quotes, backslashes or control characters stay C-quoted.
    # Decoded here rather than with text=True, which turns a carriage return inside a line into a line end.
    cmd = ["git", "-C", str(root), "-c", "core.quotepath=off", *args]
    proc = subprocess.run(cmd, capture_output=True)
    out, err = (b.decode("utf-8", errors="surrogateescape") for b in (proc.stdout, proc.stderr))
    if proc.returncode:
        raise subprocess.CalledProcessError(proc.returncode, cmd, out, err)
    return out


# Characters str.splitlines() ends a line at and git, editors and compilers do not. A CRLF line end is left alone.
OTHER_BREAKS = re.compile("[\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]|\r(?!\n)")


def source_text(data: bytes) -> str:
    """A file's text with lines that end at "\\n" only. The rules number lines with str.splitlines(), and a form feed (the
    ^L page break of older C and Python files) or a Unicode line separator in a string put every finding after it on a
    wrong line, where the changed-line filter dropped it or kept another one."""
    # utf-8-sig drops the byte order mark some Windows editors write; no pattern for a line that starts with FROM matched it.
    # A form feed is dropped, not spaced out: it often opens a line, and Python does not count it as indentation.
    return OTHER_BREAKS.sub(lambda m: "" if m.group() == "\f" else " ", data.decode("utf-8-sig", errors="replace"))


def _names(root: Path, *options: str) -> list[str]:
    """The file names `git ls-files` prints, one to a line. Only "\\n" ends a line: git prints a name with a Unicode line
    separator in it as it is, and str.splitlines() made two names of it, neither of which was a file to review."""
    return [unquote(name) for name in _git(root, "ls-files", *options).split("\n") if name]


def _untracked(root: Path) -> list[str]:
    """New files git does not know yet. Links are left out: git keeps a link's target path, not the text of what it points
    to, which can be a file outside the repository."""
    return [name for name in _names(root, "--others", "--exclude-standard") if not (root / name).is_symlink()]


def in_work_tree(root: Path) -> bool:
    """Whether `root` is inside a git work tree. Asked of git itself, by exit status: its messages are translated and
    `git diff` outside a repository does not fail the way `git ls-files` does."""
    return subprocess.run(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
                          capture_output=True, text=True).stdout.strip() == "true"


def prefix(root: Path) -> str:
    """Where `root` is in its repository: "services/api/", or "" at the top of it and outside of git."""
    return _git(root, "rev-parse", "--show-prefix").removesuffix("\n") if in_work_tree(root) else ""


def unquote(name: str) -> str:
    """Undo git's C-style quoting ("a\\tb.py", "na\\303\\257ve.py") so paths match the files on disk."""
    if len(name) >= 2 and name[0] == name[-1] == '"':
        raw = codecs.escape_decode(name[1:-1].encode("utf-8", "surrogateescape"))[0]
        return raw.decode("utf-8", errors="replace")
    return name


def parse_unified_diff(text: str) -> dict[str, ChangedFile]:
    """Parse a unified diff into added line numbers per file.

    Only '+' lines count, so diffs with context lines (plain `git diff`, patches from other tools)
    give the same result as `git diff -U0`.
    """
    files: dict[str, ChangedFile] = {}
    current: ChangedFile | None = None
    new_line, remaining = 0, 0          # position in the new file and lines left in the current hunk
    prefix = "b/"
    # Lines end at "\n" only. str.splitlines() also breaks at form feeds, vertical tabs and Unicode line separators,
    # which can sit inside a source line (a ^L page break), and the count of the hunk's lines then goes wrong.
    for raw in text.split("\n"):
        if remaining <= 0 and raw.startswith("diff --git "):
            m = MNEMONIC.match(raw)
            prefix = f"{m.group(2)}/" if m else "b/"
            continue
        if remaining <= 0 and raw.startswith("+++ "):
            # diff -u and other tools write "+++ name<TAB>timestamp"; git quotes a name that holds a tab, so an
            # unquoted name ends at the first tab.
            name = raw[4:].rstrip("\r\n")
            target = unquote(name.strip() if name.startswith('"') else name.split("\t", 1)[0].strip())
            if target == "/dev/null":
                current = None
                continue
            path = target.removeprefix(prefix)
            current = files.setdefault(path, ChangedFile(path))
            continue
        m = HUNK.match(raw)
        if m:
            new_line, remaining = int(m.group(1)), int(m.group(2) or "1")
            continue
        if current is None or remaining <= 0:
            continue
        if raw.startswith("+"):
            current.added_lines.add(new_line)
        elif raw.startswith("-") or raw.startswith("\\"):
            continue                    # removed line or "\ No newline at end of file": not in the new file
        new_line += 1
        remaining -= 1
    return files


def _range_diff(root: Path, base: str, head: str | None, options: tuple[str, ...]) -> str:
    """base...head (what the PR adds since it branched). Shallow CI clones often lack the merge base; then fall back
    to base..head, which can also show changes made on the base branch, and say so."""
    try:
        return _git(root, *options, f"{base}...{head or 'HEAD'}")
    except subprocess.CalledProcessError as exc:
        if "merge base" not in (exc.stderr or ""):
            raise
    print(f"acr: no merge base between {base} and {head or 'HEAD'} (shallow clone?); comparing the two commits directly. "
          "Fetch more history (fetch-depth: 0) for an exact PR diff.", file=sys.stderr)
    return _git(root, *options, base, head or "HEAD")


def changed_files(root: Path, base: str | None, head: str | None, staged: bool = False) -> dict[str, ChangedFile]:
    """Changed files between two refs (merge-base semantics), the staged index, or the working tree vs HEAD."""
    if not in_work_tree(root):
        raise NotARepository(f"{root} is not a git repository; use --all to review every file in a directory")
    return _changed_files(root, base, head, staged)


def _last_commit(root: Path) -> str:
    """HEAD, or the empty tree in a repository without a commit yet, where git knows no HEAD and every file is new."""
    born = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "--quiet", "HEAD"], capture_output=True).returncode == 0
    return "HEAD" if born else _git(root, "hash-object", "-t", "tree", os.devnull).strip()


def _changed_files(root: Path, base: str | None, head: str | None, staged: bool) -> dict[str, ChangedFile]:
    if staged:
        return parse_unified_diff(_git(root, *LINES, "--cached"))
    if base:
        return parse_unified_diff(_range_diff(root, base, head, LINES))
    files = parse_unified_diff(_git(root, *LINES, _last_commit(root)))
    # Untracked files count as fully added in workspace mode.
    for path in _untracked(root):
        p = root / path
        if p.is_file():
            files[path] = ChangedFile(path, set(range(1, _line_count(p) + 1)))
    return files


def staged_text(root: Path, path: str, max_bytes: int, commit: str = "") -> str | None:
    """A file's content as it will be committed (the index), which can differ from the working tree; with `commit`, as it
    is in that commit."""
    # ":./path" is relative to --root; a bare ":path" is relative to the top of the repository.
    proc = subprocess.run(["git", "-C", str(root), "show", f"{commit}:./{path}"], capture_output=True)
    data = proc.stdout
    if proc.returncode != 0 or len(data) > max_bytes or b"\x00" in data[:4096]:
        return None
    return source_text(data)


def differing(root: Path, commit: str = "") -> set[str]:
    """The files whose content on disk is not the one in `commit`: another branch is checked out, or an edit is not
    committed yet. Without `commit`, not the one in the index: an edit is not staged."""
    return {name for name in _git(root, *DIFF[:-1], "--no-renames", "--name-only", "-z", *([commit] if commit else []), "--").split("\0")
            if name}


def _walk(root: Path) -> list[str]:
    """Every file under `root` as a relative path, for a tree that is not a git work tree. Symbolic links are left out:
    a link can point outside the tree being reviewed."""
    names = []
    for here, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = Path(here, name)
            if not path.is_symlink():
                names.append(path.relative_to(root).as_posix())
    return names


def all_files(root: Path) -> dict[str, ChangedFile]:
    """Full-repository mode: every tracked file, every line counts as changed. A link is not a file of its own: what it
    points to is reviewed under its own name if it is in the repository, and is not ours if it is not. A directory that is not a git work
    tree (an unpacked release, a source export) is walked instead."""
    out: dict[str, ChangedFile] = {}
    names = [n for n in _names(root) if not (root / n).is_symlink()] if in_work_tree(root) else _walk(root)
    for path in names:
        p = root / path
        if p.is_file():
            out[path] = ChangedFile(path, set(range(1, _line_count(p) + 1)))
    return out


def _line_count(p: Path) -> int:
    try:
        with p.open("rb") as fh:
            return sum(1 for _ in fh) or 1
    except OSError:
        return 1


def unified_text(root: Path, base: str | None, head: str | None, staged: bool = False) -> str:
    """The human-readable diff (3 lines of context) that the AI reviewer reads."""
    if staged:
        return _git(root, *DIFF, "--cached", "-U3")
    if base:
        return _range_diff(root, base, head, (*DIFF, "-U3"))
    text = _git(root, *DIFF, "-U3", _last_commit(root))
    for path in _untracked(root):
        p = root / path
        try:
            body = source_text(p.read_bytes())       # with the line numbers of the findings
        except OSError:
            continue
        added = body.splitlines()
        text += f"\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1,{len(added)} @@\n" + "".join(f"+{line}\n" for line in added)
    return text
