"""Application-code security rules for Python and JavaScript/TypeScript, and a few for Go.

These are intentionally narrow, high-precision patterns. Broad SAST coverage comes from
Semgrep/CodeQL when installed; these keep the review useful when they are not.
"""
from __future__ import annotations

import bisect
import functools
import io
import re
import tokenize

from ..models import Severity
from .base import LINE_FILTERS, ignored, is_test, line_matches, make, rule

PY = ["lang:python"]
JS = ["lang:javascript", "lang:typescript"]
GO = ["lang:go"]


def _block_comments(lines: list[str]) -> set[int]:
    """The lines that are only a /* ... */ comment, such as the JSDoc that shows how a function is called. One that is
    never closed is something else."""
    out: set[int] = set()
    start = 0
    for i, line in enumerate(lines, start=1):
        if not start and line.lstrip().startswith("/*"):
            start = i
        if start and (end := line.find("*/", line.index("/*") + 2 if start == i else 0)) >= 0:
            out.update(range(start, i if line[end + 2:].strip() else i + 1))
            start = 0
    return out


for _kind in (*JS, *GO, "ai-code"):
    LINE_FILTERS[_kind] = _block_comments
# The context a Go call takes first, if it takes one: ctx, r.Context(), context.Background(), s.ctx.
GO_CONTEXT = r"(?:[\w.]{0,80}(?:[cC]tx|[cC]ontext)\b[\w.]{0,80}(?:\([^()\n]*\))?,\s*)?"      # bounded, or a long word is read again and again


@rule("ACR-APP-001", "SQL built with string formatting", Severity.HIGH, "app-security", PY + JS + GO,
      fix="Use parameterised queries (placeholders + a parameters tuple, or $1/? args in Go), never f-strings, %, +, "
          ".format or fmt.Sprintf to build SQL.",
      references=["https://owasp.org/Top10/A03_2021-Injection/"])
def sql_formatting(path, text, lines):
    """Tests build statements from literals to set up and inspect rows (MLflow's schema tests, Kubeflow's storage
    tests); nothing an attacker controls reaches them, and the statements that matter are in the code under test."""
    if _is_test(path):
        return
    info = sql_formatting.info
    # database/sql, sqlx, pgx and GORM: the statement is the first argument; fmt.Sprintf or + on it is the bug
    # (not Get or Select: sqlx's take the destination first, and http.Client.Get takes a URL, which is often built)
    sql_go = re.compile(r"""\.(Query|QueryRow|Exec|Prepare|Raw|Where)(Context)?\(\s*""" + GO_CONTEXT + r"""(fmt\.Sprintf\(|(?P<literal>(?=["`])))""")
    # Python and JavaScript: the statement is read as a whole string, wherever it ends. Its own quotes ('" + name + "'")
    # and percent signs (LIKE '%admin%') are text, and the call may run over several lines.
    strings = _python_strings(text) if path.endswith((".py", ".pyi")) else []
    reported = set()
    for m in SQL_CALL.finditer(text):
        end = _template_value(text, m.end()) if text.startswith("`", m.end()) else _formatted_from(text, m.end())
        line = _line(text, m.start())
        src = lines[line - 1]
        if end is None or line in reported or _within(strings, m.start()):
            continue
        if ignored(src, info.rule_id) or src.lstrip().startswith(("#", "//")):
            continue
        if m.group(1).lower() == "query" and _is_promql(_bracketed(text, m.start(), "(")):
            continue
        if m.group(1).lower() != "raw" and not _may_be_sql(_literals(text, m.end())) or _only_marks(_put_in(text, m.end())):
            continue
        reported.add(line)
        f = make(info, path, line)
        last = _line(text, end)
        f.end_line = last if last > line else None
        yield f
    for m in sql_go.finditer(text):
        if m.group("literal") is not None and not _joined_in_go(text, m.end()):
            continue
        call = _bracketed(text, m.start(), "(")
        # a web framework's c.Query("filter" + name) reads the address; Where and Raw take a piece of a statement
        if m.group(1) not in ("Where", "Raw") and not _may_be_sql(_go_literals(call)):
            continue
        sprintf = _bracketed(text, m.end() - 1, "(") if m.group("literal") is None else ""
        if _only_marks(GO_STRING.sub("", sprintf).strip("(), \t\n").split(",") if sprintf else _put_in(text, m.end())):
            continue
        if _line(text, m.start()) not in reported and not (call.lower().startswith(".query(") and _is_promql(call)):
            reported.add(_line(text, m.start()))
            yield from _report_spans(info, path, text, lines, [m.start()], "")


# A Prometheus client's method is called query as well, and PromQL has no placeholders to pass a value through. What only
# PromQL has: a range (x[5m], also with the window filled in), an aggregation that opens an expression, its functions, a
# label matcher, an offset that is a time (5m, or a value after a selector: SQL's is a number, after its limit).
PROMQL = re.compile(r"""\[(?:\d+[smhdwy]|%[sdv]|\$?\{[^{}\n]*\})+(?::[^\]\n]*)?\]"""
                    r"""|[("'`,*/+<>=-]\s*(?:sum|avg|min|max|count|group|stddev|stdvar|topk|bottomk|quantile|count_values)\s*(?:(?:by|without)\s*)?\("""
                    r"""|\b(?:i?rate|increase|i?delta|histogram_quantile|label_replace|predict_linear|\w+_over_time)\s*\("""
                    r"""|\w\{+\s*\w+\s*(?:=~|!~|!=|=)\s*\\?["'%]"""
                    r"""|\boffset\s+-?(?:\d+|\$?\{[^{}\n]*\})[smhdwy]|(?:[\w)\]]|\}\})\s+offset\s+-?\$?[{%]""")
# One of SQL's own words followed by what it takes; a label named from, or verb="update", is neither.
SQL_WORD = re.compile(r"""\b(?:select|insert|update|delete|from|where|into|join|values|having|merge|truncate|drop|alter|create|limit)\s+[\w*"'`({%$\[]""", re.I)


def _is_promql(call: str) -> bool:
    return bool(PROMQL.search(call[:2000])) and not SQL_WORD.search(call[:2000])


# pandas' DataFrame.query takes a condition on its columns, an HTTP client's query its parameters, and an execute of one's
# own a command line. What tells a statement from them: a verb it opens with, a clause, or an aggregate.
SQL_VERB = re.compile(r"(?:^|[(;])\s*(?:alter|analyze|attach|begin|cache|call|clone|comment|commit|copy|create|deallocate|declare|delete|desc|describe"
                      r"|detach|drop|exec|execute|explain|export\s+data|fetch|flush|grant|import|insert|kill|listen|load|lock|merge|notify|optimize|pragma|prepare"
                      r"|refresh|reindex|release|rename|repair|replace|reset|revoke|rollback|savepoint|select|set|show|start|table|truncate|uncache"
                      r"|unload|unlock|update|upsert|use|vacuum|values|with)\b", re.I | re.M)
SQL_CLAUSE = re.compile(r"(?<![\w-])(?:select|from|where|into|join|union|having|returning|values|limit|offset|(?:group|order|partition)\s+by"
                        r"|on\s+conflict)\b(?!=)|\b(?:sum|count|min|max|avg)\s*\(", re.I)


# InfluxDB's Flux opens with from(bucket: "b") and pipes the rows on.
FLUX = re.compile(r"\bfrom\(\s*bucket(?:ID)?\s*:")


def _may_be_sql(literals: str) -> bool:
    """False for text that has words and none of SQL's own; a statement that is all variables may be anything."""
    if FLUX.search(literals):
        return False
    return not re.search(r"[A-Za-z]", literals) or bool(SQL_VERB.search(literals) or SQL_CLAUSE.search(literals))


def _literals(text: str, pos: int) -> str:
    """The words of the statement that opens at `pos`: its string literals one after the other, with a NUL for each value
    put into them."""
    if text.startswith("`", pos):
        end = text.find("`", pos + 1)
        return re.sub(r"\$\{[^{}]*\}", "\0", text[pos + 1:end if end > 0 else len(text)])
    out = []
    while True:
        formatted = F_STRING.match(text, pos)
        start = formatted.end() - 1 if formatted else pos
        end = _string_end(text, start)
        if end is None:
            return "".join(out)
        words = text[start:end].lstrip("rRbBuU").strip("\"'").replace("\\n", "\n")
        out.append(re.sub(r"\{[^{}]*\}", "\0", words) if formatted or text.startswith(".format(", end) else words)
        pos = BETWEEN.match(text, end).end()
        if text.startswith("+", pos):
            pos = BETWEEN.match(text, pos + 1).end()


GO_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|`[^`]*`')
PLUS = re.compile(r"\s*\+\s*")
GO_VERB = re.compile(r"%[-+# 0]{0,5}(?:\[\d+\])?[a-zA-Z]")


def _go_literals(call: str) -> str:
    """The words of the string literals that open near the start of a Go call, one literal to a line, with a NUL for each
    value that Sprintf puts in."""
    out, pos = [], 0
    while quote := re.compile("[\"`]").search(call, pos, 1000):
        literal = GO_STRING.match(call, quote.start())
        out.append(literal.group()[1:-1].replace("\\n", "\n") if literal else "")
        pos = (literal or quote).end()
    return GO_VERB.sub("\0", "\n".join(out))


def _joined_in_go(text: str, pos: int) -> bool:
    """Whether the statement that opens at `pos` is joined with + to something that is not another literal."""
    start = pos
    while (literal := GO_STRING.match(text, pos)) and (plus := PLUS.match(text, literal.end())):
        pos = plus.end()
    return literal is None and pos > start


def _template_value(text: str, pos: int) -> int | None:
    """Where the JavaScript template literal that opens at `pos` has a value put into it, or None."""
    end = text.find("`", pos + 1)
    at = text.find("${", pos, end if end != -1 else len(text))
    return at if at != -1 else None


def _put_in(text: str, pos: int) -> list[str]:
    """The expressions put into the statement that opens at `pos`, by an f-string, a template or a +; "?" for one that is
    not followed, such as a call or the arguments of % and .format()."""
    out: list[str] = []
    while True:
        formatted = F_STRING.match(text, pos)
        raw = GO_STRING.match(text, pos) if text.startswith("`", pos) else None
        end = raw.end() if raw else _string_end(text, formatted.end() - 1 if formatted else pos)
        if end is None:
            name = re.compile(r"\w+(?![\w.(\[])").match(text, pos)
            if not name:
                return [*out, "?"]
            out.append(name.group(0))
            end = name.end()
        elif formatted or raw:
            out += re.findall(r"\{([^{}]*)\}", re.sub(r"\{\{|\}\}", "", text[pos:end]))
        pos = BETWEEN.match(text, end).end()
        if text.startswith((".format(", "%"), pos):
            return [*out, "?"]
        if text.startswith("+", pos):
            pos = BETWEEN.match(text, pos + 1).end()
        elif not PLAIN_STRING.match(text, pos) and not F_STRING.match(text, pos):
            return out


# A row of ? or %s, as many as there are values: how a parameterised IN (...) is written, by the name everyone gives it or
# in place: ",".join("?" * len(ids)).
MARKS = re.compile(r"""\w*(?:place_?holders?|q_?marks|question_?marks)|(["'])\s*,\s*\1\.join\(\s*\[?\s*(["'])(?:\?|%s)\2\s*(?:\]?\s*\*|for\b).*""", re.I)


def _only_marks(values: list[str]) -> bool:
    return bool(values) and all(MARKS.fullmatch(v.strip()) for v in values)


# SQLAlchemy takes the statement wrapped: session.execute(text(f"SELECT ...")), and TypeScript names the rows' type first:
# pool.query<User[]>(...). Prisma's $queryRaw`...` is a tagged template, which makes each value a parameter; the two calls named
# Unsafe take the text as it is.
SQL_CALL = re.compile(r"\.(execute|executemany|raw|query|\$(?:query|execute)RawUnsafe)(?:<[^()\n]{1,200}>)?\(\s*(?:(?:\w+\.)?text\(\s*)?", re.I)
F_STRING = re.compile(r"""(?:[rR]?[fF]|[fF][rR])["']""")
PLAIN_STRING = re.compile(r"""[rRbBuU]{0,2}("{3}|'{3}|"|')""")
BETWEEN = re.compile(r"(?:\s|\\\n)*")


def _string_end(text: str, pos: int) -> int | None:
    """Where the string literal that opens at `pos` ends (just past its closing quote), or None if none opens there
    or it never closes."""
    m = PLAIN_STRING.match(text, pos)
    if not m:
        return None
    quote, i = m.group(1), m.end()
    while i < len(text):
        if text[i] == "\\":
            i += 2
        elif text.startswith(quote, i):
            return i + len(quote)
        elif text[i] == "\n" and len(quote) == 1:
            return None
        else:
            i += 1
    return None


def _formatted_from(text: str, pos: int) -> int | None:
    """Where the statement that opens at `pos` is built from a value: an f-string, or string literals followed by %,
    .format( or + and something that is not another literal. None for a statement of literals alone."""
    while True:
        if F_STRING.match(text, pos):
            return pos
        end = _string_end(text, pos)
        if end is None:
            return None
        nxt = BETWEEN.match(text, end).end()
        if text.startswith(".format(", nxt) or text.startswith("%", nxt):
            return nxt
        if text.startswith("+", nxt):
            pos = BETWEEN.match(text, nxt + 1).end()
            if _string_end(text, pos) is None and not F_STRING.match(text, pos):
                return nxt
        elif PLAIN_STRING.match(text, nxt) or F_STRING.match(text, nxt):
            pos = nxt                                       # "SELECT ..." "WHERE ...": one literal written as two
        else:
            return None


@rule("ACR-APP-002", "Shell command built from a string", Severity.HIGH, "app-security", PY + JS + GO,
      fix="Pass an argument list without a shell (subprocess.run([...]) / execFile / exec.Command(name, args...)), "
          "and validate any user input.",
      references=["https://cwe.mitre.org/data/definitions/78.html"])
def shell_injection(path, text, lines):
    info = shell_injection.info
    # child_process's exec, by its module or by its bare name; /re/.exec(a + b) matches a string and session.exec(...) runs a
    # query, and in Python the bare name is the builtin that ACR-APP-003 reports
    js = re.compile(r"""(\b(child_process|childProcess|cp)\.|child_process["']\)\.|(?<![\w.$]))exec(Sync)?\(\s*""")  # acr:ignore
    # a shell asked to parse a command that is not one literal closing the call: the third argument starts with
    # something other than a quote (a variable, a Sprintf), or is a literal followed by a + rather than the )
    go = re.compile(r"""\bexec\.Command(Context)?\(\s*""" + GO_CONTEXT + r""""((/usr)?/bin/)?(sh|bash|zsh|dash|cmd|powershell)(\.exe)?",\s*"(-[a-z]{0,4}c|/[cC])",\s*"""
                    r"""(?:[^\s"]|"[^"]*"\s*[^\s)])""")
    # Python: the whole call is read, since shell=True is often on a later line of it, under whatever name the file gave
    # subprocess or its functions. A docstring or a message that shows a call makes none.
    strings = _python_strings(text) if path.endswith((".py", ".pyi")) else []
    for m in _shell_calls(text):
        line = _line(text, m.start())
        src = lines[line - 1]
        if _within(strings, m.start()) or ignored(src, info.rule_id) or src.lstrip().startswith(("#", "//")):
            continue
        f = make(info, path, line)
        if m.lastgroup == "run":
            flag = re.search(r"\bshell\s*=\s*True\b", _bracketed(text, m.start(), "("))
            if not flag:
                continue
            last = _line(text, m.start() + flag.start())
            f.end_line = last if last > line else None
        yield f
    built = {}                                          # line of the call -> where its command has a value put into it
    for m in [*js.finditer(text), *_promised_exec(text)] if not path.endswith((".py", ".pyi", ".go")) else ():
        joined = re.compile(r"[^)\n]*\+").match(text, m.end())
        end = _template_value(text, m.end()) if text.startswith("`", m.end()) else joined and joined.end()
        if end:
            built.setdefault(_line(text, m.start()), (m.start(), end))
    for start, end in built.values():
        for f in _report_spans(info, path, text, lines, [start], ""):
            last = _line(text, end)
            f.end_line = last if last > f.line else None
            yield f
    calls = {_line(text, m.start()): m.start() for m in go.finditer(text)}
    yield from _report_spans(info, path, text, lines, calls.values(), "")


def _promised_exec(text: str) -> list[re.Match[str]]:
    """Calls of exec by the name that a file gives its promise form: const execAsync = promisify(exec)."""
    names = set(re.findall(r"(?<![\w$.])([\w$]+)\s*=\s*(?:\w+\.)?promisify\(\s*(?:\w+\.)?exec\s*\)", text))
    return [m for m in re.finditer(r"(?<![\w$.])([\w$]+)\(\s*", text) if m.group(1) in names] if names else []


RUNNERS = ("run", "call", "Popen", "check_output", "check_call")
ALWAYS_A_SHELL = {"os": ("system", "popen"), "subprocess": ("getoutput", "getstatusoutput"), "asyncio": ("create_subprocess_shell",)}


def _imported(text: str, module: str) -> tuple[set[str], dict[str, str]]:
    """How a Python file reaches `module`: the names the module goes by (import subprocess as sp), always its own, and
    the names its functions were imported under (from subprocess import run as launch gives launch -> run)."""
    modules, functions = {module}, {}
    for m in re.finditer(r"^[ \t]*import[ \t]+([^\n#;]+)", text, re.M):
        for part in m.group(1).split(","):
            words = part.split()
            if words[:1] == [module] and len(words) == 3 and words[1] == "as":
                modules.add(words[2])
    for m in re.finditer(rf"^[ \t]*from[ \t]+{re.escape(module)}[ \t]+import[ \t]*(\([^()]*\)|[^\n#;]+)", text, re.M):
        for part in re.sub(r"#[^\n]*|[()\\]", "", m.group(1)).split(","):
            words = part.split()
            if words and words[-1].isidentifier():
                functions[words[-1]] = words[0]
    return modules, functions


def _shell_calls(text: str):
    """Calls that hand a string to a shell: subprocess's runners (group "run", which still need shell=True) and
    the calls that always start one, os.system and os.popen, subprocess.getoutput and asyncio's (group "sh")."""
    imported = {module: _imported(text, module) for module in ALWAYS_A_SHELL}
    sub, sub_names = imported["subprocess"]
    bare_run = [n for n, fn in sub_names.items() if fn in RUNNERS]
    bare_sh = [n for module, (_, names) in imported.items() for n, fn in names.items() if fn in ALWAYS_A_SHELL[module]]
    alt = lambda names: "|".join(map(re.escape, sorted(names)))   # noqa: E731
    always = [rf"(?:{alt(names)})\.(?:{alt(ALWAYS_A_SHELL[module])})" for module, (names, _) in imported.items()]
    parts = [rf"(?P<run>\b(?:{alt(sub)})\.(?:{'|'.join(RUNNERS)})\()", rf"(?P<sh>\b(?:{'|'.join(always)})\()"]
    if bare_run:
        parts[0] = parts[0][:-1] + rf"|(?<![\w.])(?<!def )(?:{alt(bare_run)})\()"
    if bare_sh:
        parts[1] = parts[1][:-1] + rf"|(?<![\w.])(?<!def )(?:{alt(bare_sh)})\()"
    return re.finditer("|".join(parts), text)


@rule("ACR-APP-003", "Dynamic code execution", Severity.HIGH, "app-security", PY + JS,
      fix="Remove eval/exec/new Function. Parse data with a real parser (json.loads, ast.literal_eval) instead.")
def dynamic_exec(path, text, lines):
    pat = re.compile(r"(?<![\w.])(?<!\bdef )(eval|exec)\(")
    if not path.endswith((".py", ".pyi")):
        # JavaScript has no exec: a bare one is child_process's, which starts a program and is ACR-APP-002's to judge
        yield from line_matches(dynamic_exec.info, path, lines, re.compile(r"(?<![\w.$])eval\(|\bnew Function\("))
        return
    # A Python file can give the names its own meaning (`from inspect_ai import eval`, `def exec(...)`), and a
    # docstring or message can show a call without making one: neither runs the builtin.
    own = _rebound_builtins(text)
    strings = _python_strings(text)
    starts = [0]
    for line in text.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    for i, src in enumerate(lines, start=1):
        if ignored(src, dynamic_exec.info.rule_id) or src.lstrip().startswith("#"):
            continue
        offset = starts[i - 1]
        for m in pat.finditer(src):
            if m.group(1) in own or _within(strings, offset + m.start()):
                continue
            yield make(dynamic_exec.info, path, i, "")
            break


def _rebound_builtins(text: str) -> set[str]:
    """`eval` and `exec` when the file imports, defines or assigns a name of its own, so a bare call is not the builtin.
    A method of that name is only reached through its object, and `from pkg.eval import run` binds run."""
    names = {m.group(1) or m.group(2) for m in
             re.finditer(r"^(?![ \t]+(?:async\s+)?def\s+\w+\s*\(\s*(?:self|cls)\b)[ \t]*(?:async\s+)?def\s+(eval|exec)\b"
                         r"|^[ \t]*(eval|exec)\s*=[^=]", text, re.MULTILINE)}
    for m in re.finditer(r"^[ \t]*(?:from\s+[\w.]+\s+)?import\s*(\([^()]*\)|(?:[^\n\\]|\\.)*)", text, re.MULTILINE | re.DOTALL):
        for item in re.sub(r"#[^\n]*|[()\\]", "", m.group(1)).split(","):
            bound = item.split(";")[0].split()             # name, or name as other
            names |= {"eval", "exec"} & set(bound[-1:])
    return names


@rule("ACR-APP-004", "Unsafe deserialisation", Severity.HIGH, "app-security", PY,
      fix="Use yaml.safe_load / json; never unpickle data that can come from outside the process. For models, prefer "
          "safetensors or ONNX over pickle-based joblib/.pkl files.",
      references=["https://cwe.mitre.org/data/definitions/502.html"])
def unsafe_deserialise(path, text, lines):
    # Under whatever name the file gave the module or its functions: import pickle as pkl, from pickle import loads.
    # joblib and pandas pickles run arbitrary code on load as well.
    spans = [m.start() for module, functions in PICKLES.items() for m in _calls_to(text, module, functions)]
    # These two depend on an argument, which can come after a nested call or on a later line: yaml.load(open(p), Loader=...)
    spans += [m.start() for m in _calls_to(text, "numpy", ("load",), "np")
              if re.search(r"\ballow_pickle\s*=\s*True\b", _bracketed(text, m.start(), "("))]
    # ruamel.yaml's `yaml = YAML()` is safe or round-trip unless told otherwise, and its load takes no Loader
    if not RUAMEL.search(text):
        safe = _safe_loaders(text)
        for m in _calls_to(text, "yaml", ("load", "load_all")):
            call = _bracketed(text, m.start(), "(")
            if not re.search(r"SafeLoader|BaseLoader", call) and safe.isdisjoint(re.findall(r"[=,]\s*(\w+)\s*(?=[,)])", call)):
                spans.append(m.start())
    strings = _python_strings(text)
    spans = [pos for pos in spans if not _within(strings, pos)]
    first = {_line(text, pos): pos for pos in sorted(spans, reverse=True)}          # one finding for a line
    yield from _report_spans(unsafe_deserialise.info, path, text, lines, sorted(first.values()), "")


PICKLES = {"pickle": ("load", "loads", "Unpickler"), "cPickle": ("load", "loads", "Unpickler"), "_pickle": ("load", "loads", "Unpickler"),
           "dill": ("load", "loads", "Unpickler"), "joblib": ("load",), "pandas": ("read_pickle",), "pd": ("read_pickle",),
           "yaml": ("unsafe_load", "unsafe_load_all"), "shelve": ("open",)}       # a shelf unpickles what is read from it


SAFE_LOADER = r"(?:\w+\.)?C?(?:Safe|Base)Loader\b"


def _safe_loaders(text: str) -> set[str]:
    """What the file calls a safe YAML loader of its own: a class made from one, or the C loader under another name, which
    PyYAML's documentation imports with the Python one to fall back on. A name that is also given another loader is not one."""
    named = re.finditer(rf"^[ \t]*class[ \t]+(\w+)\([ \t]*{SAFE_LOADER}|\bC?(?:Safe|Base)Loader[ \t]+as[ \t]+(\w+)"
                        rf"|^[ \t]*(\w+)[ \t]*=[ \t]*(?:getattr\([^()\n]*[ \t])?{SAFE_LOADER}", text, re.M)
    other = re.findall(r"\bC?(?:Full|Unsafe)?Loader[ \t]+as[ \t]+(\w+)", text)
    return {next(filter(None, m.groups())) for m in named} - set(other)


def _calls_to(text: str, module: str, functions: tuple[str, ...], *usual: str):
    """Calls to a module's functions, by the names the file imported either under (and `usual` ones for the module)."""
    modules, names = _imported(text, module)
    bare = [n for n, fn in names.items() if fn in functions]
    alt = lambda parts: "|".join(map(re.escape, sorted(parts)))   # noqa: E731
    pattern = rf"\b(?:{alt(modules | set(usual))})\.(?:{alt(functions)})\("
    if bare:
        pattern += rf"|(?<![\w.])(?<!def )(?:{alt(bare)})\("
    return re.finditer(pattern, text)


RUAMEL = re.compile(r"""^[ \t]*yaml\s*=\s*(\w+\.)*YAML\((?![^)\n]*["']unsafe["'])""", re.M)


# A setting given its value: DEBUG = True in a module or a class, app.config["DEBUG"] = True, or "DEBUG": True in a dict.
SET = r"(?:[\"']\])?[\"']?\s*[=:]\s*"


@rule("ACR-APP-005", "TLS certificate verification disabled", Severity.MEDIUM, "app-security", PY + JS + GO,
      fix="Keep verification on. If a private CA is needed, point the client at that CA bundle (RootCAs in Go) instead.")
def tls_off(path, text, lines):
    """Tests talk to self-signed servers of their own; verification off there is the norm, not the bug."""
    if _is_test(path):
        return
    # requests' and httpx's verify, the Kubernetes client's verify_ssl, Elasticsearch's verify_certs; the ssl module's own
    # verify_mode, and urllib3's cert_reqs, which takes its name as a string too
    pat = re.compile(r"(?<!\w)(?P<name>\w*verify(?:_ssl|_tls|_certs?)?)\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED" + SET + r"['\"]?0|ssl\._create_unverified_context"
                     r"|(?:\b(?:verify_mode\s*|cert_reqs)|\.cert_reqs\s*)=\s*['\"]?(?:ssl\.)?CERT_NONE\b"
                     r"|InsecureSkipVerify:\s*true\b|\.InsecureSkipVerify\s*=\s*true\b|grpc\.WithInsecure\(\)"
                     r"|\bTCPConnector\([^()\n]{0,200}\bssl\s*=\s*False\b")                         # aiohttp's; a database's ssl=False is no TLS at all
    # skip_verify=False leaves verification on, and jwt.decode's verify is about the token (ACR-APP-008).
    jwt = [(m.start(), m.start() + len(_bracketed(text, m.start(), "("))) for m in re.finditer(r"\bjwt\.decode\(", text)]
    on = {_line(text, m.start()) for m in pat.finditer(text)
          if not m.group("name") or not (NEGATED.search(m.group("name")) or any(a <= m.start() < b for a, b in jwt))}
    yield from (f for f in _code_matches(tls_off.info, path, text, lines, pat) if f.line in on)


NEGATED = re.compile(r"(?i)skip|disable|insecure|bypass|without|(?:^|_)(?:no|not|dont)_")


@rule("ACR-APP-006", "Debug mode enabled in application code", Severity.MEDIUM, "app-security", PY,
      fix="Drive debug from configuration that is off by default; never ship debug=True.")
def debug_on(path, text, lines):
    # asyncio's debug mode logs slow callbacks; it serves nobody a debugger.
    yield from _calls_with(debug_on.info, path, text, lines, r"(?<!\basyncio)\.run\(", r"\bdebug\s*=\s*True\b")
    # and as Flask sets it on the application: app.debug = True, app.config["DEBUG"] = True; a test client shows nobody a debugger
    flask = "" if _is_test(path) else r"|\bapp(?:lication)?\.(?:debug|config\[[\"']DEBUG[\"']\])\s*=\s*True\b"
    yield from _code_matches(debug_on.info, path, text, lines, re.compile(r"^\s*DEBUG\s*=\s*True\b" + flask))


@rule("ACR-APP-007", "Weak hash used for security", Severity.LOW, "app-security", PY + JS + GO,
      fix="Use SHA-256+ for integrity, and bcrypt/scrypt/argon2 for passwords (Go: crypto/sha256, golang.org/x/crypto/bcrypt).")
def weak_hash(path, text, lines):
    """Go: md5.New(), md5.Sum(...), sha1.New(), sha1.Sum(...). Tests hash fixtures and are skipped; a cache key or an
    ETag built with md5 is reported like Python's, since the rule cannot tell it from a signature."""
    if path.endswith((".py", ".pyi")):
        yield from _weak_python_hash(path, text, lines)
        return
    if path.endswith(".go") and _is_test(path):
        return
    pat = re.compile(r"createHash\(\s*['\"`](?i:md5|sha-?1)['\"`]|\b(md5|sha1)\.(New|Sum)\(")   # acr:ignore[ACR-APP-007]
    yield from _code_matches(weak_hash.info, path, text, lines, pat)


WEAK_HASH_NAME = re.compile(r"""\(\s*(?:name\s*=\s*)?["'](?:md5|sha-?1)["']""", re.I)


def _weak_python_hash(path, text, lines):
    """hashlib.md5(...), the same by the name the file imported it under, and hashlib.new("md5", ...)."""
    calls = [m.start() for m in _calls_to(text, "hashlib", ("md5", "sha1"))]
    calls += [m.start() for m in _calls_to(text, "hashlib", ("new",)) if WEAK_HASH_NAME.match(text, m.end() - 1)]
    strings = _python_strings(text) if calls else []
    # Python's own way to say a digest is a cache key or a checksum, not security: hashlib.md5(data, usedforsecurity=False)
    used = [pos for pos in sorted(calls) if not _within(strings, pos)
            and not re.search(r"\busedforsecurity\s*=\s*False\b", _bracketed(text, pos, "("))]
    first = {_line(text, pos): pos for pos in reversed(used)}                       # one finding for a line
    yield from _report_spans(weak_hash.info, path, text, lines, sorted(first.values()), "")


@rule("ACR-APP-008", "JWT accepted without verifying its signature or expiry", Severity.CRITICAL, "app-security", PY + JS + GO,
      fix="Always verify: pass the key and an explicit algorithms list (never 'none'), and keep expiry checks on. In Go, "
          "never enable the none signing method outside a test.",
      references=["https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"])
def jwt_unverified(path, text, lines):
    """Go (golang-jwt): accepting or minting alg=none tokens, through the library's unsafe none-signature escape hatch
    or its none signing method, outside a test. Parsing a token without verifying it is not reported: Argo CD does it
    seventeen times to read a verified token's own claims (expiry, subject), which is inspection, not acceptance."""
    pat = re.compile(r"""["']verify_signature["']\s*:\s*False|["']verify_exp["']\s*:\s*False"""
                     r"""|algorithms\s*[:=]\s*\[[^\]]*["']none["']|ignoreExpiration\s*:\s*true|\bjwt\.decode\(\s*\w+\s*\)"""   # acr:ignore[ACR-APP-008]
                     r"""|UnsafeAllowNoneSignatureType|jwt\.SigningMethodNone\b""", re.I)   # acr:ignore[ACR-APP-008]
    if path.endswith(".go") and _is_test(path):
        return
    yield from line_matches(jwt_unverified.info, path, lines, pat)
    if path.endswith((".py", ".pyi")):
        yield from _calls_with(jwt_unverified.info, path, text, lines, r"\bjwt\.decode\(", r"\bverify\s*=\s*False\b")


# A response header given its value, by a call, in an object or through brackets: ("Name", "x"), "Name": "x", ["Name"] = "x".
HEADER = r"[\"'](?:\]\s*=|\s*[,:])\s*"


@rule("ACR-APP-009", "CORS allows any origin together with credentials", Severity.HIGH, "app-security", PY + JS + GO,
      fix="List the exact trusted origins. Never combine a wildcard or reflected origin with credentials (cookies, auth headers).",
      references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"])
def cors_wildcard(path, text, lines):
    """Go: rs/cors with every origin allowed, gin-contrib's allow-all flag, or the two response headers written by hand
    with a wildcard and credentials on. Browsers refuse that pair, but a server that reflects the Origin header
    instead is the usual next step, so the intent is what is reported. Not in a test, whose servers no browser visits."""
    if _is_test(path):
        return
    creds = re.compile(r"allow_credentials\s*=\s*True|supports_credentials\s*=\s*True|credentials\s*:\s*true"
                       r"|AllowCredentials:\s*true|Access-Control-Allow-Credentials" + HEADER + r"[\"']?true", re.I)
    if not creds.search(text):
        return
    wildcard = re.compile(r"""(?i:origins)\s*(?::[^=\n]{1,80})?=\s*\[\s*["']\*["']|origins\s*=\s*["']\*["']|origin\s*:\s*(["']\*["']|true\b)"""
                          r"""|CORS\([^)]*resources\s*=\s*\{[^}]*["']origins["']\s*:\s*["']\*["']"""
                          r"""|AllowedOrigins:\s*\[\]string\{\s*"\*"|AllowAllOrigins:\s*true|Access-Control-Allow-Origin""" + HEADER + r"""["']\*["']""")   # acr:ignore[ACR-APP-009]
    yield from line_matches(cors_wildcard.info, path, lines, wildcard)
    # Flask-CORS answers every origin with its own name unless the call or the application's settings list them
    if path.endswith((".py", ".pyi")) and not re.search(r"\bCORS_(?:ORIGINS|RESOURCES)\b", text):
        yield from _calls_with(cors_wildcard.info, path, text, lines, r"(?<![\w.])CORS\(",
                               r"(?s)\A(?!.*(?:\borigins\b|\bresources\b|\*\*)).*\bsupports_credentials\s*=\s*True\b")


@rule("ACR-APP-010", "Predictable random numbers used for a secret value", Severity.MEDIUM, "app-security", PY + JS + GO,
      fix="Use a CSPRNG: secrets.token_urlsafe() / secrets.choice() in Python, crypto.randomUUID() or "
          "crypto.getRandomValues() in JavaScript, crypto/rand in Go. random, Math.random and math/rand can be "
          "predicted from earlier outputs.",
      references=["https://cwe.mitre.org/data/definitions/338.html"])
def weak_random(path, text, lines):
    """The value itself must be random: api_key=key, seed=random.randint(...) draws a seed. And the name must be a
    secret's: a count of a model's tokens, or a footprint (which has otp in it), is not."""
    draw = r"\brandom\.(?:random|randint|choice|choices|randrange|getrandbits|sample)\(|\bMath\.random\(\)"
    # Go: only math/rand's package functions; crypto/rand has Read and Int too, so a file that imports it is left alone
    if path.endswith(".go"):
        if '"math/rand"' not in text or '"crypto/rand"' in text:
            return
        draw = r"\brand\.(?:Int|Intn|Int31|Int31n|Int63|Int63n|Uint32|Uint64|Float64|Read|Perm|Shuffle)\("
    found = re.compile(draw)
    for f in line_matches(weak_random.info, path, lines, found):
        src = lines[f.line - 1]
        if any(not MODEL_TOKENS.fullmatch(m.group("name")) and found.search(_value(src, m.end())) for m in SECRET_NAME.finditer(src)):
            yield f
    # token = "".join( with the draw on a line below, which is how a formatter breaks the usual one-liner
    for m in SECRET_NAME.finditer(text) if path.endswith((".py", ".pyi")) else ():
        joined = JOIN.match(text, m.end())
        if joined and not MODEL_TOKENS.fullmatch(m.group("name")):
            call = _bracketed(text, joined.end() - 1, "(")
            drawn = found.search(call)
            if drawn and "\n" in call[:drawn.start()]:
                yield from _report_spans(weak_random.info, path, text, lines, [m.start()], "")


JOIN = re.compile(r"""\s*["'][^"'\n]*["']\.join\(""")

# A name that holds a secret, up to the = or : that gives it its value (:= in Go), not the == of a comparison.
# The whole word is looked past first: one with no = or : after it is no name, however often it says token.
SECRET_NAME = re.compile(r"""(?i)\b(?=\w+["']?\s*[:=])(?P<name>\w*(?:token|secret|passw|nonce|(?<![a-z])otp|(?-i:Otp|OTP)|salt|session_?id|csrf|api_?key|reset_?code|"""
                         r"""verification_?code)\w*)["']?\s*(?::=|:(?!=)[^=\n,(){}\[\]]*=(?!=)|[:=](?!=))""")
# What a language model reads and writes: num_tokens, max_tokens, token_count, token_ids, prompt_tokens, tokenizer.
MODEL_TOKENS = re.compile(r"(?i)(?!.*(?:auth|access|csrf|refresh|reset|session|bearer|secret|api))"
                          r"(?:(?:.*_)?(?:num|max|min|n|total)_?tokens?|.*tokens?_?(?:count|ids?|len|length|limit|budget|index|num|size)s?|"
                          r"(?:(?:prompt|completion|input|output|generated|new|context|target|draft)_)?tokens|.*tokeni[sz].*)")


def _value(src: str, start: int) -> str:
    """The expression that starts at `start`, up to the comma, bracket or end of line that ends it."""
    depth, i = 0, start
    while i < min(len(src), start + 2000):
        if src[i] in "\"'" and (end := _string_end(src, i)):
            i = end
            continue
        depth += (src[i] in "([{") - (src[i] in ")]}")
        if depth < 0 or (depth == 0 and src[i] in ",;"):
            break
        i += 1
    return src[start:i]


@rule("ACR-APP-011", "XML parser resolves external entities (XXE)", Severity.HIGH, "app-security", PY + JS,
      fix="Parse untrusted XML with defusedxml (Python) or with entity expansion and network access off "
          "(lxml: resolve_entities=False, no_network=True; libxmljs: noent: false).",
      references=["https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html"])
def xxe(path, text, lines):
    pat = re.compile(r"resolve_entities\s*=\s*True|no_network\s*=\s*False|feature_external_(ges|pes)\s*,\s*(True|1)\b"
                     r"|\bnoent\s*:\s*true\b")
    yield from _code_matches(xxe.info, path, text, lines, pat)


@rule("ACR-APP-012", "Redirect to a URL taken straight from the request (open redirect)", Severity.MEDIUM, "app-security",
      PY + JS + GO,
      fix="Redirect only to relative paths or an allow-list of hosts (e.g. url_has_allowed_host_and_scheme in Django); "
          "otherwise attackers use your domain to send users to phishing pages.",
      references=["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"])
def open_redirect(path, text, lines):
    pat = re.compile(r"\b(redirect|HttpResponseRedirect|RedirectResponse)\(\s*(?:self\.)?request\.(args|GET|POST|form|values|query_params)\b"
                     r"|\bres\.redirect\(\s*(\d{3}\s*,\s*)?req\.(query|params|body)[.\[]"
                     r"|\bhttp\.Redirect\(\s*\w+,\s*\w+,\s*(r|req|request)\.(URL\.Query\(\)\.Get|FormValue|PostFormValue|URL\.Query\(\)\[)"
                     r"|\bc\.Redirect\(\s*[\w.]+,\s*c\.(Query|Param|PostForm|DefaultQuery)\(")
    yield from line_matches(open_redirect.info, path, lines, pat)


@rule("ACR-APP-013", "File path taken straight from the request (path traversal)", Severity.HIGH, "app-security", PY + JS + GO,
      fix="Resolve the path under a fixed base directory and reject anything that escapes it (or look files up by id); "
          "Flask's send_from_directory and Express's sendFile({ root }) do this for you.",
      references=["https://owasp.org/www-community/attacks/Path_Traversal"])
def path_traversal(path, text, lines):
    # Joined to a directory it still says ../..: open(os.path.join(UPLOADS, request.args["name"])).
    pat = re.compile(r"\b(open|send_file|FileResponse|os\.remove|os\.unlink|shutil\.rmtree)\(\s*(os\.path\.join\([^()\n]*,\s*)?(f[\"'][^\"']*\{\s*)?(?:self\.)?request\."
                     r"(args|GET|POST|form|values|query_params|files)\b"
                     r"|\b(res\.(sendFile|download)|(?:fs(?:\.promises)?|fsPromises|fsp)\.(?:(?:readFile|writeFile|appendFile|unlink)(?:Sync)?|createReadStream|createWriteStream))\(\s*"
                     r"(path\.(join|resolve)\([^()\n]*,\s*)?(`[^`]*\$\{\s*)?req\.(query|params|body)[.\[]"
                     # Go: a file call or a path join whose argument is read from the request or the route
                     r"|\b(os\.(Open|ReadFile|Remove|RemoveAll|Create|WriteFile|Stat)|http\.ServeFile|filepath\.Join|path\.Join)\([^\n]*?"
                     r"((r|req|request)\.(URL\.Query\(\)\.Get|FormValue|PostFormValue|PathValue)\(|mux\.Vars\(|chi\.URLParam\(|"
                     r"c\.(Param|Query|PostForm)\()"
                     # the request's own path; Clean of a path that starts at / leaves no .. in it, and path.Join is for URLs
                     r"|\b(os\.(Open|ReadFile|Remove|RemoveAll|Create|WriteFile|Stat)|filepath\.Join)\((?:(?!Clean\()[^\n]){0,200}?\b(r|req|request)\.URL\.Path\b(?!\.)")
    yield from line_matches(path_traversal.info, path, lines, pat)


@rule("ACR-APP-014", "Deprecated SSL/TLS protocol version allowed", Severity.MEDIUM, "app-security", PY + JS + GO,
      fix="Use the library default (ssl.create_default_context(), Node's defaults) or require TLS 1.2+: "
          "ctx.minimum_version = ssl.TLSVersion.TLSv1_2 / minVersion: 'TLSv1.2'.",
      references=["https://datatracker.ietf.org/doc/html/rfc8996"])
def weak_tls(path, text, lines):
    """Go: a MinVersion of tls.VersionSSL30, VersionTLS10 or VersionTLS11. A tls.Config with no MinVersion is fine:
    since Go 1.22 both clients and servers default to TLS 1.2. Tests pin old versions to test the rejection of them."""
    pat = re.compile(r"\bssl\.PROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1)\b|\bTLSVersion\.(SSLv3|TLSv1|TLSv1_1)\b"
                     r"|\bminVersion\s*:\s*['\"](TLSv1|TLSv1\.1)['\"]|\bsecureProtocol\s*:\s*['\"](SSLv2|SSLv3|TLSv1|TLSv1_1)_method"
                     r"|\bMinVersion(?::|\s*=)\s*tls\.(VersionSSL30|VersionTLS10|VersionTLS11)\b")
    if path.endswith(".go") and _is_test(path):
        return
    yield from _code_matches(weak_tls.info, path, text, lines, pat)


@rule("ACR-APP-015", "Session or auth cookie without Secure or HttpOnly", Severity.MEDIUM, "app-security", PY + JS + GO,
      fix="Keep Secure (HTTPS only) and HttpOnly (no JavaScript access) on session and auth cookies, plus SameSite=Lax or Strict.",
      references=["https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#cookies"])
def insecure_cookie(path, text, lines):
    """Go: an http.Cookie literal whose Name says session, auth, token, sid or jwt and which does not set both Secure
    and HttpOnly to true (Go's zero values are false, so leaving them out is leaving them off). Tests are skipped."""
    pat = re.compile(r"\b(SESSION|CSRF)_COOKIE_(SECURE|HTTPONLY)" + SET + r"False\b|\bhttpOnly\s*:\s*false\b")
    yield from line_matches(insecure_cookie.info, path, lines, pat)
    if path.endswith((".py", ".pyi")):
        yield from _calls_with(insecure_cookie.info, path, text, lines, r"\bset_cookie\(", r"\b(secure|httponly)\s*=\s*False\b")
    if path.endswith(".go") and not _is_test(path):
        spans = []
        for m in re.finditer(r"\bhttp\.Cookie\{", text):
            body = _bracketed(text, m.start(), "{")
            if not re.search(r"\bName:\s*\"[^\"]*(session|auth|token|sid|jwt)[^\"]*\"", body, re.I):
                continue
            missing = [f for f in ("Secure", "HttpOnly") if not re.search(rf"\b{f}:\s*true\b", body)]
            if missing:
                spans.append((m.start(), " and ".join(missing) + " not set to true."))
        for start, detail in sorted(spans):
            yield from _report_spans(insecure_cookie.info, path, text, lines, [start], detail)


@rule("ACR-APP-016", "Regular expression built from request input (ReDoS)", Severity.MEDIUM, "app-security", PY + JS,
      fix="Escape user input before putting it in a pattern (re.escape / a library such as escape-string-regexp), or use "
          "plain substring matching; a crafted pattern can pin a CPU for minutes.",
      references=["https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS"])
def regex_injection(path, text, lines):
    pat = re.compile(r"\bre\.(compile|search|match|fullmatch|findall|sub|split)\(\s*(f[\"'][^\"']*\{\s*)?(?:self\.)?request\."
                     r"(args|GET|POST|form|values|query_params|json)\b"
                     r"|\bnew RegExp\(\s*(`[^`]*\$\{\s*)?req\.(query|params|body)[.\[]")
    yield from line_matches(regex_injection.info, path, lines, pat)


@rule("ACR-APP-017", "Django accepts any Host header (ALLOWED_HOSTS wildcard)", Severity.MEDIUM, "app-security", PY,
      fix="List the real hostnames (ALLOWED_HOSTS = [\"api.example.com\"]); with \"*\", forged Host headers poison "
          "password-reset links and caches.",
      references=["https://docs.djangoproject.com/en/stable/ref/settings/#allowed-hosts"])
def django_allowed_hosts(path, text, lines):
    # the list may be typed, and is often written one host to a line
    for m in re.finditer(r"^[ \t]*ALLOWED_HOSTS[ \t]*(?::[^=\n]+)?=\s*(?=[\[(])", text, re.M):
        listed = _bracketed(text, m.end(), text[m.end()])
        star = re.search(r"""["']\*["']""", re.sub(r"#[^\n]*", lambda c: " " * len(c.group(0)), listed))
        if star:
            yield from _report_spans(django_allowed_hosts.info, path, text, lines, [m.end() + star.start()], "")


@rule("ACR-APP-018", "CSRF protection turned off", Severity.MEDIUM, "app-security", PY,
      fix="Keep CSRF checks on for cookie-authenticated endpoints. Exempt only endpoints that authenticate every request "
          "with a token header (not a cookie), and say so in a comment.",
      references=["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"])
def csrf_off(path, text, lines):
    """A test client posts forms without a token, so a test turns the check off for itself."""
    if _is_test(path):
        return
    # a class-based view takes the decorator through method_decorator, alone or in a list
    pat = re.compile(r"^\s*@csrf_exempt\b|^\s*@method_decorator\(\s*[\[(]?[^)\]]*\bcsrf_exempt\b|\bWTF_CSRF_(?:ENABLED|CHECK_DEFAULT)" + SET + r"False\b")
    yield from line_matches(csrf_off.info, path, lines, pat)


@rule("ACR-APP-019", "ECDSA private key handled through big.Int arithmetic on its D field", Severity.MEDIUM,
      "app-security", GO,
      fix="Encode and validate keys with `PrivateKey.Bytes()` and build them with `ecdsa.ParseRawPrivateKey` "
          "(Go 1.25+), which check the scalar without big.Int operations whose timing depends on the key.",
      references=["https://pkg.go.dev/crypto/ecdsa#PrivateKey.Bytes",
                  "https://pkg.go.dev/crypto/ecdsa#ParseRawPrivateKey"])
def ecdsa_scalar_big_int(path, text, lines):
    """big.Int is not constant time: comparing, measuring or re-encoding a private scalar with it can leak the key
    through timing, and setting D by hand skips the checks the key constructors make."""
    calls = r"\.D\.(Cmp|CmpAbs|BitLen|Bits|Bytes|FillBytes|Sign|Text|String|Int64|Uint64)\(|\.D\s*=[^=]"
    if '"crypto/ecdsa"' in text:
        pat = re.compile(calls)
    else:
        # The key can come from another package (a wrapper type embedding *ecdsa.PrivateKey), so outside files that
        # import crypto/ecdsa only a receiver named like a key counts.
        pat = re.compile(r"\b\w*(?:[Kk]ey|[Pp]riv|[Ss]igner)\w*(?:\.PrivateKey)?(?:" + calls + ")")
    yield from line_matches(ecdsa_scalar_big_int.info, path, lines, pat)



_is_test = is_test


@functools.lru_cache(maxsize=2)      # several rules read the same file in turn
def _python_strings(text: str) -> list[tuple[int, int]]:
    """Character spans of string literals (docstring examples included), or none if the file doesn't tokenize."""
    starts = [0]
    for line in text.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    kinds = {tokenize.STRING} | {getattr(tokenize, k) for k in ("FSTRING_START", "FSTRING_MIDDLE") if hasattr(tokenize, k)}
    try:
        return [(starts[tok.start[0] - 1] + tok.start[1], starts[tok.end[0] - 1] + tok.end[1])
                for tok in tokenize.generate_tokens(io.StringIO(text).readline) if tok.type in kinds]
    except (tokenize.TokenError, SyntaxError, IndentationError):
        return []


JS_FILES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
# A comment, a string on one line, or a character that changes what the ones after it mean.
JS_TOKEN = re.compile(r"""//[^\n]*|[/"'`{}]""")
JS_STRING = {q: re.compile(rf"{q}(?:[^{q}\\\n]|\\[\s\S])*{q}") for q in "\"'"}
# After one of these, or return, a slash opens a regular expression, whose quotes are text; after a name or a ) it divides.
JS_REGEX = re.compile(r"(?:(?<=[(,=:\[!&|?;])|(?<=\breturn))\s{0,20}/(?![*/])(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.){1,200}\]){1,200}/")
JS_TEMPLATE = re.compile(r"\\[\s\S]|`|\$\{")


@functools.lru_cache(maxsize=2)
def _js_strings(text: str) -> list[tuple[int, int]]:
    """Character spans of the string and template literals of a JavaScript or TypeScript file, without the code in a
    template's ${...}; none if a template never closes, since then the file was not read right."""
    spans: list[tuple[int, int]] = []
    templates: list[int] = []                           # for each ${ that is open, the braces open around it
    unclosed = {'"': 0, "'": 0}                         # up to where a quote is known to open nothing
    i = braces = 0
    while m := JS_TOKEN.search(text, i):
        i, char = m.start(), m.group()
        if char == "/":
            if text.startswith("/*", i):
                end = text.find("*/", i + 2)
                i = end + 2 if end >= 0 else len(text)
            else:
                spaces = len(text[max(0, i - 20):i]) - len(text[max(0, i - 20):i].rstrip())
                regex = JS_REGEX.match(text, i - spaces)
                i = regex.end() if regex else i + 1
        elif char in unclosed:
            string = JS_STRING[char].match(text, i) if i >= unclosed[char] else None
            if string:
                spans.append(string.span())
            elif i >= unclosed[char]:
                line_end = text.find("\n", i)
                unclosed[char] = line_end if line_end >= 0 else len(text)
            i = string.end() if string else i + 1
        elif char == "{":
            i, braces = i + 1, braces + 1
        elif char == "`" or char == "}" and templates and templates[-1] == braces - 1:
            if char == "}":
                braces = templates.pop()
            start = i                                   # of a piece of a template's text, up to its end or the next ${
            i += 1
            while (m := JS_TEMPLATE.search(text, i)) and m.group()[0] == "\\":
                i = m.end()
            if not m:
                return []
            i = m.end()
            spans.append((start, i))
            if m.group() == "${":
                templates.append(braces)
                braces += 1
        elif char == "}":
            i, braces = i + 1, max(0, braces - 1)
        else:
            i = m.end()
    return spans if not templates else []


def _string_spans(path: str, text: str) -> list[tuple[int, int]]:
    """Where a Python, JavaScript or TypeScript file has string literals. Code that one shows is not run."""
    return _python_strings(text) if path.endswith((".py", ".pyi")) else _js_strings(text) if path.endswith(JS_FILES) else []


@functools.lru_cache(maxsize=2)
def _line_breaks(text: str) -> list[int]:
    return [m.start() for m in re.finditer("\n", text)]


def _line(text: str, pos: int) -> int:
    """The number of the line that holds `pos`."""
    return bisect.bisect_left(_line_breaks(text), pos) + 1


def _within(spans: list[tuple[int, int]], pos: int) -> bool:
    """`pos` is in one of the spans, which are in order and do not overlap."""
    i = bisect.bisect_right(spans, pos, key=lambda span: span[0])
    return i > 0 and pos < spans[i - 1][1]


CALL_CHARS = 10_000      # of a call, what is read
MARK = re.compile(r"[\"'()\[\]{}]")
CLOSES = {")": "(", "]": "[", "}": "{"}


@functools.lru_cache(maxsize=2)
def _structure(text: str) -> tuple[dict[int, int | None], dict[int, int]]:
    """Where each bracket that opens in `text` closes (None if it never does), and where each string ends, both just past
    the last character. A bracket inside a string is text. Read once for the file: a pull request can hold thousands of
    calls that never close, and looking for the end of each from its start takes minutes."""
    brackets: dict[int, int | None] = {}
    strings: dict[int, int] = {}
    opened: dict[str, list[int]] = {"(": [], "[": [], "{": []}
    no_string = {}                                      # up to where a quote is known to open nothing
    i = 0
    while m := MARK.search(text, i):
        i, char = m.start(), m.group()
        if char in "\"'":
            quote = char * 3 if text.startswith(char * 3, i) else char
            end = _string_end(text, i) if i >= no_string.get(quote, 0) else None
            if end:
                strings[i] = i = end
                continue
            if i >= no_string.get(quote, 0):
                line_end = text.find("\n", i)
                no_string[quote] = len(text) if len(quote) == 3 or line_end < 0 else line_end
        elif char in opened:
            brackets[i] = None
            opened[char].append(i)
        elif opened[CLOSES[char]]:
            brackets[opened[CLOSES[char]].pop()] = i + 1
        i += 1
    return brackets, strings


def _bracketed(text: str, start: int, open_: str) -> str:
    """Text from `start` (at or before an opening bracket) through its matching close, or as much as is read of a call."""
    at = text.find(open_, start)
    piece = text[start:start + CALL_CHARS]
    brackets, _ = _structure(text)
    if at in brackets:
        return piece[:(brackets[at] or len(text)) - start]
    # The call is inside a string, or an odd quote made it look so.
    piece = piece[:1000]
    return piece[:_structure.__wrapped__(piece)[0].get(at - start)]


def _code_matches(info, path, text, lines, pattern):
    """line_matches for a pattern that is code: in a Python file a docstring or a message that shows it runs nothing."""
    strings = _python_strings(text) if path.endswith((".py", ".pyi")) else []
    starts = [0]
    for line in lines if strings else ():
        starts.append(starts[-1] + len(line) + 1)
    for f in line_matches(info, path, lines, pattern):
        if not strings or not all(_within(strings, starts[f.line - 1] + m.start())
                                  for m in pattern.finditer(lines[f.line - 1])):
            yield f


def _own_arguments(text: str, start: int) -> str:
    """The text of the Python call at `start` less its strings, its comments and the arguments of the calls inside it."""
    brackets, strings = _structure(text)
    i = text.find("(", start)
    end = brackets.get(i) or len(text)
    out, i = [text[start:i + 1]], i + 1
    while i < end:
        m = MARK_OR_COMMENT.search(text, i, end)
        out.append(text[i:m.start() if m else end])
        if not m:
            break
        i = m.start()
        if m.group() == "#":
            i = text.find("\n", i, end)
        elif i in brackets:
            out.append(m.group())
            i = (brackets[i] or 0) - 1                  # to its close; one that never closes takes the rest with it
        elif i in strings:
            i = strings[i]
        else:
            out.append(m.group())
            i += 1
        if i < 0:
            break
    return "".join(out)


MARK_OR_COMMENT = re.compile(r"[\"'()\[\]{}#]")


def _calls_with(info, path, text, lines, call: str, argument: str):
    """A finding for each Python call that `call` opens and that has `argument` among its own arguments, on whatever
    line of the call and after whatever nested call. A string that shows such a call makes none."""
    strings = _python_strings(text)
    for m in re.finditer(call, text):
        line = _line(text, m.start())
        src = lines[line - 1]
        if _within(strings, m.start()) or ignored(src, info.rule_id) or src.lstrip().startswith("#"):
            continue
        if re.search(argument, _own_arguments(text, m.start())):
            whole = _bracketed(text, m.start(), "(")
            f = make(info, path, line)
            f.end_line = line + whole.count("\n") if "\n" in whole else None
            yield f


def _report_spans(info, path, text, lines, spans, detail):
    for pos in spans:
        line = _line(text, pos)
        src = lines[line - 1]
        if not ignored(src, info.rule_id) and not src.lstrip().startswith(("#", "//")):
            yield make(info, path, line, detail)


@rule("ACR-APP-020", "Go HTTP request sent without a timeout", Severity.LOW, "app-security", GO,
      fix="Give the client a `Timeout`, or build the request with `http.NewRequestWithContext` and a context from "
          "`context.WithTimeout`; `http.Get`, `http.Post` and `http.DefaultClient` have none.",
      references=["https://pkg.go.dev/net/http#Client", "https://cwe.mitre.org/data/definitions/400.html"])
def go_http_no_timeout(path, text, lines):
    """Go's default client waits forever: a server that accepts the connection and never answers holds the calling
    goroutine, and its connection, until the process exits."""
    if _is_test(path):
        return
    spans = [m.start() for m in re.finditer(r"\bhttp\.(Get|Head|Post|PostForm)\(", text)]
    # A request can carry a deadline, its own or its caller's, so the default client and bare clients only count in
    # files that never attach a context or deadline to one.
    if not re.search(r"\bcontext\.With(Timeout|Deadline)\(|\.SetDeadline\(|NewRequestWithContext\(|\.WithContext\(", text):
        spans += [m.start() for m in re.finditer(r"\bhttp\.DefaultClient\.(Do|Get|Head|Post|PostForm)\(", text)]
        spans += [m.start() for m in re.finditer(r"\bhttp\.Client\{", text)
                  if "Timeout:" not in _bracketed(text, m.start(), "{")]
    yield from _report_spans(go_http_no_timeout.info, path, text, lines, sorted(spans), "")


def _loops_over_requests(line: str) -> bool:
    """for requests in batches: and for i, requests in enumerate(batches):"""
    if "requests" not in line or not (loop := re.search(r"\bfor\s", line)):
        return False
    within = [m.start() for m in re.finditer(r"\bin\b", line)]
    return bool(within) and any(loop.end() <= m.start() < within[-1] for m in re.finditer(r"\brequests\b", line))


@rule("ACR-APP-021", "Python HTTP request sent without a timeout", Severity.LOW, "app-security", PY,
      fix="Pass `timeout=` (seconds, or a (connect, read) pair) to every `requests` call and to `urlopen`; both "
          "default to waiting forever.",
      references=["https://requests.readthedocs.io/en/latest/user/advanced/#timeouts",
                  "https://cwe.mitre.org/data/definitions/400.html"])
def py_http_no_timeout(path, text, lines):
    """requests and urllib have no default timeout, so one unresponsive server hangs the worker that called it."""
    if _is_test(path):
        return
    # A bare urlopen( is the imported function; .urlopen( is some other object's method (urllib3's pools have one).
    call = re.compile(r"\brequests\.(get|head|post|put|patch|delete|options|request)\(|\burllib\.request\.urlopen\("
                      r"|(?<![\w.])(?<!def )urlopen\(")
    strings = _python_strings(text)
    # A dict of the name, such as a container's resource requests, has a get method as well.
    dict_ = (re.search(r"\brequests\s*(?::[^=\n]+)?=(?!=)", text) or any(_loops_over_requests(line) for line in lines)
             or any(re.search(r"\brequests\b", m.group()) for m in re.finditer(r"\bdef\s+\w+\([^()]*", text))) \
        and not re.search(r"^[ \t]*(?:import\s[^\n]*|from\s[^\n]*\bimport\s[^\n]*)\brequests\b", text, re.M)
    spans = [m.start() for m in call.finditer(text)
             if not (dict_ and m.group(1)) and not TIMEOUT_SET.search(_own_arguments(text, m.start()))
             and not (m.group().endswith("urlopen(") and _third_is_timeout(_own_arguments(text, m.start())))
             and not _within(strings, m.start())]
    yield from _report_spans(py_http_no_timeout.info, path, text, lines, spans, "")


# timeout=None is how both libraries spell "wait forever".
TIMEOUT_SET = re.compile(r"\btimeout\s*=(?!\s*None\s*[,)])")


def _third_is_timeout(call: str) -> bool:
    """urlopen(url, data, timeout) takes it by position too; None there waits forever, as does leaving it out."""
    args = call.partition("(")[2].rstrip().removesuffix(")").split(",")
    return len(args) > 2 and not re.match(r"\s*(?:$|\*|None\s*$|\w+\s*=(?!=))", args[2])


@rule("ACR-APP-022", "Archive extracted without a path filter (zip slip)", Severity.MEDIUM, "app-security", PY,
      fix="Extract with `tar.extractall(path, filter=\"data\")` (Python 3.12+, backported to 3.8.17/3.9.17/3.10.12/3.11.4)"
          " and check each zip member's resolved path stays under the target before `ZipFile.extractall`. An archive "
          "member named `../../etc/cron.d/x` or a symlink out of the tree otherwise writes wherever it points.",
      references=["https://docs.python.org/3/library/tarfile.html#tarfile-extraction-filter",
                  "https://cwe.mitre.org/data/definitions/22.html"])
def archive_extract_unfiltered(path, text, lines):
    """Model and dataset downloads are archives from somewhere else; tarfile only refuses escaping members when asked."""
    if _is_test(path):
        return
    # extractall on anything; extract only on a receiver named like an archive (propagators and SQL functions have
    # extract methods too), and not pandas' Series.str.extractall, which takes a regular expression
    call = re.compile(r"(?<!\.str)\.extractall\(|\b\w*(?:tar|zip|archive|tf|zf)\w*\.extract\(", re.I)
    strings = _python_strings(text)
    spans = []
    for m in call.finditer(text):
        if _within(strings, m.start()):
            continue
        args = _bracketed(text, m.start(), "(")
        if re.search(r"\bfilter\s*=", args):
            continue
        # a member path checked against the target directory on the lines just above counts as filtered
        before = text[max(0, m.start() - 600):m.start()]
        if re.search(r"(realpath|resolve|abspath|commonpath|is_relative_to|startswith)\(", before):
            continue
        spans.append(m.start())
    yield from _report_spans(archive_extract_unfiltered.info, path, text, lines, spans, "")


@rule("ACR-APP-023", "Temporary file created by name, open to a race (mktemp)", Severity.MEDIUM, "app-security", PY + GO,
      fix="Create and open the file in one step: `tempfile.NamedTemporaryFile` / `mkstemp` / `TemporaryDirectory` in "
          "Python, `os.CreateTemp` / `os.MkdirTemp` in Go. A name picked first can be claimed by another process (or a "
          "symlink planted at it) before the file is opened, so the write lands where the attacker chose.",
      references=["https://cwe.mitre.org/data/definitions/377.html",
                  "https://docs.python.org/3/library/tempfile.html#tempfile.mktemp"])
def predictable_temp_file(path, text, lines):
    if _is_test(path):
        return
    pat = re.compile(r"\btempfile\.mktemp\(|\bos\.path\.join\(\s*(tempfile\.gettempdir\(\)|\"/tmp\"|'/tmp')\s*,\s*[\"']\w"
                     r"""|\bopen\(\s*[\"']/tmp/\w[^\"']*[\"']\s*,\s*[\"']w|\bfilepath\.Join\(os\.TempDir\(\),\s*"\w|\bos\.(Create|WriteFile)\("/tmp/\w""")
    yield from _code_matches(predictable_temp_file.info, path, text, lines, pat)


@rule("ACR-APP-024", "Go HTTP server with no request timeouts", Severity.MEDIUM, "app-security", GO,
      fix="Serve from an `http.Server` that sets `ReadHeaderTimeout` (and usually `ReadTimeout`, `WriteTimeout`, "
          "`IdleTimeout`): `http.ListenAndServe` and a server without them hold a connection open for as long as a "
          "slow client keeps sending headers, so a few hundred idle sockets exhaust the listener (Slowloris).",
      references=["https://pkg.go.dev/net/http#Server", "https://cwe.mitre.org/data/definitions/400.html"])
def go_server_no_timeouts(path, text, lines):
    if _is_test(path):
        return
    spans = [m.start() for m in re.finditer(r"\bhttp\.ListenAndServe(TLS)?\(", text)]
    spans += [m.start() for m in re.finditer(r"\bhttp\.Server\{", text)
              if not re.search(r"\b(ReadHeaderTimeout|ReadTimeout):", _bracketed(text, m.start(), "{"))]
    yield from _report_spans(go_server_no_timeouts.info, path, text, lines, sorted(spans), "")


@rule("ACR-APP-025", "File or directory created world-writable", Severity.MEDIUM, "app-security", PY + GO,
      fix="Use the narrowest mode that works: 0o600 for files only this user reads, 0o644 for files others may read, "
          "0o700 or 0o755 for directories. Mode 0777 or 0666 lets any local user replace the content, which for a "
          "config, key or script the program later reads is code execution.",
      references=["https://cwe.mitre.org/data/definitions/732.html"])
def world_writable_mode(path, text, lines):
    if _is_test(path):
        return
    # any call with a mode that is octal 777, 666 or ends in 7 or 6 for others: chmod, mkdir, open, WriteFile, MkdirAll. The
    # mode comes last, often after a nested call (filepath.Join(dir, "x")) or on a line of its own. Not umask: its bits
    # are the ones taken away, and 0o177 leaves a file to its owner alone.
    call = re.compile(r"\b(os\.(chmod|mkdir|makedirs|open|fchmod|mkfifo|mknod)|os\.(Chmod|Mkdir|MkdirAll|WriteFile|OpenFile)|"
                      r"ioutil\.WriteFile)\(|\.(chmod|mkdir|touch)\(")
    # a leading 0 in Go, 0o in Python; the last digit is "others", so any mode ending in 6 or 7 is world-writable
    strict = re.compile(r"\b0o?[0-7]{0,2}[67]\b(?![.\d])")
    strings = _python_strings(text) if path.endswith((".py", ".pyi")) else []
    reported = set()
    for m in call.finditer(text):
        i = _line(text, m.start())
        line = lines[i - 1]
        if i in reported or _within(strings, m.start()):
            continue
        if ignored(line, world_writable_mode.info.rule_id) or line.lstrip().startswith(("#", "//")):
            continue
        whole = _bracketed(text, m.start(), "(")
        code = re.sub(r"//[^\n]*|\"(?:[^\"\\\n]|\\.)*\"" if path.endswith(".go") else r"#[^\n]*|'[^'\n]*'|\"[^\"\n]*\"", "", whole)
        # masked by the umask, or a mask itself: 0o666 & ~umask asks for the default, st_mode & 0o777 copies a file's mode
        if re.search(r"0o?[0-7]{3,4}\s*&|&\s*0o?[0-7]{3,4}\b", code):
            continue
        modes = [x for x in strict.findall(code) if len(x.lstrip("0o")) in (3, 4)]
        if modes:
            reported.add(i)
            f = make(world_writable_mode.info, path, i, f"mode {modes[0]} lets any user write it.")
            f.end_line = i + whole.count("\n") if "\n" in whole else None
            yield f


@rule("ACR-APP-026", "Authorisation checked with assert", Severity.HIGH, "app-security", PY,
      fix="Raise or return on the failed check (`if not user.is_admin: raise PermissionDenied`). Python drops every "
          "`assert` when run with -O or PYTHONOPTIMIZE, which production images sometimes set, and the check "
          "disappears with it.",
      references=["https://cwe.mitre.org/data/definitions/617.html",
                  "https://docs.python.org/3/reference/simple_stmts.html#the-assert-statement"])
def assert_for_authorisation(path, text, lines):
    """An assert that names a user, role, permission, token or ownership is a security check written as a debug aid.
    The names count in the code of the condition: not in its message or in other text, not as a chat message's role
    (user, assistant), and not for a tokenizer's token, whose shape or presence is checked."""
    if _is_test(path):
        return
    pat = re.compile(r"^\s*assert\b[^\n]*\b(is_(authenticated|admin|staff|superuser|owner|active|verified)|has_(perm|perms|role|permission|access)|"
                     r"can_(read|write|edit|delete|view|access)|permissions?|authoriz\w*|authent\w*|is_allowed|allowed|roles?|token|api_key|owner_id|user_id"
                     r"|current_user|request\.user|scopes?)\b", re.I)
    text_or_message = re.compile(r"""(\[\s*|\.get\(\s*)?[a-zA-Z]{0,2}("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')""")
    chat = r"""\s*["'](user|assistant|system|tool|function|human|gpt%s)["']\s*"""
    one = chat % "|developer"
    not_a_check = re.compile(rf"""\brole\b["'\])]*\s*([!=]={chat % ""}|(not\s+)?in\s*[\[({{]{one}(,{one})*(,\s*)?[\])}}])"""
                             r"""|\btoken(\.(shape|ndim|dtype|size)\b|\s+is\s+(not\s+)?None\b)|\bscope\s+is\s+(not\s+)?None\b""", re.I)
    for f in line_matches(assert_for_authorisation.info, path, lines, pat):
        # a key, session["role"], is part of the code; any other string is a value or the message
        code = text_or_message.sub(lambda m: m.group(0) if m.group(1) else "''", not_a_check.sub("''", lines[f.line - 1]))
        if pat.search(code):
            yield f


@rule("ACR-APP-027", "Broken cipher or ECB mode used for encryption", Severity.MEDIUM, "app-security", PY + JS + GO,
      fix="Use an authenticated cipher: AES-GCM or ChaCha20-Poly1305 (Python cryptography's AESGCM, Node "
          "createCipheriv('aes-256-gcm'), Go crypto/cipher NewGCM), with a fresh random nonce per message. DES, 3DES, RC4 "
          "and Blowfish are broken or too small, and ECB encrypts equal blocks to equal ciphertext.",
      references=["https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html#algorithms"])
def broken_cipher(path, text, lines):
    """Python: PyCryptodome's DES/DES3/ARC4/Blowfish modules and MODE_ECB, cryptography's ECB mode and TripleDES/ARC4/
    Blowfish algorithms. Node: createCipheriv or createDecipheriv with an ECB, DES, RC4 or Blowfish name, and the
    removed createCipher, which derived its key with one MD5 round. Go: crypto/des and crypto/rc4 constructors; tests
    are skipped as for the weak-hash rule, since they exercise the primitives."""
    if path.endswith(".go") and _is_test(path):
        return
    pat = re.compile(r"\b(DES3?|ARC4|Blowfish)\.new\(|\.MODE_ECB\b|\bmodes\.ECB\(|\balgorithms\.(TripleDES|ARC4|Blowfish)\("  # acr:ignore[ACR-APP-027]
                     r"""|create(De)?[cC]ipheriv\(\s*['"`](\w+-)*(ecb|des|rc4|bf)\b|\bcrypto\.create(De)?[cC]ipher\("""  # acr:ignore[ACR-APP-027]
                     r"|\b(des\.NewCipher|des\.NewTripleDESCipher|rc4\.NewCipher)\(", re.I)  # acr:ignore[ACR-APP-027]
    yield from _code_matches(broken_cipher.info, path, text, lines, pat)
