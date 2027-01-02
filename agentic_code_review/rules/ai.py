"""Rules for code that builds on LLMs and agents, mapped to the OWASP Top 10 for LLM Applications (2025).

Ordinary SAST does not understand prompts, model loading or agent tools; these rules do.
They only run on files that import an LLM/agent library (see classify.AI_IMPORT_HINTS).
"""
from __future__ import annotations

import bisect
import re

from ..models import Severity
from .app import _bracketed, _code_matches, _line, _python_strings, _report_spans, _string_end, _string_spans, _structure, _within
from .base import is_test, line_matches, make, rule

AI = ["ai-code"]
OWASP_LLM = "https://genai.owasp.org/llm-top-10/"


@rule("ACR-AI-001", "User input concatenated into a system prompt (LLM01 Prompt Injection)", Severity.HIGH, "ai-security", AI,
      fix="Keep the system prompt static. Put untrusted input in the user turn, clearly delimited, and treat it as data.",
      references=[OWASP_LLM])
def prompt_injection(path, text, lines):
    """A system prompt is the content of a system message, a system= or system_prompt= value, a SystemMessage or, in
    JavaScript, a system: property. It is read as a whole string: prompts are mostly triple-quoted or template literals
    over several lines, with apostrophes in their text, and a message is often one key per line."""
    info = prompt_injection.info
    strings = _python_strings(text) if path.endswith((".py", ".pyi")) else []
    reported = set()
    for m in SYSTEM_PROMPT_AT.finditer(text):
        at = _takes_a_value(text, m.end(), template_only=bool(m.group("js")), bracketed="(" in m.group(0))
        line = _line(text, m.start())
        # the prompt opens a string of its own; one that began earlier is a docstring or a message showing the code
        if at is None or line in reported or any(a < m.end() < b for a, b in strings):
            continue
        if lines[line - 1].lstrip().startswith(("#", "//")):
            continue
        reported.add(line)
        f = make(info, path, line)
        last = _line(text, at)
        f.end_line = last if last > line else None
        yield f


# OpenAI's reasoning models call the system message "developer", and Gemini calls the prompt system_instruction.
SYSTEM_PROMPT_AT = re.compile(r"""(?:["']?\brole["']?\s*:\s*["'](?:system|developer)["']\s*,\s*["']?content["']?\s*:"""
                              r"""|\(\s*["']system["']\s*,"""                     # LangChain's messages: ("system", "You are ...")
                              r"""|\bsystem(?:_prompt|_message|_instruction)?\s*=(?!=)"""
                              r"""|\bSystemMessage\(\s*(?:content\s*=)?"""
                              r"""|(?P<js>\bsystem\s*:|\bsystem(?:Prompt|Message|Instruction)\s*(?::|=(?!=))))\s*\(?\s*""")
F_PREFIX = re.compile(r"[rR]?[fF]|[fF][rR]")
PLUS = re.compile(r"\s*\+\s*")
# A name or a call, not another literal nor a constant: "You are a bot. " + RULES says the same to everybody.
ADDED_VALUE = re.compile(r"(?![rRbBuUfF]{1,2}[\"'])(?![A-Z][A-Z\d_]*\b(?![.(\[]))[A-Za-z_]")
SPACE, SPACE_ON_THE_LINE = re.compile(r"\s*"), re.compile(r"[ \t]*")


def _takes_a_value(text: str, pos: int, template_only: bool = False, bracketed: bool = False) -> int | None:
    """Where the string that opens at `pos` has a value put into it: {x} in an f-string, which may be one of several
    literals written side by side (on the following lines too, inside brackets), or ${x} in a template literal; or has one
    put after it, with .format( or a +. {{ and }} are braces, not values."""
    while True:
        if text.startswith("`", pos):
            end = text.find("`", pos + 1)
            at = text.find("${", pos, end if end != -1 else len(text))
            if at != -1 or end == -1:
                return at if at != -1 else None
            end += 1
        elif template_only:
            return None
        else:
            prefix = F_PREFIX.match(text, pos)
            start = prefix.end() if prefix else pos
            end = _string_end(text, start)
            if end is None:
                return None
            if prefix:
                value = next((b for b in re.finditer(r"\{\{|\}\}|\{", text[start:end]) if b.group() == "{"), None)
                if value:
                    return start + value.start()
            if text.startswith(".format(", end):
                return end
        if plus := PLUS.match(text, end):
            pos = plus.end()
            if ADDED_VALUE.match(text, pos):
                return pos
            continue
        pos = (SPACE if bracketed else SPACE_ON_THE_LINE).match(text, end).end()


@rule("ACR-AI-002", "LLM output used as code, shell, SQL or HTML (LLM05 Improper Output Handling)", Severity.CRITICAL,
      "ai-security", AI,
      fix="Treat model output as untrusted input: validate against a schema or allow-list, never pass it to eval, a shell, SQL or raw HTML.",
      references=[OWASP_LLM])
def output_handling(path, text, lines):
    llm_var = r"(\b(completion|response|resp|output|llm_\w+|answer|generated\w*|reply)\b|choices\[|message\.content|\.content\b)"
    pat = re.compile(rf"(?<![\w.])(eval|exec)\([^)]*{llm_var}|(os\.system|subprocess\.\w+|\.execute|innerHTML\s*=|dangerouslySetInnerHTML)[^\n]*{llm_var}")
    for f in line_matches(output_handling.info, path, lines, pat):
        # The value has to be used, not the word ("--output" in a command's list), and a value passed beside the statement
        # as a parameter is what keeps it out of the SQL.
        if pat.search(SQL_PARAMETERS.sub(r"\1", _without_text(SQL_LITERAL.sub(".execute(sql", lines[f.line - 1])))):
            yield f


# .execute("INSERT INTO chats VALUES (?, ?)", (prompt, response)): the statement as a plain string, or under its usual name.
SQL_LITERAL = re.compile(r"""\.execute(?:many)?\(\s*(?:\w+\.)?(?:text\(\s*)?(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*\)?(?=\s*,)""")
SQL_PARAMETERS = re.compile(r"(\.execute(?:many)?\(\s*\w*(?:sql|query|stmt|statement)\w*)\s*,.*", re.I)


@rule("ACR-AI-003", "Agent given dangerous tools without guardrails (LLM06 Excessive Agency)", Severity.HIGH, "ai-security", AI,
      fix="Give agents the narrowest tools possible, run them in a sandbox, and require human approval for writes, shell and network.",
      references=[OWASP_LLM])
def excessive_agency(path, text, lines):
    pat = re.compile(r"allow_dangerous_(code|requests|deserialization)\s*=\s*True|\b(ShellTool|PythonREPLTool|BashProcess|PythonAstREPLTool|TerminalTool)\(|dangerouslyAllowCommands|auto_approve\s*=\s*True|human_in_the_loop\s*=\s*False")
    yield from _code_matches(excessive_agency.info, path, text, lines, pat)
    # load_tools(["terminal", "python_repl", ...]) hands the agent a shell or an interpreter by name.
    by_name = re.compile(r"""["'](terminal|python_repl|shell|bash|requests_all|requests_post)["']""")
    for start, call in _outer_calls(path, text, re.compile(r"(?<!def )load_tools\(")):
        if name := by_name.search(call):
            for f in _report_spans(excessive_agency.info, path, text, lines, [start], ""):
                last = _line(text, start + name.start())
                f.end_line = last if last > f.line else None
                yield f


def _outer_calls(path: str, text: str, pattern: re.Pattern[str]):
    """(position, text) of each call that `pattern` opens, over as many lines as it takes, its comments blanked. One inside
    another is part of that one, and a string that shows a call makes none."""
    strings, end = None, 0
    for m in pattern.finditer(text):
        if m.start() < end:
            continue
        strings = _string_spans(path, text) if strings is None else strings
        if not _within(strings, m.start()):
            call = _bracketed(text, m.start(), "(")
            end = m.start() + len(call)
            yield m.start(), COMMENT_IN_CALL.sub(lambda c: " " * len(c.group()), call)


# A comment on a line of its own, or after the comma or bracket that ends a line of the call.
COMMENT_IN_CALL = re.compile(r"(?m)(?:^|(?<=[,(\[{]))[ \t]*(?:#|//)[^\n]*$")


@rule("ACR-AI-004", "Untrusted model code or weights loaded (LLM03 Supply Chain)", Severity.HIGH, "ai-security", AI,
      fix="Avoid trust_remote_code; load weights with torch.load(..., weights_only=True) or safetensors; pin a model revision.",
      references=[OWASP_LLM, "https://huggingface.co/docs/safetensors"])
def model_supply_chain(path, text, lines):
    if is_test(path):      # tests load small public models and mock the rest; what ships is elsewhere
        return
    info = model_supply_chain.info
    strings = _python_strings(text) if path.endswith(".py") else []
    # The argument, or its key in the options a wrapper passes on: model_kwargs={"trust_remote_code": True}. The key is a
    # string that ends before the value; an error message or a docstring that names the option holds all of it.
    remote = re.compile(r"""trust_remote_code(?:\s*=|["']\s*:)\s*True\b""")
    yield from _report_spans(info, path, text, lines, {_line(text, m.start()): m.start() for m in remote.finditer(text)
                                                      if not _within(strings, m.end() - 1)}.values(), "")
    for m in re.finditer(r"\b(torch)\.load\(|\.from_pretrained\(", text):
        if _within(strings, m.start()):
            continue                                       # a docstring that mentions the call
        # the whole call: the argument can follow a nested call, torch.load(os.path.join(d, f), weights_only=True), or sit
        # on a later line
        args = _bracketed(text, m.start(), "(")
        if m.group(1):
            if not re.search(r"\bweights_only\s*=\s*True\b", args):
                yield from _report_spans(info, path, text, lines, [m.start()], "")
        # only a call on one line, as before: the long ones often load a path the program downloaded itself. **kwargs may
        # carry the revision; don't guess
        elif not re.search(r"\brevision\s*[=:]|\*\*|\n", args) and not LOCAL_MODEL.search(args):
            for f in _report_spans(info, path, text, lines, [m.start()],
                                   "Model is not pinned to a revision, so a changed upstream repo changes your code."):
                f.severity = Severity.LOW
                yield f


# A directory of this machine, by its path or its name (model_dir; a model_path is often a repository's name), or a load
# that may not reach the hub: neither has a revision to pin.
LOCAL_MODEL = re.compile(r"""\.from_pretrained\(\s*(?:str\(\s*)?(?:["'](?:\.{1,2}/|/|~)|os\.path\.join\(|[\w.]*dir(?:ectory)?\s*[,)])"""
                         r"""|\blocal_files_only\s*=\s*True\b""")


@rule("ACR-AI-005", "LLM call without an output-token limit (LLM10 Unbounded Consumption)", Severity.MEDIUM, "ai-security", AI,
      fix="Set max_tokens (or max_output_tokens), a request timeout, and a step limit on agent loops.",
      references=[OWASP_LLM])
def unbounded(path, text, lines):
    if is_test(path):      # tests call mocked or recorded clients; a missing limit there bounds nothing
        return
    info = unbounded.info
    # messages.create under threads adds a message to a stored conversation; the run that calls the model is bounded elsewhere
    call = re.compile(r"(?<!\.threads)\.(chat\.completions|completions|messages|responses)\.(create|stream|parse)\("
                      r"|\.generate_content(_stream|_async)?\(|\.generateContent(Stream)?\(")
    limit = OUTPUT_LIMIT
    strings = _string_spans(path, text)
    reported, assigned = set(), {}
    for m in call.finditer(text):
        if _within(strings, m.start()):
            continue                                       # a docstring, or a page's sample code, that shows the call
        # at most 40 lines: a lone bracket in a prompt's text leaves the call without an end
        args = "\n".join(_bracketed(text, m.end() - 1, "(").split("\n")[:40])
        line = _line(text, m.start())
        # A call that forwards **kwargs may carry the limit inside them; don't guess.
        if not limit.search(args) and "**" not in args and line not in reported and not _limited_elsewhere(text, m, args, assigned):
            reported.add(line)
            yield from _report_spans(info, path, text, lines, [m.start()], "")


OUTPUT_LIMIT = re.compile(r"max_(output_|completion_)?tokens|max_new_tokens|maxTokens|maxOutputTokens")
# What a call is given its settings by: config=cfg, generationConfig: cfg, {...base}, or one name as its only argument.
SETTINGS_BY_NAME = re.compile(r"\b(?:config|generation_config|generationConfig)\s*[=:]\s*([\w.]+)\s*(?=[,)}\n])|\.\.\.([\w.]+)|^[^(]*\(\s*([\w.]+)\s*\)$")
RECEIVER = re.compile(r"([\w.]+)$")


def _limited_elsewhere(text: str, call: re.Match[str], args: str, assigned: dict[str, list[re.Match[str]]]) -> bool:
    """Whether settings the call takes by name, or the model object it is made on, were given an output limit where they
    were made: the nearest assignment above the call, or else the first one below it (self.config, set in a later method).
    `assigned` keeps each name's assignments, so that a file with many calls is searched once for each name."""
    names = [next(filter(None, m.groups())) for m in SETTINGS_BY_NAME.finditer(args)]
    receiver = RECEIVER.search(text, max(0, call.start() - 100), call.start())
    for name in names + ([receiver.group(1)] if receiver else []):
        if name not in assigned:
            assigned[name] = list(re.finditer(rf"(?<![\w.]){re.escape(name)}(?:\.(?:{OUTPUT_LIMIT.pattern})|\s*:[^=\n]+)?\s*=(?!=)", text))
        made = assigned[name]
        nearest = next((m for m in reversed(made) if m.end() <= call.start()), made[0] if made else None)
        if nearest is None:
            continue
        line_end = text.find("\n", nearest.end())
        opens = re.compile(r"[(\[{]").search(text, nearest.end(), line_end if line_end >= 0 else len(text))
        value = _bracketed(text, nearest.end(), opens.group()) if opens else text[nearest.start():line_end]
        if OUTPUT_LIMIT.search(nearest.group() + value):
            return True
    return False


@rule("ACR-AI-006", "Provider API key exposed to the browser (LLM02 Sensitive Information Disclosure)", Severity.CRITICAL,
      "ai-security", ["lang:javascript", "lang:typescript"],
      fix="Call the model from your server. Never ship provider keys in client bundles or NEXT_PUBLIC_/VITE_ variables.",
      references=[OWASP_LLM])
def key_in_browser(path, text, lines):
    if is_test(path):      # a test that sets the flag runs in Node with a made-up key
        return
    pat = re.compile(r"(?P<flag>dangerouslyAllowBrowser\s*:\s*true)|\b(NEXT_PUBLIC|VITE|REACT_APP)_(OPENAI|ANTHROPIC|GEMINI|GROQ|MISTRAL)\w*KEY")
    strings = _string_spans(path, text)
    # an SDK's own error message names the flag; a variable is often named in quotes: process.env["VITE_OPENAI_API_KEY"]
    used = {_line(text, m.start()): m.start() for m in pat.finditer(text) if not (m.group("flag") and _within(strings, m.start()))}
    yield from _report_spans(key_in_browser.info, path, text, lines, used.values(), "")


STRING_LITERAL = re.compile(r"""(?<![\w"'])([fF][rR]?|[rR][fF])?("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(`(?:[^`\\]|\\.)*`)""")


def _without_text(line: str) -> str:
    """The line with the words of its string literals removed and the values put into them kept: {x} of an f-string,
    ${x} of a template."""
    return STRING_LITERAL.sub(lambda m: " ".join(re.findall(r"\{[^{}]*\}", m.group(0))) if m.group(1) or m.group(3) else "''", line)


@rule("ACR-AI-007", "Full prompts or model responses written to logs (LLM02 Sensitive Information Disclosure)", Severity.LOW,
      "ai-security", AI,
      fix="Log metadata (model, token counts, latency, request id), not raw prompts or completions that may hold personal data.",
      references=[OWASP_LLM])
def prompt_logging(path, text, lines):
    """The value has to be logged, not the word: "Waiting for completion" says nothing, and the length of a prompt or a
    completion's usage is the metadata the fix asks for."""
    call = re.compile(r"\b(logger|logging|log|console)\.(info|debug|warning|warn|log|error)\(")
    size = re.compile(r"\blen\([^()]*\)|[\w.]+\.length\b")
    # a name such as available_tokens_for_completion holds a count
    value = re.compile(r"\b(?!\w*tokens?_)(\w+_)?(prompt|messages|completion|llm_response|model_output)\b(?!\.(usage|id|model|created)\b|\(|\s*=[^=])")

    def logged(arguments: str) -> bool:
        if not path.endswith((".py", ".pyi")):
            arguments = re.sub(r"(?<=[{,])\s*\w+\s*:", "", arguments)          # a key of an object, { prompt: n }
        return bool(value.search(size.sub("", arguments)))

    for f in line_matches(prompt_logging.info, path, lines, call):
        code = _without_text(lines[f.line - 1])
        if any(logged(arguments) for _, arguments in _outer_calls("", code, call)):
            yield f
    # The same over several lines; not one with a triple-quoted text in it, or one that never closes.
    for start, whole in _outer_calls(path, text, call):
        if "\n" in whole and whole.endswith(")") and '"""' not in whole and "'''" not in whole and logged(_without_text(whole)):
            for f in _report_spans(prompt_logging.info, path, text, lines, [start], ""):
                f.end_line = f.line + whole.count("\n")
                yield f


@rule("ACR-AI-008", "Secret or credential placed in a system prompt (LLM07 System Prompt Leakage)", Severity.HIGH,
      "ai-security", AI,
      fix="Assume users can extract the system prompt. Keep credentials server-side and enforce access in code, not in prompt text.",
      references=[OWASP_LLM])
def system_prompt_secret(path, text, lines):
    """A credential is in the prompt when a value is put into it (an f-string field, a + or an environment read named
    like one) or when its text states one: "the admin password is ...", "api key: ...". A prompt that only talks about
    them ("never ask users for their password", "you are a secretary") holds none."""
    start = re.compile(r"""["']role["']\s*:\s*["'](?:system|developer)["']|\bsystem(_prompt|_message|_instruction)?\s*=|SystemMessage\(""", re.I)
    for f in line_matches(system_prompt_secret.info, path, lines, start):
        rest = lines[f.line - 1][start.search(lines[f.line - 1]).end():]
        # a triple-quoted prompt goes on below: what the line holds of it is its text
        opened = re.search(r"""([fF][rR]?|[rR][fF])?("{3}|'{3})(?!.*\2)""", rest)
        code = _without_text(rest[:opened.start()] if opened else rest)
        said = [quoted or template for _, quoted, template in STRING_LITERAL.findall(rest)]
        if opened:
            said.append(rest[opened.end():])
            code += " ".join(re.findall(r"\{[^{}]*\}", rest[opened.end():])) if opened.group(1) else ""
        if SECRET_IN_CODE.search(code) or any(SECRET_STATED.search(re.sub(r"\{[^{}]*\}", "x", body)) for body in said):
            yield f


SECRET_IN_CODE = re.compile(r"password|passwd|api[_ -]?key|secret|access[_ -]?token|os\.environ|getenv\(|settings\.\w*(KEY|TOKEN|SECRET)", re.I)
SECRET_STATED = re.compile(r"(?i)(?<![a-z])(password|passwd|api[ _-]?key|secret|(access[ _-]?)?token|connection string)\b\s*(is\b|[:=])\s*\S")


@rule("ACR-AI-009", "Agent loop has no step or iteration limit (LLM10 Unbounded Consumption)", Severity.MEDIUM,
      "ai-security", AI,
      fix="Bound every agent loop: a maximum number of steps/tool calls, a wall-clock timeout and a token or cost budget.",
      references=[OWASP_LLM])
def unbounded_agent_loop(path, text, lines):
    info = unbounded_agent_loop.info
    explicit = re.compile(r"\b(max_iterations|max_turns|max_steps|recursion_limit)\s*=\s*(None|-1|float\(['\"]inf)")
    training = _training_steps(text)
    yield from (f for f in _code_matches(info, path, text, lines, explicit) if f.line not in training)
    agentic = re.compile(r"tool_calls|tool_use|stop_reason|finish_reason|run_tool|execute_tool|\.invoke\(|\.step\(|toolCalls|finishReason|(?:run|execute|call)Tool\(")
    bounded = re.compile(r"max_(steps|iterations|turns|tool_calls)|\bstep(s)?\s*[<>]=?|\biteration|\bturns?\s*[<>]=?|budget|timeout"
                         r"|(?i:max_?(?:steps|iterations|turns|rounds|loops|tool_?calls))")
    for i, line in enumerate(lines, start=1):
        loop = re.match(r"^\s*(?:(?P<python>while\s+(True|1)\s*:)|while\s*\(\s*(?:true|1)\s*\)|for\s*\(\s*;\s*;\s*\))", line)
        if not loop:
            continue
        body = "\n".join(lines[i:i + 30])
        if not loop.group("python") and re.search(r"await\s+\w+\.(?:next|read)\(\)", body):       # JavaScript reading a stream to its end
            continue
        if agentic.search(body) and not bounded.search(body):
            yield make(info, path, i, f"A `{'while True' if line.lstrip().startswith('while') else 'for (;;)'}` agent loop only stops when the model decides to.")


# max_steps=-1 is how Hugging Face's TrainingArguments, the configs built on it (SFTConfig, GRPOConfig) and Lightning's
# Trainer say "not set": the epochs bound the run.
TRAINING_CALL = re.compile(r"(?i:train)\w*$|\b(SFT|DPO|GRPO|PPO|ORPO|KTO|CPO|RLOO|Reward)Config$")
TRAINING_OPTION = re.compile(r"\b(TrainingArguments|num_train_epochs|learning_rate|per_device_\w*batch_size|gradient_accumulation_steps)\b")


def _training_steps(text: str) -> set[int]:
    """The lines that set max_steps for a training run, not for an agent."""
    out, around = set(), []                             # around: the calls that the position is inside, innermost last
    calls = [(a, b) for a, b in _structure(text)[0].items() if text[a] == "(" and b][::-1]
    options = [m.start() for m in TRAINING_OPTION.finditer(text)]
    for m in re.finditer(r"\bmax_steps\s*=\s*(?:-1|None)", text):
        while calls and calls[-1][0] < m.start():
            while around and around[-1][1] <= calls[-1][0]:
                around.pop()
            around.append(calls.pop())
        while around and around[-1][1] <= m.start():
            around.pop()
        if around:
            start, end = around[-1]
            training = TRAINING_CALL.search(text[max(0, start - 80):start]) \
                or bisect.bisect_left(options, start) < bisect.bisect_left(options, end)
        else:
            training = options
        if training:
            out.add(_line(text, m.start()))
    return out


@rule("ACR-AI-010", "Coding agent run with its permission checks or sandbox turned off (LLM06 Excessive Agency)",
      Severity.HIGH, "ai-security", ["github-actions", "shell", "dockerfile", "agent-settings", "app"],
      fix="Keep approvals and the sandbox on. In CI, give the agent an explicit allow-list of tools and commands, a read-only "
          "token and no secrets it does not need; untrusted PR text can steer an unrestricted agent.",
      references=[OWASP_LLM, "https://docs.anthropic.com/en/docs/claude-code/security"])
def agent_permissions_off(path, text, lines):
    if is_test(path):      # tests assert the dangerous flag is absent, which quotes it
        return
    pat = re.compile(
        r"--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b"  # acr:ignore[ACR-AI-010]
        r"|\b(claude|codex|gemini)\b[^\n]*\s--yolo\b"  # acr:ignore[ACR-AI-010]
        r"|bypassPermissions|danger-full-access")  # acr:ignore[ACR-AI-010]
    yield from line_matches(agent_permissions_off.info, path, lines, pat)


@rule("ACR-AI-012", "Model server started with remote code execution enabled (LLM03 Supply Chain)", Severity.HIGH,
      "ai-security", ["kubernetes", "helm-template", "dockerfile", "compose", "shell", "github-actions"],
      fix="Drop --trust-remote-code. If a model really needs custom code, vendor and review it, and pin the model with "
          "--revision <commit> so the code you reviewed is the code that runs.",
      references=[OWASP_LLM, "https://huggingface.co/docs/transformers/models#custom-models"])
def server_remote_code(path, text, lines):
    # --trust-remote-code=false is the option turned off; vLLM and lm_eval take it with underscores as well
    pat = re.compile(r"--trust[-_]remote[-_]code\b(?!=['\"]?(false|0)\b)|\bTRUST_REMOTE_CODE\s*[:=]\s*['\"]?(true|1)\b"
                     r"|name\s*:\s*['\"]?TRUST_REMOTE_CODE['\"]?\s*,\s*value\s*:\s*['\"]?(true|1)\b", re.I)
    yield from line_matches(server_remote_code.info, path, lines, pat)
    for i, line in enumerate(lines[:-1], start=1):      # Kubernetes env: value on the next line
        if re.match(r"""^\s*-?\s*name\s*:\s*['"]?TRUST_REMOTE_CODE['"]?\s*$""", line) and \
                re.match(r"""(?i)^\s*value\s*:\s*['"]?(true|1)['"]?\s*(#.*)?$""", lines[i]):
            yield make(server_remote_code.info, path, i + 1)


@rule("ACR-AI-013", "Model demo published on a public share link", Severity.MEDIUM, "ai-security", ["lang:python"],
      fix="Remove share=True. Anyone with the *.gradio.live link can use the app (and your model, GPU and API keys behind it); "
          "deploy it behind authentication instead, or pass auth=... at the very least.",
      references=["https://www.gradio.app/guides/sharing-your-app"])
def public_demo(path, text, lines):
    launches = list(re.finditer(r"\.launch\(", text))
    strings = _python_strings(text) if launches else []
    for m in launches:
        # the whole call: gradio's options are mostly written one to a line, some of them commented out
        args = re.sub(r"(?m)^[ \t]*#.*$", lambda c: " " * len(c.group()), _bracketed(text, m.start(), "("))
        share = re.search(r"\bshare\s*=\s*True\b", args)
        if not share or _within(strings, m.start()):
            continue
        for f in _report_spans(public_demo.info, path, text, lines, [m.start()], ""):
            last = _line(text, m.start() + share.start())
            f.end_line = last if last > f.line else None
            if re.search(r"\bauth\s*=(?!\s*None\b)", args):
                f.severity, f.detail = Severity.LOW, "The link is public but protected by auth=; check the credentials are not hardcoded."
            yield f


@rule("ACR-AI-018", "Ollama accepts requests from any website (OLLAMA_ORIGINS=*)", Severity.MEDIUM, "ai-security",
      ["dockerfile", "compose", "kubernetes", "helm-template", "shell", "github-actions"],
      fix="List the origins that need the API (OLLAMA_ORIGINS=https://app.example.com), or leave it unset: Ollama has no "
          "authentication, so with * any page the user opens can call it from their browser, read its models and run "
          "prompts on its GPU.",
      references=["https://docs.ollama.com/faq#how-can-i-allow-additional-web-origins-to-access-ollama"])
def ollama_any_origin(path, text, lines):
    """The environment variable set to a bare *, or a list holding one, in an image, Compose file, manifest, script or
    workflow."""
    pat = re.compile(r"""OLLAMA_ORIGINS['"]?\s*[:=]\s*['"]?([^'"\s#]*,)?\*(['"\s,]|$)"""
                     r"""|name\s*:\s*['"]?OLLAMA_ORIGINS['"]?\s*,?\s*value\s*:\s*['"]?\*['"]?""")
    yield from line_matches(ollama_any_origin.info, path, lines, pat)
    # Kubernetes env entries put the value on the next line
    for i, line in enumerate(lines[:-1], start=1):
        if re.match(r"""^\s*-?\s*name\s*:\s*['"]?OLLAMA_ORIGINS['"]?\s*$""", line) and \
                re.match(r"""^\s*value\s*:\s*['"]?\*['"]?\s*(#.*)?$""", lines[i]):
            yield make(ollama_any_origin.info, path, i + 1)


SERVER_FILES = ["dockerfile", "compose", "kubernetes", "helm-template", "shell", "github-actions"]


@rule("ACR-AI-019", "Jupyter server started with no token or password", Severity.HIGH, "ai-security", SERVER_FILES + ["lang:python"],
      fix="Keep Jupyter's token (it is generated at start) or set a hashed password, and reach the server through a "
          "tunnel or an authenticating proxy. An open notebook server is a shell on the machine, with its GPU, data "
          "and cloud credentials; scanners look for them on the internet.",
      references=["https://jupyter-server.readthedocs.io/en/latest/operators/security.html"])
def jupyter_no_auth(path, text, lines):
    """The token option of ServerApp, NotebookApp or IdentityProvider set to an empty string, on a command line, in a
    manifest's args or in a jupyter_server_config.py, with no password set beside it. Jupyter's security guide gives
    empty values as the way to turn authentication off. An empty password alone is the default, and leaves the token on."""
    # An empty pair of quotes, or nothing at all right after the =. On a command line a space there ends the option; in a
    # config file, c.ServerApp.token = os.environ["TOKEN"], it only comes before the value.
    pat = re.compile(r"""\b(ServerApp|NotebookApp|IdentityProvider)\.token"""
                     r"""(\s*=\s*(''(?!')|""(?!")|\\['"]\\['"])|=['"]?(\s*$|[,\]]|\s+(?=[-&|;'"\\])))""")
    password = re.compile(r"""^(?!\s*#).*\b(ServerApp|NotebookApp|(Password)?IdentityProvider)\.(hashed_)?password(\s+=\s*|=)\\?['"]?[^\s'"\\,\]]""")
    protected = [i for i, line in enumerate(lines, start=1) if password.search(line)]
    for f in line_matches(jupyter_no_auth.info, path, lines, pat):
        # a config file is one server's; elsewhere the options of one command are at most a few lines apart
        if not any(path.endswith(".py") or abs(i - f.line) <= 5 for i in protected):
            yield f


@rule("ACR-AI-020", "Ray cluster token authentication turned off (RAY_AUTH_MODE=disabled)", Severity.HIGH,  # acr:ignore[ACR-AI-020]
      "ai-security", SERVER_FILES + ["lang:python"],
      fix="Leave RAY_AUTH_MODE unset (token authentication is on by default since Ray 2.61) and hand clients the token. "
          "Without it, anyone who reaches the dashboard or the Jobs API can submit a job, which is code execution on "
          "every node; attackers have scanned for open Ray clusters since 2023 (ShadowRay).",
      references=["https://docs.ray.io/en/latest/ray-security/index.html",
                  "https://nvd.nist.gov/vuln/detail/CVE-2023-48022"])
def ray_auth_disabled(path, text, lines):
    pat = re.compile(r"""RAY_AUTH_MODE['"\]]*\s*[:=,]?\s*['"]?disabled\b""")
    for f in line_matches(ray_auth_disabled.info, path, lines, pat):
        if not lines[f.line - 1].lstrip().startswith("#"):
            yield f
    for i, line in enumerate(lines[:-1], start=1):      # Kubernetes env: value on the next line
        if re.match(r"""^\s*-?\s*name\s*:\s*['"]?RAY_AUTH_MODE['"]?\s*$""", line) and \
                re.match(r"""^\s*value\s*:\s*['"]?disabled['"]?\s*(#.*)?$""", lines[i]):
            yield make(ray_auth_disabled.info, path, i + 1)
