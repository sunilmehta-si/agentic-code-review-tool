"""Decide what kind of file each changed path is, so the right rules run on it."""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

APP_EXT = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
           ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
           ".go": "go", ".java": "java", ".rb": "ruby", ".php": "php", ".cs": "csharp", ".rs": "rust", ".kt": "kotlin"}

AI_IMPORT_HINTS = ("openai", "anthropic", "langchain", "llama_index", "llamaindex", "transformers", "vllm", "litellm",
                   "ollama", "mcp", "@modelcontextprotocol", "crewai", "autogen", "semantic_kernel", "google.genai", "google.generativeai",
                   "@ai-sdk", "ai/", "langgraph", "smolagents", "pydantic_ai", "claude_agent_sdk", "@anthropic-ai/", "@google/genai", "@langchain/")


def kinds(path: str, text: str) -> set[str]:
    """Return every kind that applies; a file can be both app code and AI code."""
    p = Path(path)
    name, lower = p.name, path.lower()
    out: set[str] = set()
    if DOCKERFILE.fullmatch(name) and p.suffix != ".dockerignore" or DOCKERFILE_VARIANT.fullmatch(name) and p.suffix not in OTHER_EXT:
        out.add("dockerfile")
    if lower.startswith(".github/workflows/") and p.suffix in (".yml", ".yaml"):
        out.add("github-actions")
    if lower in (".github/dependabot.yml", ".github/dependabot.yaml"):
        out.add("dependabot")
    if p.suffix == ".tf":
        out.add("terraform")
    if COMPOSE.fullmatch(name.lower()):
        out.add("compose")
    if p.suffix in (".yml", ".yaml") and "github-actions" not in out and "compose" not in out:
        template = _in_helm_chart(path)
        if template:
            out.add("helm-template")
        # A template with nothing to fill in is a plain manifest, which the rules that parse one can read.
        if "apiVersion:" in text and "kind:" in text and not (template and "{{" in text):
            out.add("kubernetes")
    if _is_shell(p, text):
        out.add("shell")
    if _is_lockfile(p):
        out.add("lockfile")
    if name in ("pyproject.toml", "uv.toml"):
        out.add("python-project")
    if name in ("mcp.json", ".mcp.json", "claude_desktop_config.json") or fnmatch.fnmatch(lower, "*mcp*.json"):
        out.add("mcp-config")
    if _is_agent_settings(lower):
        out.add("agent-settings")
    if _is_agent_plugin(lower):
        out.add("agent-plugin")
    if _is_agent_instructions(lower):
        out.add("agent-instructions")
    if lower.endswith("skill.md") or "/skills/" in "/" + lower and p.suffix == ".md":
        out.add("agent-skill")
    lang = APP_EXT.get(p.suffix)
    if lang:
        out.add("app")
        out.add(f"lang:{lang}")
        if _imports_ai(text):
            out.add("ai-code")
    return out


_MODULE_REFS = (
    re.compile(r"^[ \t]*from\s+([\w.]+)\s+import\b", re.M),             # python: from x import y
    re.compile(r"""\bfrom\s+['"]([^'"]+)['"]"""),                   # js/ts: import ... from "x"
    re.compile(r"""\b(?:require|import)\(\s*['"]([^'"]+)['"]"""),     # js: require("x"), await import("x")
    re.compile(r"""^[ \t]*import\s+['"]([^'"]+)['"]""", re.M),          # js: import "x"
)


# python: import x, y as z  # comment
_IMPORT = re.compile(r"(?:^|;)[ \t]*import[ \t]+([\w.]+(?:[ \t]+as[ \t]+\w+)?(?:[ \t]*,[ \t]*[\w.]+(?:[ \t]+as[ \t]+\w+)?)*)[ \t]*(?=[\r\n;#]|\Z)", re.M)


# python: from pkg import a, b as c   or   from pkg import (a, b): the names may be the library, as in `from google import genai`
_FROM_NAMES = re.compile(r"^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^()]*\)|[^\r\n#;(]+)", re.M)
# Libraries that ship as several packages named with an underscore: langchain_openai, langchain_core, autogen_agentchat.
SPLIT_PACKAGES = ("langchain", "autogen")


def _module_refs(text: str) -> set[str]:
    refs = {part.split()[0].lower() for m in _IMPORT.finditer(text) for part in m.group(1).split(",")}
    for m in _FROM_NAMES.finditer(text):
        for part in m.group(2).strip("()").split(","):
            if name := re.match(r"\s*(?:#.*\n\s*)*(\w+)", part):
                refs.add(f"{m.group(1)}.{name.group(1)}".lower())
    for pat in _MODULE_REFS:
        for m in pat.finditer(text):
            refs.update(part.strip().lower() for part in m.group(1).split(","))
    return refs


def _matches_hint(module: str, hint: str) -> bool:
    if hint.endswith("/"):
        return module.startswith(hint) or module.startswith("@" + hint)
    if hint in SPLIT_PACKAGES and module.startswith(hint + "_"):
        return True
    return module == hint or module.startswith(hint + ".") or module.startswith(hint + "/")


VERCEL_AI = re.compile(r"""(?:\bfrom\s+|\b(?:require|import)\(\s*)(['"])ai\1""")  # quoted, so not a Python package of one's own named ai


def _imports_ai(text: str) -> bool:
    """True only when an LLM/agent library is actually imported (a mention in a string or comment is not enough)."""
    return bool(VERCEL_AI.search(text)) or any(_matches_hint(m, h) for m in _module_refs(text) for h in AI_IMPORT_HINTS)


# Dockerfile.gpu, api.Dockerfile, ...; docker build also takes a plain dockerfile (dockerfile.py is something else)
DOCKERFILE = re.compile(r"(Dockerfile|Containerfile)(\..+)?|dockerfile|.+\.[Dd]ockerfile")
# Dockerfile-dev, Dockerfile_py3.12: any ending but one that names another format (Dockerfile_lint.py, Dockerfile-notes.md)
DOCKERFILE_VARIANT = re.compile(r"(Dockerfile|Containerfile)[-_].+")
OTHER_EXT = {*APP_EXT, ".dockerignore", ".md", ".rst", ".txt", ".html", ".json", ".yml", ".yaml", ".toml", ".sh", ".bash"}
COMPOSE = re.compile(r"(docker-)?compose(\.[\w.-]+)?\.ya?ml")  # compose.yaml, docker-compose.prod.yml, ...
# Files that pin exact dependency versions: what a CVE or a compromised release is checked against.
LOCKFILES = {"uv.lock", "poetry.lock", "pipfile.lock", "pdm.lock", "package-lock.json", "npm-shrinkwrap.json"}
# requirements.txt, requirements-dev.in, dev-requirements.txt (as OpenStack and others name it), constraints.txt
PIP_PINS = re.compile(r"([\w.-]+[-_.])?(requirements|constraints)([-_.][\w.-]+)?\.(txt|in)")


def _is_lockfile(p: Path) -> bool:
    name = p.name.lower()
    return name in LOCKFILES or bool(PIP_PINS.fullmatch(name)) or (p.parent.name == "requirements" and p.suffix in (".txt", ".in"))
SHEBANG = re.compile(r"^#!\s*(/usr/bin/env\s+)?(/bin/|/usr/bin/|/usr/local/bin/)?(ba|z|da|k)?sh\b")


def _is_shell(p: Path, text: str) -> bool:
    """Shell scripts by extension or shebang, plus Makefiles, whose recipes are shell commands."""
    if p.suffix in (".sh", ".bash", ".zsh") or p.name in ("GNUmakefile", "makefile", "Makefile") or p.suffix == ".mk":
        return True
    return not p.suffix and bool(SHEBANG.match(text[:100]))


# Coding-agent permission files that are commonly committed so a whole team shares them.
AGENT_SETTINGS = ("*.claude/settings.json", "*.claude/settings.local.json", "*.codex/config.toml")


def _is_agent_settings(lower: str) -> bool:
    return any(fnmatch.fnmatch("/" + lower, "*/" + pat.lstrip("*")) for pat in AGENT_SETTINGS)


# Coding-agent plugins and the marketplaces that index them (Claude Code, Grok Build). A marketplace entry names
# where a plugin's code is fetched from; a plugin's hooks run on the developer's machine.
AGENT_PLUGIN = (".claude-plugin/marketplace.json", ".grok-plugin/marketplace.json", ".claude-plugin/plugin.json",
                ".grok-plugin/plugin.json", "hooks/hooks.json")


def _is_agent_plugin(lower: str) -> bool:
    return any(fnmatch.fnmatch("/" + lower, "*/" + pat) for pat in AGENT_PLUGIN)


# Instruction files coding agents load automatically; text in them steers the agent like a system prompt.
AGENT_INSTRUCTIONS = (".cursorrules", ".windsurfrules", ".clinerules", "agents.md", "claude.md", "claude.local.md", "gemini.md",
                      ".github/copilot-instructions.md")


def _is_agent_instructions(lower: str) -> bool:
    name = lower.rsplit("/", 1)[-1]
    return (name in AGENT_INSTRUCTIONS or lower.endswith(".github/copilot-instructions.md")
            or fnmatch.fnmatch(lower, "*.cursor/rules/*.mdc") or fnmatch.fnmatch(lower, "*.github/instructions/*.instructions.md")
            or fnmatch.fnmatch(lower, "*.clinerules/*.md"))


def _in_helm_chart(path: str) -> bool:
    return "templates" in Path(path).parts[:-1]
