import unittest

from agentic_code_review.classify import kinds
from agentic_code_review.diff import parse_unified_diff


class DiffTests(unittest.TestCase):
    def test_added_lines_are_tracked_per_hunk(self):
        diff = "+++ b/app.py\n@@ -1,0 +2,3 @@\n+a\n+b\n+c\n@@ -10 +20 @@\n+d\n+++ /dev/null\n"
        files = parse_unified_diff(diff)
        self.assertEqual(sorted(files["app.py"].added_lines), [2, 3, 4, 20])

    def test_pure_deletion_hunk_adds_no_lines(self):
        files = parse_unified_diff("+++ b/x.py\n@@ -5,2 +4,0 @@\n")
        self.assertEqual(files["x.py"].added_lines, set())


class ClassifyTests(unittest.TestCase):
    def test_file_kinds(self):
        self.assertIn("dockerfile", kinds("svc/Dockerfile", "FROM x"))
        self.assertIn("github-actions", kinds(".github/workflows/ci.yml", "on: push"))
        self.assertEqual(kinds(".github/dependabot.yml", "version: 2\nupdates: []\n"), {"dependabot"})
        self.assertIn("dependabot", kinds(".github/dependabot.yaml", "version: 2"))
        self.assertNotIn("dependabot", kinds("docs/dependabot.yml", "version: 2"))               # only the file GitHub reads
        self.assertNotIn("dependabot", kinds(".github/workflows/dependabot.yml", "on: push"))    # a workflow of that name is one
        self.assertIn("kubernetes", kinds("k8s/d.yaml", "apiVersion: v1\nkind: Pod\n"))
        self.assertNotIn("kubernetes", kinds("config.yaml", "foo: bar"))
        self.assertIn("terraform", kinds("main.tf", ""))
        for lock in ("uv.lock", "python/kserve/uv.lock", "poetry.lock", "Pipfile.lock", "web/package-lock.json",
                     "requirements.txt", "requirements-dev.txt", "constraints.txt", "requirements/base.txt", "requirements.in"):
            self.assertIn("lockfile", kinds(lock, ""), lock)
        for other in ("requirements.md", "docs/requirements-notes.rst", "package.json", "uv.toml", "lock.py"):
            self.assertNotIn("lockfile", kinds(other, ""), other)
        self.assertIn("mcp-config", kinds(".mcp.json", "{}"))
        self.assertIn("agent-skill", kinds("skills/x/SKILL.md", ""))

    def test_ai_code_detected_only_with_llm_imports(self):
        self.assertIn("ai-code", kinds("bot.py", "from anthropic import Anthropic"))
        self.assertNotIn("ai-code", kinds("util.py", "import os"))

    def test_other_names_of_pip_files(self):
        for path in ("requirements/dev.in", "api/requirements/base.in", "dev-requirements.txt", "test_requirements.in", "ci.constraints.txt"):
            self.assertIn("lockfile", kinds(path, ""), path)
        for path in ("requirements/README.md", "docs/dev.in", "myrequirements.txt", "docs/dev-requirements.md"):
            self.assertNotIn("lockfile", kinds(path, ""), path)

    def test_the_names_the_tools_look_for_in_lower_case(self):
        self.assertIn("dockerfile", kinds("svc/dockerfile", "FROM x"))
        for path in ("makefile", "lib/makefile", "GNUmakefile"):
            self.assertIn("shell", kinds(path, "all:\n\tgo build\n"), path)
        for path in ("rules/dockerfile.py", "docs/dockerfile.md", "makefile.md"):
            self.assertEqual(kinds(path, "") & {"dockerfile", "shell"}, set(), path)

    def test_the_files_beside_a_skill_wherever_the_skills_folder_is(self):
        for path in ("skills/pdf/reference.md", "plugins/a/skills/pdf/reference.md", ".claude/skills/pdf/SKILL.md"):
            self.assertIn("agent-skill", kinds(path, ""), path)
        for path in ("docs/skills.md", "myskills/pdf/reference.md", "skills/pdf/run.txt"):
            self.assertNotIn("agent-skill", kinds(path, ""), path)


class HelmTemplateTests(unittest.TestCase):
    ROLE = ("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: NAME\nrules:\n"
            "  - apiGroups: ['*']\n    resources: ['*']\n    verbs: ['*']\n")

    def test_a_template_with_nothing_to_fill_in_is_a_manifest_too(self):
        from agentic_code_review.rules.base import run_rules
        for path in ("chart/templates/role.yaml", "templates/role.yaml"):
            found = [f.rule_id for f in run_rules(path, self.ROLE, kinds(path, self.ROLE))]
            self.assertEqual(found, ["ACR-K8S-010"], path)
            self.assertEqual(kinds(path, self.ROLE), {"helm-template", "kubernetes"}, path)

    def test_a_template_with_values_to_fill_in_is_not(self):
        filled = self.ROLE.replace("NAME", "{{ .Release.Name }}")
        for path in ("chart/templates/role.yaml", "templates/role.yaml"):          # the second with --root at the chart
            self.assertEqual(kinds(path, filled), {"helm-template"}, path)
        self.assertEqual(kinds("templates/values.yaml", "a: 1\n"), {"helm-template"})
        self.assertEqual(kinds("k8s/role.yaml", self.ROLE), {"kubernetes"})


class AiImportDetectionTests(unittest.TestCase):
    def test_mentions_in_strings_are_not_imports(self):
        self.assertNotIn("ai-code", kinds("scan.py", 'RULES = [("anthropic-api-key", "sk-ant-")]\n'))

    def test_real_imports_in_python_and_js(self):
        self.assertIn("ai-code", kinds("a.py", "from openai import OpenAI\n"))
        self.assertIn("ai-code", kinds("a.py", "import langchain.agents\n"))
        self.assertIn("ai-code", kinds("a.ts", 'import Anthropic from "@anthropic-ai/sdk"\n'))
        self.assertIn("ai-code", kinds("a.js", 'const { OpenAI } = require("openai")\n'))

    def test_scoped_package_detected_regardless_of_binding_name(self):
        self.assertIn("ai-code", kinds("b.ts", 'import Client from "@anthropic-ai/sdk"\n'))
        self.assertIn("ai-code", kinds("c.ts", 'import { ChatOpenAI } from "@langchain/openai"\n'))

    def test_aliases_comments_and_the_vercel_sdk(self):
        for path, text in (("a.py", "import openai as oai\n"), ("a.py", "import os, litellm as llm\n"), ("a.py", "import vllm  # noqa\n"),
                           ("a.py", "import torch; import transformers\n"), ("a.ts", 'import { generateText } from "ai"\n')):
            self.assertIn("ai-code", kinds(path, text), text)
        for path, text in (("a.py", "import os as openai\n"), ("a.py", "from ai import rules\n"), ("a.py", "x = 'import openai'\n")):
            self.assertNotIn("ai-code", kinds(path, text), text)

    def test_an_import_inside_javascript_code(self):
        for text in ('const { OpenAI } = await import("openai");\n', "const sdk = import('@anthropic-ai/sdk')\n", 'const { generateText } = await import(\n  "ai"\n)\n'):
            self.assertIn("ai-code", kinds("route.ts", text), text)
        for text in ('const m = await import("./openai")\n', "await reimport('openai')\n", 'const m = await import("ai-button")\n'):
            self.assertNotIn("ai-code", kinds("route.ts", text), text)

    def test_the_names_the_libraries_are_imported_by(self):
        # LangChain and AutoGen ship as langchain_openai, langchain_core, autogen_agentchat; Google's SDK is imported
        # from the google namespace
        for text in ("from langchain_openai import ChatOpenAI\n", "from langchain_core.prompts import ChatPromptTemplate\n",
                     "import langchain_anthropic\n", "from langchain_community.llms import Ollama\n",
                     "from autogen_agentchat.agents import AssistantAgent\n", "from google import genai\n",
                     "from google import auth, genai\n", "from google import (\n    genai,\n)\n", "import google.generativeai as genai\n",
                     "from google.genai import types\n", "from llama_index.core import VectorStoreIndex\n"):
            self.assertIn("ai-code", kinds("a.py", text), text)
        for text in ("from google import auth\n", "from google.cloud import storage\n", "import mcpack\n",
                     "from langchainx import y\n", "from google import genaix\n", "from os import path as genai\n"):
            self.assertNotIn("ai-code", kinds("a.py", text), text)

    def test_other_names_of_javascript_and_dockerfiles(self):
        for path in ("server.mjs", "server.cjs"):
            self.assertIn("lang:javascript", kinds(path, ""), path)
        for path in ("server.mts", "server.cts"):
            self.assertIn("lang:typescript", kinds(path, ""), path)
        for path in ("api.Dockerfile", "Containerfile.dev", "docker/web.dockerfile"):
            self.assertIn("dockerfile", kinds(path, ""), path)
        self.assertNotIn("dockerfile", kinds("Dockerfile.dockerignore", ""))

    def test_a_dockerfile_with_a_hyphen_or_an_underscore_in_its_name(self):
        for path in ("Dockerfile-dev", "docker/Dockerfile_custom", "Dockerfile-py3.12", "Dockerfile-8+", "Containerfile-gpu"):
            self.assertIn("dockerfile", kinds(path, ""), path)
        for path in ("Dockerfile-dev.dockerignore", "Dockerfile_lint.py", "Dockerfile-notes.md", "Dockerfile-schema.json",
                     "Dockerfile-lint.sh", "Dockerfiles", "Dockerfile-", "dockerfile_parser"):
            self.assertNotIn("dockerfile", kinds(path, ""), path)


class LongFileClassificationTests(unittest.TestCase):
    """Every file of a pull request is classified, whatever is in it, up to 1 MB."""

    def test_a_file_of_empty_lines_or_of_lists_that_never_close(self):
        import time
        for text in ("\n" * 100_000, "from a import (\n" * 30_000):
            start = time.perf_counter()
            self.assertNotIn("ai-code", kinds("a.py", text))
            self.assertLess(time.perf_counter() - start, 5, text[:5])              # the first took 19 seconds
        for text in ("\n\n  from openai import OpenAI\n", "from langchain import (  # noqa\n    hub,\n)\n", "from google import (\n    genai,\n)\n"):
            self.assertIn("ai-code", kinds("a.py", text), text)
        self.assertIn("ai-code", kinds("a.ts", "\n\n  import 'openai'\n"))


class StagedModeTests(unittest.TestCase):
    def test_only_staged_content_is_reviewed(self):
        import subprocess

        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        root = git_repo({"app.py": "x = 1\n"})
        (root / "app.py").write_text("x = 1\nsubprocess.run(c, shell=True)\n")
        subprocess.run(["git", "-C", str(root), "add", "app.py"], check=True)
        # An unstaged edit on top: it is not part of the commit, so it must not be reviewed.
        (root / "app.py").write_text("x = 1\nsubprocess.run(c, shell=True)\nos.system(cmd)\n")
        (root / "new.py").write_text("os.system(cmd)\n")  # untracked, not staged
        result = review(root, staged=True, use_scanners=False)
        self.assertEqual([(f.path, f.line) for f in result.findings], [("app.py", 2)])

    def test_scanners_that_read_other_text_than_what_is_staged_are_said_to(self):
        import io
        import subprocess
        from contextlib import redirect_stderr
        from unittest import mock

        from agentic_code_review.engine import review
        from agentic_code_review.scanners.tools import Scanner
        from tests.helpers import git_repo
        root = git_repo({"app.py": "x = 1\n", "other.py": "x = 1\n"})
        (root / "app.py").write_text("x = 2\n")
        subprocess.run(["git", "-C", str(root), "add", "app.py"], check=True)
        (root / "other.py").write_text("x = 3\n")                             # not staged, so not part of the review

        def said(**kw):
            fake = Scanner("semgrep", "semgrep", frozenset({"app"}), lambda root, files: [])
            with redirect_stderr(io.StringIO()) as err, mock.patch("agentic_code_review.engine.available_scanners", return_value=[fake]):
                review(root, staged=True, **kw)
            return err.getvalue()
        self.assertEqual(said(), "")
        (root / "app.py").write_text("x = 2\ny = 3\n")
        self.assertIn("1 staged file(s) have edits that are not staged", said())
        self.assertEqual(said(use_scanners=False), "")

    def test_staged_conflicts_with_base(self):
        import io
        from contextlib import redirect_stderr

        from agentic_code_review.cli import main
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(main(["review", "--staged", "--base", "origin/main"]), 2)
        self.assertIn("--staged", err.getvalue())


class ShellClassificationTests(unittest.TestCase):
    def test_scripts_by_extension_shebang_and_makefiles(self):
        from agentic_code_review.classify import kinds
        self.assertIn("shell", kinds("scripts/deploy.sh", "echo hi\n"))
        self.assertIn("shell", kinds("bin/release", "#!/usr/bin/env bash\nset -e\n"))
        self.assertIn("shell", kinds("bin/run", "#!/bin/sh\n"))
        self.assertIn("shell", kinds("Makefile", "all:\n\tgo build\n"))
        self.assertNotIn("shell", kinds("bin/tool", "#!/usr/bin/env python3\n"))
        self.assertNotIn("shell", kinds("notes.txt", "#!/bin/sh in a sentence\n"))


class AgentSettingsClassificationTests(unittest.TestCase):
    def test_coding_agent_plugins_and_marketplaces(self):
        for path in (".claude-plugin/marketplace.json", "plugins/x/.claude-plugin/plugin.json", ".grok-plugin/marketplace.json",
                     "external_plugins/acme/.grok-plugin/plugin.json", "plugins/acme/hooks/hooks.json"):
            self.assertIn("agent-plugin", kinds(path, "{}"), path)
        for path in ("package.json", "hooks.json", ".claude/settings.json", "docs/hooks/readme.json"):
            self.assertNotIn("agent-plugin", kinds(path, "{}"), path)

    def test_coding_agent_permission_files(self):
        from agentic_code_review.classify import kinds
        for path in (".claude/settings.json", ".claude/settings.local.json", "svc/.claude/settings.json", ".codex/config.toml"):
            self.assertIn("agent-settings", kinds(path, "{}"), path)
        self.assertNotIn("agent-settings", kinds("settings.json", "{}"))
        self.assertNotIn("agent-settings", kinds("docs/claude/settings.json", "{}"))


class QuotedPathTests(unittest.TestCase):
    def test_unquote(self):
        from agentic_code_review.diff import unquote
        self.assertEqual(unquote('"b/na\\303\\257ve.py"'), "b/naïve.py")
        self.assertEqual(unquote('"b/say \\"hi\\".py"'), 'b/say "hi".py')
        self.assertEqual(unquote("b/plain.py"), "b/plain.py")

    def test_files_with_unusual_names_are_reviewed(self):
        import subprocess

        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        root = git_repo({"naïve.py": "x = 1\n", 'say "hi".py': "x = 1\n"})
        for name in ("naïve.py", 'say "hi".py'):
            (root / name).write_text("x = 1\nos.system(cmd)\n")
        self.assertEqual(sorted(f.path for f in review(root, use_scanners=False).findings), ["naïve.py", 'say "hi".py'])
        self.assertEqual(len(review(root, full=True, use_scanners=False).findings), 2)
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        self.assertEqual(len(review(root, staged=True, use_scanners=False).findings), 2)


    def test_a_line_separator_in_a_name_does_not_hide_the_file(self):
        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        name = "a\u2028b.py"
        root = git_repo({"README.md": "x\n"})
        (root / name).write_text("os.system(cmd)\n")
        self.assertEqual([f.path for f in review(root, use_scanners=False).findings], [name])                # untracked
        root = git_repo({name: "os.system(cmd)\n"})
        self.assertEqual([f.path for f in review(root, full=True, use_scanners=False).findings], [name])     # tracked


class NoMergeBaseTests(unittest.TestCase):
    def test_falls_back_to_a_direct_diff(self):
        import io
        import subprocess
        from contextlib import redirect_stderr

        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        root = git_repo({"a.py": "x = 1\n"})
        run = lambda *a: subprocess.run(["git", "-C", str(root), *a], check=True, capture_output=True)  # noqa: E731
        run("branch", "-m", "main")
        run("checkout", "-q", "--orphan", "feature")  # unrelated history, like a shallow clone without the base
        (root / "a.py").write_text("x = 1\nos.system(cmd)\n")
        run("commit", "-qam", "feature")
        err = io.StringIO()
        with redirect_stderr(err):
            result = review(root, base="main", use_scanners=False)
        self.assertEqual([(f.path, f.line) for f in result.findings], [("a.py", 2)])
        self.assertIn("no merge base", err.getvalue())


class DiffFileTests(unittest.TestCase):
    def test_review_a_patch_from_file_and_stdin(self):
        import io
        import json
        import subprocess
        from contextlib import redirect_stdout
        from unittest import mock

        from agentic_code_review.cli import main
        from tests.helpers import git_repo
        root = git_repo({"a.py": "x = 1\n", "b.py": "y = 1\n"})
        (root / "a.py").write_text("x = 1\nos.system(cmd)\n")
        (root / "b.py").write_text("y = 1\nos.popen(cmd)\n")
        patch = subprocess.run(["git", "-C", str(root), "diff", "-U0", "--", "a.py"], capture_output=True, text=True).stdout
        (root / "change.patch").write_text(patch)

        def paths(*extra, stdin=None):
            buf = io.StringIO()
            with redirect_stdout(buf), mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO((stdin or "").encode()))):
                main(["review", "--root", str(root), "--no-scanners", "--format", "json", "--fail-on", "never", *extra])
            return [(f["path"], f["line"]) for f in json.loads(buf.getvalue())["findings"]]
        self.assertEqual(paths("--diff-file", str(root / "change.patch")), [("a.py", 2)])  # b.py is not in the patch
        self.assertEqual(paths("--diff-file", "-", stdin=patch), [("a.py", 2)])

    def test_a_patch_with_nothing_to_review_in_it_is_refused(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        from agentic_code_review.cli import main
        from tests.helpers import git_repo
        root = git_repo({"a.py": "x = 1\nos.system(cmd)\n"})

        def run(data):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as said, \
                    mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(data))):
                return main(["review", "--root", str(root), "--no-scanners", "--diff-file", "-"]), said.getvalue()
        patch = "--- a/a.py\n+++ b/a.py\n@@ -1,0 +2 @@\n+os.system(cmd)\n"
        self.assertEqual(run(patch.encode()), (1, ""))
        for data in (b"<html>404 Not Found</html>\n", patch.encode("utf-16")):
            code, said = run(data)
            self.assertEqual(code, 2, data)
            self.assertIn("not a unified diff", said)
        code, said = run(patch.replace("b/a.py", "new/a.py").encode())       # diff -ru old new
        self.assertEqual(code, 2)
        self.assertIn("none of its files is under --root", said)
        for data, why in (("diff --cc a.py\nindex 1,2..3\n--- a/a.py\n+++ b/a.py\n@@@ -1,1 -1,1 +1,2 @@@\n  x = 1\n++os.system(cmd)\n", "a merge"),
                          ("diff -r old/a.py new/a.py\n1a2\n> os.system(cmd)\n", "not a unified diff"),
                          ("diff -rc old/a.py new/a.py\n*** old/a.py\n--- new/a.py\n***************\n*** 1 ****\n--- 1,2 ----\n  x = 1\n+ os.system(cmd)\n",
                           "not a unified diff")):
            code, said = run(data.encode())                                  # each passed as a change without findings
            self.assertEqual(code, 2, data)
            self.assertIn(why, said)
        self.assertEqual(run((patch + "@@ -7,0 +8 @@\n+@@@ -1\n").encode()), (1, ""))      # an added line that looks like one
        # Nothing changed, a change of mode, a file that is gone, and one missing file among others are still reviewed.
        for data in ("", "\n", "diff --git a/a.py b/a.py\nold mode 100644\nnew mode 100755\n",
                     "--- a/b.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n"):
            self.assertEqual(run(data.encode()), (0, ""), data)
        self.assertEqual(run((patch.replace("a.py", "gone.py") + patch).encode()), (1, ""))

    def test_diff_file_conflicts_with_other_modes(self):
        import io
        from contextlib import redirect_stderr

        from agentic_code_review.cli import main
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["review", "--diff-file", "-", "--all"]), 2)

    def test_an_empty_diff_file_name_is_not_a_review_of_the_working_tree(self):
        # --diff-file "$PATCH" with the variable unset: the clean checkout was compared with HEAD and passed
        import contextlib
        import io

        from agentic_code_review.cli import main
        from tests.helpers import git_repo
        root = git_repo({"a.py": "x = 1\n"})
        for name in ("", " "):
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(["review", "--root", str(root), "--no-scanners", "--diff-file", name]), 2)
            self.assertEqual((out.getvalue(), "--diff-file is empty" in err.getvalue()), ("", True))


class ComposeClassificationTests(unittest.TestCase):
    def test_compose_file_names(self):
        from agentic_code_review.classify import kinds
        for name in ("docker-compose.yml", "compose.yaml", "deploy/docker-compose.prod.yml", "compose.override.yaml"):
            self.assertEqual(kinds(name, "services:\n  web:\n    image: x\n"), {"compose"}, name)
        self.assertNotIn("compose", kinds("k8s/composer.yaml", "apiVersion: v1\nkind: Pod\n"))


class AgentInstructionClassificationTests(unittest.TestCase):
    def test_instruction_files(self):
        from agentic_code_review.classify import kinds
        for path in ("AGENTS.md", "services/api/CLAUDE.md", ".cursorrules", ".cursor/rules/style.mdc", ".windsurfrules",
                     ".github/copilot-instructions.md", ".github/instructions/py.instructions.md", ".clinerules/deploy.md"):
            self.assertIn("agent-instructions", kinds(path, "Be concise.\n"), path)
        for path in ("README.md", "docs/agents.txt", "notes/claude.mdx"):
            self.assertNotIn("agent-instructions", kinds(path, "x\n"), path)


class ContextLineTests(unittest.TestCase):
    def test_only_plus_lines_count_in_diffs_with_context(self):
        from agentic_code_review.diff import parse_unified_diff
        d = ("--- a/x.py\n+++ b/x.py\n@@ -1,4 +1,5 @@\n a = 1\n+b = 2\n c = 3\n-d = 4\n+d = 5\n e = 6\n"
             "\\ No newline at end of file\n@@ -20,2 +21,3 @@\n y = 1\n+z = 2\n w = 3\n"
             "--- /dev/null\n+++ b/new.py\n@@ -0,0 +1,2 @@\n+one\n+two\n")
        files = parse_unified_diff(d)
        self.assertEqual(sorted(files["x.py"].added_lines), [2, 4, 22])
        self.assertEqual(sorted(files["new.py"].added_lines), [1, 2])

    def test_the_timestamp_after_a_name_from_diff_u_is_not_part_of_it(self):
        d = ("--- o.py\t2026-12-18 11:02:42.000000000 +0530\n+++ o.py\t2026-12-18 11:03:10.000000000 +0530\n"
             "@@ -1 +1,2 @@\n x\n+import pickle\n")
        self.assertEqual({k: sorted(v.added_lines) for k, v in parse_unified_diff(d).items()}, {"o.py": [2]})

    def test_a_quoted_name_with_a_tab_keeps_it(self):
        d = '--- "a/t\\tx.py"\n+++ "b/t\\tx.py"\n@@ -0,0 +1 @@\n+x\n'
        self.assertEqual(list(parse_unified_diff(d)), ["t\tx.py"])

    def test_a_form_feed_inside_a_line_does_not_end_it(self):
        d = "--- a/o.py\n+++ b/o.py\n@@ -1,0 +2,2 @@\n+\x0cy = 1\n+z = 2\n"
        self.assertEqual(sorted(parse_unified_diff(d)["o.py"].added_lines), [2, 3])

    def test_a_unicode_line_separator_inside_a_line_does_not_end_it(self):
        d = "--- a/o.py\n+++ b/o.py\n@@ -1,0 +2,2 @@\n+s = 'a\u2028b'\n+z = 2\n"
        self.assertEqual(sorted(parse_unified_diff(d)["o.py"].added_lines), [2, 3])

    def test_a_plus_plus_plus_line_inside_a_hunk_is_content(self):
        from agentic_code_review.diff import parse_unified_diff
        d = "--- a/n.md\n+++ b/n.md\n@@ -1,0 +1,1 @@\n+++ b/heading-looking-text\n"
        self.assertEqual(list(parse_unified_diff(d)), ["n.md"])  # not mistaken for a new file header
        self.assertEqual(sorted(parse_unified_diff(d)["n.md"].added_lines), [1])

    def test_piped_context_diff_reports_only_changed_lines(self):
        import subprocess

        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        root = git_repo({"a.py": "os.system(a)\nx = 1\n"})
        (root / "a.py").write_text("os.system(a)\nx = 1\nos.popen(b)\n")
        patch = subprocess.run(["git", "-C", str(root), "diff"], capture_output=True, text=True).stdout  # default -U3
        self.assertEqual([f.line for f in review(root, use_scanners=False, diff_text=patch).findings], [3])

    def test_untracked_files_are_still_fully_reviewed(self):
        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        root = git_repo({"a.py": "x = 1\n"})
        (root / "new.py").write_text("x = 1\nos.system(a)\n")
        self.assertEqual([(f.path, f.line) for f in review(root, use_scanners=False).findings], [("new.py", 2)])


class NoCommitYetTests(unittest.TestCase):
    def test_every_file_of_a_new_repository_is_new(self):
        import subprocess
        import tempfile
        from pathlib import Path

        from agentic_code_review.agent.run import build_request
        from agentic_code_review.engine import review
        root = Path(tempfile.mkdtemp(prefix="acr-test-"))
        subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
        (root / "a.py").write_text("x = 1\nos.system(cmd)\n")
        (root / "b.py").write_text("os.popen(cmd)\n")
        subprocess.run(["git", "-C", str(root), "add", "a.py"], check=True)
        result = review(root, use_scanners=False)
        self.assertEqual([(f.path, f.line) for f in result.findings], [("a.py", 2), ("b.py", 1)])
        for line in ("+os.system(cmd)", "+os.popen(cmd)"):
            self.assertIn(line, build_request(result, root))


class NotAGitRepositoryTests(unittest.TestCase):
    """A source export or an unpacked release has no .git; `--all` reviews it, and the other modes say why they cannot."""

    def setUp(self):
        import tempfile
        from pathlib import Path
        self.root = Path(tempfile.mkdtemp(prefix="acr-nogit-"))
        (self.root / "app.py").write_text("import os\nos.system(user_cmd)\n")
        (self.root / "pkg").mkdir()
        (self.root / "pkg" / "util.py").write_text("x = 1\n")
        for skipped in ("node_modules/dep", "__pycache__", ".venv/lib", ".git/hooks"):
            (self.root / skipped).mkdir(parents=True)
            (self.root / skipped / "f.py").write_text("os.system(user_cmd)\n")

    def test_every_file_is_listed_without_the_installed_and_generated_directories(self):
        from agentic_code_review import diff
        files = diff.all_files(self.root)
        self.assertEqual(sorted(files), ["app.py", "pkg/util.py"])
        self.assertEqual(files["app.py"].added_lines, {1, 2})

    def test_a_symbolic_link_is_not_followed_out_of_the_tree(self):
        import tempfile
        from pathlib import Path

        from agentic_code_review import diff
        outside = Path(tempfile.mkdtemp(prefix="acr-outside-")) / "secret.py"
        outside.write_text("os.system(user_cmd)\n")
        (self.root / "link.py").symlink_to(outside)
        (self.root / "linked_dir").symlink_to(outside.parent, target_is_directory=True)
        self.assertEqual(sorted(diff.all_files(self.root)), ["app.py", "pkg/util.py"])

    def test_a_full_review_finds_what_is_in_the_tree(self):
        from agentic_code_review import engine
        result = engine.review(self.root, full=True, use_scanners=False)
        self.assertEqual([(f.rule_id, f.path, f.line) for f in result.findings if f.rule_id == "ACR-APP-002"],
                         [("ACR-APP-002", "app.py", 2)])

    def test_the_other_modes_say_to_use_all(self):
        import io
        from contextlib import redirect_stderr

        from agentic_code_review.cli import main
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["review", "--root", str(self.root), "--no-scanners"])
        self.assertEqual(code, 2)
        self.assertIn("is not a git repository; use --all to review every file in a directory", err.getvalue())

    def test_a_git_failure_inside_a_repository_is_still_raised(self):
        import subprocess
        from unittest import mock

        from agentic_code_review import diff
        boom = subprocess.CalledProcessError(1, "git", stderr="fatal: bad object")
        with mock.patch.object(diff, "in_work_tree", return_value=True), \
                mock.patch.object(diff.subprocess, "run", side_effect=boom):
            with self.assertRaises(subprocess.CalledProcessError):
                diff.all_files(self.root)


class SubdirectoryRootTests(unittest.TestCase):
    """--root a subdirectory of the repository, as for one service of a monorepo."""

    def setUp(self):
        import subprocess

        from tests.helpers import git_repo
        self.repo = git_repo({"svc/app.py": "x = 1\n", "other/app.py": "x = 1\n"})
        self.run_git = lambda *a: subprocess.run(["git", "-C", str(self.repo), *a], check=True, capture_output=True)
        for d in ("svc", "other"):
            (self.repo / d / "app.py").write_text("x = 1\nos.system(cmd)\n")

    def found(self, **kw):
        from agentic_code_review.engine import review
        return [(f.path, f.line) for f in review(self.repo / "svc", use_scanners=False, **kw).findings]

    def test_workspace_changes_under_the_root_are_reviewed_with_paths_relative_to_it(self):
        self.assertEqual(self.found(), [("app.py", 2)])

    def test_staged_changes_under_the_root_are_reviewed(self):
        self.run_git("add", ".")
        (self.repo / "svc" / "app.py").write_text("x = 1\n")  # the unstaged undo is not what will be committed
        self.assertEqual(self.found(staged=True), [("app.py", 2)])

    def test_a_branch_diff_under_the_root_is_reviewed(self):
        self.run_git("branch", "-m", "main")
        self.run_git("checkout", "-qb", "feature")
        self.run_git("commit", "-qam", "feature")
        self.assertEqual(self.found(base="main"), [("app.py", 2)])

    def test_the_ai_reviewer_reads_the_same_paths(self):
        from agentic_code_review.diff import unified_text
        text = unified_text(self.repo / "svc", None, None)
        self.assertIn("+++ b/app.py", text)
        self.assertNotIn("other/app.py", text)


class GitDiffSettingsTests(unittest.TestCase):
    """What the user's git configuration does to `git diff` must not decide which files are reviewed."""

    def found(self, *config):
        import subprocess

        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        root = git_repo({"b/app.py": "x = 1\n"})
        subprocess.run(["git", "-C", str(root), "config", *config], check=True)
        (root / "b" / "app.py").write_text("x = 1\nos.system(cmd)\n")
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        return [[(f.path, f.line) for f in review(root, use_scanners=False, staged=staged).findings] for staged in (False, True)]

    def test_other_path_prefixes_and_an_external_diff_change_nothing(self):
        want = [[("b/app.py", 2)]] * 2
        for config in (("diff.mnemonicPrefix", "true"), ("diff.noprefix", "true"), ("diff.external", "true")):
            self.assertEqual(self.found(*config), want, config)

    def test_a_copy_of_a_file_is_a_new_file(self):
        import subprocess

        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        body = "x = 1\n" * 9 + "os.system(cmd)\n"
        root = git_repo({"app.py": body, "moved.py": body.replace("x", "y")})
        for command in (("config", "diff.renames", "copies"), ("mv", "moved.py", "new.py")):
            subprocess.run(["git", "-C", str(root), *command], check=True)
        (root / "copy.py").write_text(body)
        (root / "app.py").write_text(body + "x = 2\n")                         # git looks for the source among changed files
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        found = [(f.path, f.line) for f in review(root, use_scanners=False, staged=True).findings]
        self.assertEqual(found, [("copy.py", 10)])                             # and a file that only moved still is none

    def test_a_piped_diff_with_mnemonic_prefixes(self):
        body = "--- {}\n+++ w/app.py\n@@ -1,0 +2 @@\n+os.system(cmd)\n"
        for old in ("i/app.py", "/dev/null"):
            files = parse_unified_diff("diff --git i/app.py w/app.py\n" + body.format(old))
            self.assertEqual(list(files), ["app.py"])
        # the same letter on both sides is a directory of that name (diff.noprefix)
        files = parse_unified_diff("diff --git w/app.py w/app.py\n" + body.format("w/app.py"))
        self.assertEqual(list(files), ["w/app.py"])


class GitAttributesTests(unittest.TestCase):
    def test_a_source_file_marked_binary_is_still_reviewed(self):
        import subprocess

        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        root = git_repo({"app.py": "x = 1\n", "weights.bin": "x\n"})
        git = lambda *a: subprocess.run(["git", "-C", str(root), *a], check=True, capture_output=True)  # noqa: E731
        git("branch", "-m", "main")
        git("checkout", "-qb", "feature")
        (root / ".gitattributes").write_text("*.py -diff\n")
        (root / "app.py").write_text("x = 1\nos.system(cmd)\n")
        (root / "weights.bin").write_bytes(b"\x00\x01\n@@ -1 +1 @@\n+x\n")
        git("add", ".")
        for mode in ({}, {"staged": True}):
            result = review(root, use_scanners=False, **mode)
            self.assertEqual([(f.path, f.line) for f in result.findings], [("app.py", 2)], mode)
            self.assertEqual(result.skipped, ["weights.bin"], mode)
        git("commit", "-qm", "feature")
        self.assertEqual([(f.path, f.line) for f in review(root, base="main", use_scanners=False).findings], [("app.py", 2)])

    def test_a_link_replaced_by_a_file_is_reviewed(self):
        import subprocess

        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        root = git_repo({"real.py": "x = 1\n"})
        (root / "app.py").symlink_to("real.py")
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-qm", "link"], check=True)
        (root / "app.py").unlink()
        (root / "app.py").write_text("os.system(cmd)\n")
        self.assertEqual([(f.path, f.line) for f in review(root, use_scanners=False).findings], [("app.py", 1)])


class RangeContentTests(unittest.TestCase):
    """--base reviews a range of commits: the text the rules read is the last commit's, as the line numbers are."""

    def setUp(self):
        import subprocess

        from tests.helpers import git_repo
        self.root = git_repo({"svc/README.md": "x\n", "svc/old.py": "x = 1\n"})
        self.git = lambda *a: subprocess.run(["git", "-C", str(self.root), *a], check=True, capture_output=True)
        self.git("branch", "-M", "main")
        self.git("checkout", "-qb", "feature")
        (self.root / "svc/app.py").write_text("import os\nos.system(cmd)\n")
        (self.root / "svc/old.py").write_text("x = 1\nos.popen(cmd)\n")
        self.git("add", ".")
        self.git("commit", "-qm", "feature")

    def found(self, root="", **mode):
        import io
        from contextlib import redirect_stderr

        from agentic_code_review.engine import review
        with redirect_stderr(io.StringIO()) as said:
            result = review(self.root / root, base="main", use_scanners=False, **mode)
        self.assertEqual(result.skipped, [])
        return sorted((f.path, f.line) for f in result.findings), said.getvalue()

    def test_a_branch_that_is_not_checked_out_is_reviewed(self):
        self.git("checkout", "-q", "main")
        self.assertEqual(self.found(head="feature")[0], [("svc/app.py", 2), ("svc/old.py", 2)])
        found, said = self.found("svc", head="feature")
        self.assertEqual(found, [("app.py", 2), ("old.py", 2)])
        self.assertIn("2 changed file(s) are not on disk as they are in feature", said)

    def test_an_edit_that_is_not_committed_does_not_move_the_lines(self):
        self.assertEqual(self.found(), ([("svc/app.py", 2), ("svc/old.py", 2)], ""))
        (self.root / "svc/app.py").write_text("import os\n\n\nos.system(cmd)\n")
        (self.root / "svc/old.py").unlink()
        self.assertEqual(self.found()[0], [("svc/app.py", 2), ("svc/old.py", 2)])


class SymbolicLinkTests(unittest.TestCase):
    """git keeps a link as the path it leads to, so what it leads to is not the link's text."""

    def setUp(self):
        import subprocess

        from tests.helpers import git_repo
        self.root = git_repo({"app.py": "import os\nos.system(cmd)\n"})
        self.stage = lambda: subprocess.run(["git", "-C", str(self.root), "add", "."], check=True)

    def found(self, **mode):
        from agentic_code_review.engine import review
        return [(f.path, f.line) for f in review(self.root, use_scanners=False, **mode).findings]

    def test_a_linked_file_is_reported_once(self):
        (self.root / "link.py").symlink_to("app.py")
        self.assertEqual(self.found(), [])
        self.stage()
        self.assertEqual(self.found(full=True), [("app.py", 2)])

    def test_the_first_line_of_the_target_is_not_the_links_change(self):
        (self.root / "app.py").write_text("os.system(other)\n")
        (self.root / "link.py").symlink_to("app.py")
        self.stage()
        for mode in ({}, {"staged": True}):
            self.assertEqual(self.found(**mode), [("app.py", 1)], mode)

    def test_a_new_link_does_not_hand_the_ai_reviewer_a_file_outside_the_repository(self):
        import tempfile
        from pathlib import Path

        from agentic_code_review.agent.run import build_request
        from agentic_code_review.engine import review
        outside = Path(tempfile.mkdtemp(prefix="acr-outside-")) / "letter.txt"
        outside.write_text("nobody else should read this\n")
        (self.root / "notes.txt").symlink_to(outside)
        (self.root / "new.py").write_text("x = 1\n")
        request = build_request(review(self.root, use_scanners=False), self.root)
        self.assertIn("+x = 1", request)
        self.assertNotIn("nobody else", request)


class OtherLineBreakTests(unittest.TestCase):
    """A line ends at a newline only: git, the diff parser and the rules must agree on every line's number."""

    def test_findings_after_a_page_break_are_on_the_changed_line(self):
        import subprocess
        import tempfile
        from pathlib import Path

        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        for name, mark in (("form feed", b"\x0c\n"), ("separator in a string", "s = 'a\u2028b'\n".encode()),
                           ("carriage return", b"s = 'a\rb'\n"), ("windows line ends", b"s = 1\r\n")):
            root = git_repo({"README.md": "x\n"})
            (root / "app.py").write_bytes(b"import os\n" + mark + b"os.popen(old)\nx = 1\n")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-qm", "app"], check=True)
            (root / "app.py").write_bytes(b"import os\n" + mark + b"os.popen(old)\nx = 1\ny = 2\nos.system(cmd)\n" + mark + b"z = 3\n")
            patch = subprocess.run(["git", "-C", str(root), "diff"], capture_output=True).stdout
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            for mode in ({}, {"staged": True}):
                found = [(f.rule_id, f.line) for f in review(root, use_scanners=False, **mode).findings]
                self.assertEqual(found, [("ACR-APP-002", 6)], (name, mode))
            with tempfile.TemporaryDirectory() as tmp:
                Path(tmp, "p.diff").write_bytes(patch)
                self.assertEqual(self.cli_lines(root, str(Path(tmp, "p.diff"))), [6], name)

    def test_the_ai_reviewer_reads_an_untracked_file_with_the_same_line_numbers(self):
        from agentic_code_review.diff import unified_text
        from tests.helpers import git_repo
        root = git_repo({"README.md": "x\n"})
        for mark in (b"\x0c\n", "s = 'a\u2028b'\n".encode(), b"s = 'a\rb'\n", b"s = 1\r\n", b""):
            (root / "new.py").write_bytes(b"import os\n" + mark + b"os.system(cmd)\n")
            text = unified_text(root, None, None)
            lines = text[text.index("@@"):].split("\n")
            line = 3 if mark else 2
            self.assertEqual(lines[0], f"@@ -0,0 +1,{line} @@", mark)
            self.assertEqual(lines[line], "+os.system(cmd)", mark)

    def cli_lines(self, root, patch):
        import io
        import json
        from contextlib import redirect_stdout

        from agentic_code_review.cli import main
        with redirect_stdout(io.StringIO()) as out:
            main(["review", "--root", str(root), "--no-scanners", "--format", "json", "--diff-file", patch])
        return [f["line"] for f in json.loads(out.getvalue())["findings"]]


class ByteOrderMarkTests(unittest.TestCase):
    def test_the_first_line_of_a_file_saved_with_a_byte_order_mark_is_read(self):
        import subprocess

        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        root = git_repo({"README.md": "x\n"})
        (root / "Dockerfile").write_bytes(b"\xef\xbb\xbfFROM python:latest\nUSER 1000\n")
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        for mode in ({}, {"staged": True}, {"full": True}):
            self.assertEqual([(f.rule_id, f.line) for f in review(root, use_scanners=False, **mode).findings], [("ACR-DOCKER-001", 1)], mode)
