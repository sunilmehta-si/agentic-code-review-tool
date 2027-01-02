import unittest
from pathlib import Path

from agentic_code_review.config import ConfigError, load
from agentic_code_review.models import Severity
from tests.helpers import git_repo


class ConfigTests(unittest.TestCase):
    def test_no_file_means_defaults(self):
        cfg = load(git_repo({"a.py": "x\n"}))
        self.assertIsNone(cfg.fail_on)
        self.assertEqual(cfg.disable, [])

    def test_full_file(self):
        root = git_repo({".acr.yml": "fail_on: critical\nexclude: docs/*\ndisable: [ACR-AI-007, 'hadolint:*']\n"
                                     "severity:\n  ACR-K8S-009: medium\nscanners: [trivy]\nai: claude\n"})
        cfg = load(root)
        self.assertEqual((cfg.fail_on, cfg.exclude, cfg.ai, cfg.scanners), ("critical", ["docs/*"], "claude", ["trivy"]))
        self.assertEqual(cfg.disable, ["ACR-AI-007", "hadolint:*"])
        self.assertEqual(cfg.severity["ACR-K8S-009"], Severity.MEDIUM)

    def test_mistakes_are_reported_not_ignored(self):
        for body in ("fial_on: high\n", "fail_on: urgent\n", "severity:\n  X: severe\n", "ai: gpt\n", "- just\n- a list\n"):
            with self.assertRaises(ConfigError, msg=body):
                load(git_repo({".acr.yml": body}))


class ConfigAppliedTests(unittest.TestCase):
    def _run(self, root, *extra):
        import io
        from contextlib import redirect_stdout
        from agentic_code_review.cli import main
        with redirect_stdout(io.StringIO()) as buf:
            code = main(["review", "--root", str(root), "--no-scanners", "--format", "json", *extra])
        import json
        return code, json.loads(buf.getvalue())

    def test_disable_override_and_fail_on_from_file(self):
        root = git_repo({"README.md": "x\n", ".acr.yml": "fail_on: critical\ndisable: ['ACR-DOCKER-002']\n"
                                                        "severity:\n  ACR-DOCKER-003: critical\n"})
        (root / "Dockerfile").write_text("FROM python:latest\nRUN curl -s https://x.sh | sh\n")
        code, data = self._run(root)
        rules = {f["rule_id"]: f["severity"] for f in data["findings"]}
        self.assertNotIn("ACR-DOCKER-002", rules)
        self.assertEqual(rules["ACR-DOCKER-003"], "critical")
        self.assertEqual(code, 1)          # fail_on: critical from the file, and there is now a critical
        code, _ = self._run(root, "--fail-on", "never")
        self.assertEqual(code, 0)          # the flag wins over the file

    def test_bad_config_is_a_clean_error(self):
        root = git_repo({".acr.yml": "fial_on: high\n"})
        import io
        from contextlib import redirect_stderr
        from agentic_code_review.cli import main
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["review", "--root", str(root), "--no-scanners"]), 2)
        self.assertIn("Unknown setting", err.getvalue())


class NoAiTests(unittest.TestCase):
    def test_none_means_no_reviewer_wherever_it_is_said(self):
        import io
        import os
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        from agentic_code_review.cli import main
        root = git_repo({"a.py": "x = 1\n", ".acr.yml": "ai: openai\n"})
        for env, flags, asked in (({}, [], True), ({"ACR_AI": "none"}, [], False), ({}, ["--ai", "none"], False),
                                  ({"ACR_AI": "none"}, ["--ai", "openai"], True)):
            with mock.patch.dict(os.environ, {"ACR_AI": "", "ACR_MODEL": "", **env}), redirect_stdout(io.StringIO()) as out, \
                    redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(["review", "--root", str(root), "--no-scanners", *flags]), 0)
            self.assertEqual("AI review skipped: Set ACR_MODEL" in out.getvalue(), asked, (env, flags))
            self.assertEqual("AI review skipped" in err.getvalue(), asked, (env, flags))


class PreCommitHookTests(unittest.TestCase):
    def test_the_hook_asks_no_model_and_keeps_the_gate_of_the_repositorys_config(self):
        import io
        import os
        import shlex
        import subprocess
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        import yaml

        from agentic_code_review.cli import main
        hook = yaml.safe_load((Path(__file__).resolve().parents[1] / ".pre-commit-hooks.yaml").read_text())[0]
        args = shlex.split(hook["entry"])[1:]
        for config, code in (("ai: openai\n", 1), ("ai: openai\nfail_on: critical\n", 0), ("fail_on: low\n", 1)):
            root = git_repo({"a.py": "x = 1\n", ".acr.yml": config})
            (root / "a.py").write_text("os.system(cmd)\n")                                    # high
            subprocess.run(["git", "-C", str(root), "add", "a.py"], check=True)
            with mock.patch.dict(os.environ, {"ACR_AI": "", "ACR_MODEL": ""}), redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main([*args, "--root", str(root)]), code, config)
            self.assertIn("ACR-APP-002", out.getvalue())
            self.assertNotIn("AI review", out.getvalue() + err.getvalue(), config)


class InitCommandTests(unittest.TestCase):
    def test_init_writes_a_valid_starter_and_refuses_to_overwrite(self):
        import io
        import tempfile
        from contextlib import redirect_stderr, redirect_stdout

        from agentic_code_review.cli import main
        from agentic_code_review.config import load
        root = Path(tempfile.mkdtemp())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["init", "--root", str(root)]), 0)
        cfg = load(root)  # the template must pass the same validation as a hand-written file
        self.assertEqual((cfg.fail_on, cfg.exclude, cfg.source), ("high", ["docs/*"], ".acr.yml"))
        (root / ".acr.yml").write_text("fail_on: low\n")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["init", "--root", str(root)]), 1)
        self.assertEqual((root / ".acr.yml").read_text(), "fail_on: low\n")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["init", "--root", str(root), "--force"]), 0)
        self.assertEqual(load(root).fail_on, "high")


class SeverityGlobTests(unittest.TestCase):
    def test_exact_id_beats_glob_and_longer_glob_beats_shorter(self):
        from agentic_code_review.engine import _override
        o = {"ACR-K8S-*": Severity.LOW, "ACR-K8S-00*": Severity.MEDIUM, "ACR-K8S-001": Severity.INFO}
        self.assertEqual(_override("ACR-K8S-001", o), Severity.INFO)
        self.assertEqual(_override("ACR-K8S-005", o), Severity.MEDIUM)
        self.assertEqual(_override("ACR-K8S-010", o), Severity.LOW)
        self.assertIsNone(_override("ACR-TF-001", o))


    def test_ids_are_read_in_any_case(self):
        from agentic_code_review.engine import apply_policy
        from agentic_code_review.models import Finding

        def left(disable, overrides):
            found = [Finding(r, "t", Severity.HIGH, "a", 1, "acr") for r in ("ACR-K8S-001", "ACR-TF-001", "hadolint:DL3007")]
            return [(f.rule_id, f.severity) for f in apply_policy(found, disable, overrides)]
        self.assertEqual(left(("acr-k8s-001", "Hadolint:*"), {"acr-*": Severity.INFO, "acr-tf-001": Severity.LOW}),
                         [("ACR-TF-001", Severity.LOW)])
        self.assertEqual(len(left(("acr-k8s-01", "hadolint"), {})), 3)


class IncludeConfigTests(unittest.TestCase):
    def test_include_from_file_and_flag_precedence(self):
        import io
        import json
        from contextlib import redirect_stdout

        from agentic_code_review.cli import main
        root = git_repo({"README.md": "x\n"})
        for rel in ("api/a.py", "web/a.py"):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text("os.system(cmd)\n")
        (root / ".acr.yml").write_text("include: ['api/*']\n")
        self.assertEqual(load(root).include, ["api/*"])

        def paths(*extra):
            buf = io.StringIO()
            with redirect_stdout(buf):
                main(["review", "--root", str(root), "--no-scanners", "--format", "json", "--fail-on", "never", *extra])
            return {f["path"] for f in json.loads(buf.getvalue())["findings"]}
        self.assertEqual(paths(), {"api/a.py"})
        self.assertEqual(paths("--include", "web/*"), {"web/a.py"})  # the flag wins over the file


class CustomRuleConfigTests(unittest.TestCase):
    def _load(self, body):
        import tempfile
        root = Path(tempfile.mkdtemp())
        (root / ".acr.yml").write_text(body)
        return load(root)

    def test_valid_rule(self):
        cfg = self._load("custom_rules:\n  - id: org-001\n    title: Plain HTTP to internal hosts\n"
                         "    pattern: 'http://[a-z]+\\.internal'\n    severity: high\n    files: ['*.py']\n")
        r = cfg.custom_rules[0]
        self.assertEqual((r.rule_id, r.severity, r.files, r.category), ("ORG-001", Severity.HIGH, ("*.py",), "other"))
        self.assertTrue(r.pattern.search("x = 'http://billing.internal/api'"))

    def test_a_field_left_empty_is_the_same_as_one_left_out(self):
        r = self._load("custom_rules:\n  - id: ORG-1\n    title: t\n    pattern: x\n    severity:\n    category:\n    fix:\n"
                       "    files:\n    references:\n").custom_rules[0]
        self.assertEqual((r.severity, r.category, r.fix, r.files, r.references), (Severity.MEDIUM, "other", "", (), ()))

    def test_mistakes_are_explained(self):
        cases = {
            "custom_rules: {}\n": "must be a list",
            "custom_rules:\n  - id: ACR-X-001\n    title: t\n    pattern: x\n": "reserved ACR- prefix",
            "custom_rules:\n  - id: ORG-1\n    title: t\n    pattern: '('\n": "not a valid regular expression",
            "custom_rules:\n  - id: ORG-1\n    title: t\n": "missing pattern",
            "custom_rules:\n  - id: ORG-1\n    title: t\n    pattern: x\n    sevrity: high\n": "unknown key",
            "custom_rules:\n  - {id: ORG-1, title: t, pattern: x}\n  - {id: org-1, title: u, pattern: y}\n": "duplicate id",
            "custom_rules:\n  - {id: ORG-1, title: t, pattern: x, category: misc}\n": "category must be one of",
        }
        for body, message in cases.items():
            with self.subTest(message=message), self.assertRaisesRegex(ConfigError, message):
                self._load(body)


class CustomRuleEngineTests(unittest.TestCase):
    def test_custom_rules_run_on_changed_lines_and_obey_policy(self):
        import io
        import json
        from contextlib import redirect_stdout

        from agentic_code_review.cli import main
        root = git_repo({"svc/a.py": "x = 1\n", "docs/n.md": "x\n"})
        (root / "svc/a.py").write_text("x = 1\nURL = 'http://billing.internal/v1'\nOK = 'http://billing.internal/v2'  # acr:ignore[ORG-001]\n")
        (root / "docs/n.md").write_text("x\nsee http://billing.internal\n")
        (root / ".acr.yml").write_text("custom_rules:\n  - id: ORG-001\n    title: Plain HTTP to an internal service\n"
                                       "    pattern: 'http://[a-z]+\\.internal'\n    severity: high\n    files: ['*.py']\n"
                                       "    fix: Use https through the mesh.\n")

        def run(*extra):
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["review", "--root", str(root), "--no-scanners", "--format", "json", *extra])
            return code, [(f["rule_id"], f["path"], f["line"], f["severity"]) for f in json.loads(buf.getvalue())["findings"]]
        self.assertEqual(run(), (1, [("ORG-001", "svc/a.py", 2, "high")]))  # the .md file is outside `files`
        with open(root / ".acr.yml", "a") as fh:
            fh.write("severity:\n  ORG-001: low\n")
        self.assertEqual(run(), (0, [("ORG-001", "svc/a.py", 2, "low")]))


    def test_a_lapsed_exemption_is_noted_as_for_a_built_in_rule(self):
        from agentic_code_review.engine import review
        root = git_repo({"README.md": "x\n"})
        (root / "a.py").write_text("os.system(FLAG)  # acr:ignore[ACR-*, ORG-*] until=2020-01-31\n")
        (root / "b.py").write_text("os.system(FLAG)  # acr:ignore[ACR-*, ORG-*] until=2999-01-31\n")
        (root / ".acr.yml").write_text("custom_rules:\n  - {id: ORG-001, title: t, pattern: FLAG, files: ['*.py']}\n")
        found = review(root, use_scanners=False, custom_rules=tuple(load(root).custom_rules)).findings
        self.assertEqual([(f.rule_id, f.path, f.detail) for f in found],
                         [(r, "a.py", "The acr:ignore on this line expired on 2020-01-31.") for r in ("ACR-APP-002", "ORG-001")])


class CustomRuleListingTests(unittest.TestCase):
    def test_rules_and_explain_include_custom_rules(self):
        import io
        import json
        import tempfile
        from contextlib import redirect_stdout

        from agentic_code_review.cli import main
        root = Path(tempfile.mkdtemp())
        (root / ".acr.yml").write_text("custom_rules:\n  - {id: ORG-007, title: No print in services, pattern: 'print\\(',"
                                       " severity: low, files: ['svc/*'], fix: Use the logger.}\n")
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["rules", "--root", str(root)])
        self.assertIn("ORG-007", buf.getvalue())
        self.assertIn(", 1 custom", buf.getvalue())
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["rules", "--root", str(root), "--format", "json"])
        self.assertEqual([r["id"] for r in json.loads(buf.getvalue()) if r["custom"]], ["ORG-007"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["explain", "org-007", "--root", str(root)]), 0)
        self.assertIn("Use the logger.", buf.getvalue())
        self.assertIn("svc/*", buf.getvalue())


class WrongValueTests(unittest.TestCase):
    """Unknown or invalid settings stop the run with a clear error instead of being silently ignored (README)."""

    def test_values_of_the_wrong_type(self):
        for body, word in (("severity: [a]\n", "severity"), ("severity: high\n", "severity"), ("baseline: [a, b]\n", "baseline"),
                           ("1: x\nfoo: y\n", "Unknown setting"), ("custom_rules:\n  - {1: x, id: ORG-1, title: t, pattern: p}\n", "unknown key")):
            with self.assertRaisesRegex(ConfigError, word, msg=body):
                load(git_repo({".acr.yml": body}))
        root = git_repo({"a.py": "x\n"})
        (root / ".acr.yml").write_bytes(b"fail_on: h\xefgh\n")
        with self.assertRaisesRegex(ConfigError, "UTF-8"):
            load(root)

    def test_a_scanner_that_does_not_exist(self):
        import io
        from contextlib import redirect_stderr

        from agentic_code_review.cli import main
        with self.assertRaisesRegex(ConfigError, "semgrp.*Known: .*semgrep"):
            load(git_repo({".acr.yml": "scanners: [semgrp, trivy]\n"}))
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["review", "--root", str(git_repo({"a.py": "x\n"})), "--scanners", "semgrp"]), 2)
        self.assertIn("semgrp", err.getvalue())

    def test_an_empty_scanner_list_runs_none(self):
        import io
        from contextlib import redirect_stdout
        from unittest import mock

        from agentic_code_review.cli import main
        from agentic_code_review.scanners.tools import Scanner
        ran = []
        fake = Scanner("trivy", "sh", frozenset({"*"}), lambda root, files: ran.append(1) or [])
        for body, want in (("scanners: []\n", []), ("scanners:\n", [1])):
            root = git_repo({".acr.yml": body})
            (root / "a.py").write_text("x = 1\n")
            with redirect_stdout(io.StringIO()), mock.patch("agentic_code_review.scanners.tools.ALL_SCANNERS", [fake]):
                self.assertEqual(main(["review", "--root", str(root)]), 0)
            self.assertEqual(ran, want, body)

    def test_a_broken_config_or_a_missing_root_is_a_clean_error_in_every_command(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout

        from agentic_code_review.cli import main
        bad = git_repo({".acr.yml": "severity: [a]\n"})
        missing = str(bad / "no-such-folder")
        for argv in (["review", "--root", str(bad), "--all"], ["baseline", "--root", str(bad)], ["rules", "--root", str(bad)],
                     ["review", "--root", missing, "--all"], ["baseline", "--root", missing], ["init", "--root", missing],
                     ["review", "--root", str(bad / ".acr.yml"), "--all"], ["review", "--root", str(bad), "--base", ""]):
            with redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()):
                self.assertEqual(main(argv), 0 if argv[0] == "rules" else 2, argv)
            self.assertIn("acr: ", err.getvalue())

    def test_a_ref_that_does_not_exist_shows_what_git_said(self):
        import io
        from contextlib import redirect_stderr

        from agentic_code_review.cli import main
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["review", "--root", str(git_repo({"a.py": "x\n"})), "--no-scanners", "--base", "orign/main"]), 2)
        self.assertRegex(err.getvalue(), "acr: error: git: .*orign/main")
