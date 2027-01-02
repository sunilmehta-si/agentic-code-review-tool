import io
import subprocess
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from agentic_code_review import report
from agentic_code_review.cli import main
from agentic_code_review.engine import dedupe, review
from agentic_code_review.models import Finding, Severity
from agentic_code_review.scanners import tools
from tests.helpers import git_repo


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.root = git_repo({"app.py": "import yaml\ncfg = yaml.load(fh)\n"})
        (self.root / "app.py").write_text("import yaml\ncfg = yaml.load(fh)\nsubprocess.run(c, shell=True)\n")

    def test_only_changed_lines_are_reported(self):
        result = review(self.root, use_scanners=False)
        self.assertEqual([(f.rule_id, f.line) for f in result.findings], [("ACR-APP-002", 3)])

    def test_full_mode_reports_old_issues_too(self):
        result = review(self.root, full=True, use_scanners=False)
        self.assertIn("ACR-APP-004", [f.rule_id for f in result.findings])

    def test_dedupe_merges_across_tools_only(self):
        a = Finding("ACR-SEC-001", "a", Severity.CRITICAL, "x", 3, "acr", "secrets")
        b = Finding("gitleaks:k", "b", Severity.HIGH, "x", 3, "gitleaks", "secrets")
        c = Finding("ACR-SEC-002", "c", Severity.HIGH, "x", 3, "acr", "secrets")
        merged = dedupe([b, a, c])
        self.assertEqual(sorted(f.rule_id for f in merged), ["ACR-SEC-001", "ACR-SEC-002"])
        self.assertIn("gitleaks", merged[0].detail)

    def test_dedupe_names_every_rule_it_merged(self):
        ours = Finding("ACR-DEP-005", "a git ref", Severity.CRITICAL, "requirements.txt", 3, "acr", "dependency", detail="trivy cannot tell.")
        cves = [Finding(f"trivy:CVE-2026-{n}", "a hole", Severity.HIGH, "requirements.txt", 3, "trivy", "dependency") for n in (1, 12)]
        merged = dedupe([*cves, ours])
        self.assertEqual([f.rule_id for f in merged], ["ACR-DEP-005"])
        self.assertEqual(merged[0].detail, "trivy cannot tell. Also reported by trivy (trivy:CVE-2026-1). Also reported by trivy (trivy:CVE-2026-12).")


class ParallelScannerTests(unittest.TestCase):
    def test_scanners_run_concurrently_and_merge_in_order(self):
        import time
        from agentic_code_review.scanners.tools import Scanner

        def slow(name, line):
            def run(root, files):
                time.sleep(0.3)
                return [Finding(f"{name}:x", name, Severity.LOW, "Dockerfile", line, name, "container")]
            return Scanner(name, name, frozenset({"*"}), run)

        root = git_repo({"README.md": "x\n"})
        (root / "Dockerfile").write_text("FROM a:1\nUSER 1\nRUN true\n")
        fakes = [slow("one", 1), slow("two", 2), slow("three", 3)]
        with mock.patch("agentic_code_review.engine.available_scanners", return_value=fakes), \
                mock.patch("agentic_code_review.scanners.tools.ALL_SCANNERS", fakes):
            start = time.monotonic()
            result = review(root)
            elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.8)  # three 0.3s scanners in parallel, not 0.9s in series
        self.assertEqual(result.scanners_run, ["one", "two", "three"])


class ReportTests(unittest.TestCase):
    def test_sarif_shape(self):
        root = git_repo({"README.md": "x\n"})
        (root / "Dockerfile").write_text("FROM python:latest\n")
        sarif = json.loads(report.to_sarif(review(root, use_scanners=False)))
        run = sarif["runs"][0]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(run["results"])
        self.assertIn("security-severity", run["tool"]["driver"]["rules"][0]["properties"])
        self.assertEqual(run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "Dockerfile")

    def test_summary_by_area(self):
        root = git_repo({"README.md": "x\n"})
        (root / "Dockerfile").write_text("FROM python:latest\nRUN curl -s https://x.sh | sh\n")
        (root / "app.py").write_text("subprocess.run(c, shell=True)\n")
        md = report.to_markdown(review(root, use_scanners=False))
        self.assertIn("**By area:** Containers 3 · App code 1", md)

    def test_an_audit_of_every_file_is_not_called_a_review_of_the_change(self):
        root = git_repo({"README.md": "x\n"})
        for full, said in ((True, ("Reviewed **1** file(s).", "every line is reviewed</sub>", "No findings in the files reviewed")),
                           (False, ("Reviewed **0** changed file(s).", "only changed lines are reviewed</sub>", "No findings on the changed lines"))):
            result = review(root, full=full, use_scanners=False)
            text = report.to_markdown(result) + report.to_junit(result)
            for part in said:
                self.assertIn(part, text)

    def test_false_positives_hidden_from_reports(self):
        root = git_repo({"README.md": "x\n"})
        (root / "Dockerfile").write_text("FROM python:latest\nUSER 1000\n")
        result = review(root, use_scanners=False)
        result.findings[0].ai_verdict = "false_positive"
        self.assertNotIn(result.findings[0].rule_id, report.to_markdown(result))


class CliTests(unittest.TestCase):
    def test_exit_code_gates_on_severity(self):
        root = git_repo({"README.md": "x\n"})
        (root / "Dockerfile").write_text("FROM python:3.12\nRUN curl -s https://x.sh | sh\nUSER 1000\n")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["review", "--root", str(root), "--no-scanners"]), 1)
            self.assertEqual(main(["review", "--root", str(root), "--no-scanners", "--fail-on", "critical"]), 0)

    def test_one_run_writes_every_format(self):
        root = git_repo({"README.md": "x\n"})
        (root / "Dockerfile").write_text("FROM python:latest\nUSER 1000\n")
        sarif, js, md = (root / "r.sarif"), (root / "r.json"), (root / "r.md")
        with redirect_stdout(io.StringIO()):
            main(["review", "--root", str(root), "--no-scanners", "--fail-on", "never",
                  "--sarif", str(sarif), "--json", str(js), "--markdown", str(md)])
        self.assertEqual(json.loads(sarif.read_text())["version"], "2.1.0")
        self.assertEqual(json.loads(js.read_text())["counts"]["medium"], 1)
        self.assertIn("Agentic code review", md.read_text())

    def test_explain_shows_fix_and_handles_typos(self):
        from contextlib import redirect_stderr
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["explain", "acr-ai-002"]), 0)
        self.assertIn("How to fix", buf.getvalue())
        self.assertIn("genai.owasp.org", buf.getvalue())
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(main(["explain", "ACR-AI-999"]), 2)
        self.assertIn("ACR-AI-001", err.getvalue())

    def test_rules_command_lists_rules(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["rules"]), 0)
        self.assertIn("ACR-AI-001", buf.getvalue())


class ScannerParsingTests(unittest.TestCase):
    def test_semgrep_and_hadolint_json_normalised(self):
        semgrep = json.dumps({"results": [{"check_id": "python.lang.security.eval", "path": "a.py",
                                            "start": {"line": 4}, "end": {"line": 4},
                                            "extra": {"message": "eval use", "severity": "ERROR"}}]})
        with mock.patch.object(tools, "_exec", return_value=semgrep):
            f = tools.run_semgrep(tools.Path("."), ["a.py"])[0]
        self.assertEqual((f.rule_id, f.line, f.severity), ("semgrep:eval", 4, Severity.HIGH))
        hado = json.dumps([{"code": "DL3007", "file": "Dockerfile", "line": 1, "level": "warning", "message": "latest"}])
        with mock.patch.object(tools, "_exec", return_value=hado):
            f = tools.run_hadolint(tools.Path("."), ["Dockerfile"])[0]
        self.assertEqual((f.rule_id, f.severity), ("hadolint:DL3007", Severity.MEDIUM))

    def test_output_that_is_not_a_report_is_a_failure_and_no_output_is_not(self):
        with mock.patch.object(tools, "_exec", return_value="not json"):
            with self.assertRaisesRegex(tools.ScannerError, "not JSON"):
                tools.run_checkov(tools.Path("."), ["m.tf"])
        with mock.patch.object(tools, "_exec", return_value=""):
            self.assertEqual(tools.run_checkov(tools.Path("."), ["m.tf"]), [])
        errors = json.dumps({"results": [], "errors": [{"level": "error", "message": "invalid configuration file found"}]})
        with mock.patch.object(tools, "_exec", return_value=errors):
            with self.assertRaisesRegex(tools.ScannerError, "invalid configuration"):
                tools.run_semgrep(tools.Path("."), ["a.py"])


class ScannerOwnSettingsTests(unittest.TestCase):
    """Some scanners read a settings file from the repository, which the change under review may add or edit."""

    def test_trivy_prints_its_report_whatever_trivy_yaml_says(self):
        root = git_repo({"Dockerfile": "FROM scratch\n", "trivy.yaml": "output: report.json\n"})
        bin_dir = root / "bin"
        bin_dir.mkdir()
        # As trivy 0.73 does it: the option wins over the file, and an empty one is stdout.
        (bin_dir / "trivy").write_text('#!/bin/sh\nout=report.json\nfor a in "$@"; do case "$a" in --output=*) out="${a#--output=}";; esac; done\n'
                                       'r=\'{"Results": [{"Target": "Dockerfile", "Misconfigurations": [{"ID": "DS-0002"}]}]}\'\n'
                                       'if [ -n "$out" ]; then echo "$r" > "$out"; else echo "$r"; fi\n')
        (bin_dir / "trivy").chmod(0o755)
        with mock.patch.dict("os.environ", {"PATH": f"{bin_dir}:/usr/bin:/bin"}):
            self.assertEqual([f.rule_id for f in tools.run_trivy(root, ["Dockerfile"])], ["trivy:DS-0002"])
        self.assertFalse((root / "report.json").exists())


    def test_checkov_does_not_run_code_that_the_change_brings(self):
        for name, text, refused in ((".checkov.yaml", "external-checks-dir:\n  - ./checks\n", True),
                                    (".checkov.yml", "external-checks-git: [https://example.com/checks.git]\n", True),
                                    (".checkov.yaml", "skip-check: [CKV_AWS_24]\nexternal-checks-dir: []\n", False),
                                    (".checkov.yaml", "- external-checks-dir\n", False), (".checkov.yaml", "a: [\n", False)):
            root = git_repo({name: text, "main.tf": "x\n"})
            with self.subTest(text=text), mock.patch.object(tools, "_exec", return_value="{}") as ran:
                if refused:
                    with self.assertRaisesRegex(tools.ScannerError, f"external-checks-(dir|git) in {name}"):
                        tools.run_checkov(root, ["main.tf"])
                else:
                    self.assertEqual(tools.run_checkov(root, ["main.tf"]), [])
                self.assertEqual(ran.called, not refused)


class ScannerLineTests(unittest.TestCase):
    """trivy and kube-linter name a package or an object, not a line."""

    def test_the_line_is_the_one_with_that_very_name(self):
        from agentic_code_review.scanners.tools import _line_of
        root = git_repo({"README.md": "x\n"})
        for name, text, needle, want in (
                ("requirements.txt", "requests-oauthlib==2.0.0\nzope.requests==1\nRequests==2.31.0\n", "requests", 3),
                ("package-lock.json", '{\n"node_modules/@types/lodash": {},\n"node_modules/lodash": {}\n}\n', "lodash", 3),
                ("go.mod", "require (\n\tgithub.com/org/lib/v2 v2.1.0\n\tgithub.com/org/lib v1.0.0\n)\n", "github.com/org/lib", 3),
                ("app.yaml", "metadata:\n  name: web-api\n---\nmetadata:\n  name: web\n", "name: web", 5),
                ("yarn.lock", "x:\n  requests-plus:\n", "requests", 2), ("none.txt", "x\n", "requests", 1)):
            (root / name).write_text(text)
            self.assertEqual(_line_of(root, name, needle), want, name)


class ScannerFileNameTests(unittest.TestCase):
    def test_checkovs_findings_are_on_the_file_in_the_repository(self):
        root = git_repo({"infra/net/main.tf": "x\n"}).resolve()

        def paths(**where):
            report = {"results": {"failed_checks": [{"check_id": "CKV_AWS_24", "check_name": "open", "file_line_range": [1, 2], **where}]}}
            with mock.patch.object(tools, "_exec", return_value=json.dumps(report)):
                return [f.path for f in tools.run_checkov(root, ["infra/net/main.tf"])]
        self.assertEqual(paths(file_path="/main.tf", file_abs_path=str(root / "infra/net/main.tf")), ["infra/net/main.tf"])
        self.assertEqual(paths(file_path="/infra/net/main.tf"), ["infra/net/main.tf"])                      # an older checkov
        self.assertEqual(paths(file_path="/main.tf", file_abs_path=str(root) + "-other/main.tf"), ["main.tf"])

    def test_a_file_named_like_an_option_is_still_a_file(self):
        seen = []

        def fake(cmd, cwd):
            seen.append(cmd)
            return ""
        with mock.patch.object(tools, "_exec", fake):
            for run in (tools.run_semgrep, tools.run_checkov, tools.run_hadolint, tools.run_actionlint, tools.run_kube_linter):
                run(tools.Path("."), ["--exclude=*.py", "a.py"])
        for cmd in seen:
            self.assertIn("./--exclude=*.py", cmd)
            self.assertNotIn("--exclude=*.py", cmd)
            self.assertIn("a.py", cmd)
        self.assertEqual(len(seen), 5)

    def test_its_findings_are_on_the_file_under_review(self):
        found = json.dumps([{"code": "DL3007", "file": "./--Dockerfile", "line": 1, "level": "warning", "message": "latest"}])
        with mock.patch.object(tools, "_exec", return_value=found):
            self.assertEqual(tools.run_hadolint(tools.Path("."), ["--Dockerfile"])[0].path, "--Dockerfile")


class GitHubAnnotationTests(unittest.TestCase):
    def test_annotations_are_escaped_and_levelled(self):
        from agentic_code_review.engine import ReviewResult
        f = Finding("ACR-APP-002", "Shell, built from a string", Severity.HIGH, "src/a,b.py", 7, "acr", "app-security",
                    detail="line one\nline two: 100%", fix="Use a list.")
        low = Finding("ACR-APP-007", "Weak hash", Severity.LOW, "x.py", 2, "acr", "app-security")
        fp = Finding("ACR-APP-003", "eval", Severity.HIGH, "x.py", 3, "acr", "app-security", ai_verdict="false_positive")
        out = report.to_github(ReviewResult([f, low, fp], {}, {})).splitlines()
        self.assertEqual(len(out), 2)  # the dismissed false positive is not annotated
        self.assertTrue(out[0].startswith("::error file=src/a%2Cb.py,line=7,title=ACR-APP-002 Shell%2C built from a string::"))
        self.assertIn("line one%0Aline two: 100%25 Fix: Use a list.", out[0])
        self.assertTrue(out[1].startswith("::notice file=x.py,line=2,"))

    def test_cli_format_github(self):
        root = git_repo({"a.py": "x = 1\n"})
        (root / "a.py").write_text("x = 1\nos.system(cmd)\n")
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["review", "--root", str(root), "--no-scanners", "--format", "github", "--fail-on", "never"])
        self.assertIn("::error file=a.py,line=2,title=ACR-APP-002", buf.getvalue())


class RulesFormatTests(unittest.TestCase):
    def test_json_and_markdown_cover_every_rule(self):
        from agentic_code_review.rules import base
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["rules", "--format", "json"])
        data = json.loads(buf.getvalue())
        self.assertEqual(len(data), len(base.REGISTRY))
        self.assertTrue(all(r["fix"] and r["applies_to"] for r in data))
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["rules", "--format", "markdown"])
        rows = [r for r in buf.getvalue().splitlines() if r.startswith("| ") and "`ACR-" in r]
        self.assertEqual(len(rows), len(base.REGISTRY))
        self.assertTrue(rows[0].startswith("| Secrets |"))

    def test_readme_catalogue_is_up_to_date(self):
        from pathlib import Path

        from agentic_code_review.rules import base
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["rules", "--format", "markdown"])
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
        self.assertIn(buf.getvalue().strip(), readme, "README rule table is stale: run `acr rules --format markdown`")
        self.assertIn(f"\n{len(base.REGISTRY)} rules, generated from the code", readme, "README rule count is stale")
        self.assertNotRegex(buf.getvalue(), r"^\| [a-z-]+ \|", "every area in the table needs a name in RULE_AREAS")


class SkippedFilesTests(unittest.TestCase):
    def test_binary_and_oversized_files_are_reported(self):
        from agentic_code_review import engine
        root = git_repo({"a.py": "x = 1\n"})
        (root / "model.bin").write_bytes(b"\x00\x01weights")
        (root / "big.py").write_text("x = 1\n" * 10)
        with mock.patch.object(engine, "MAX_BYTES", 30):
            result = review(root, use_scanners=False)
        self.assertEqual(result.skipped, ["big.py", "model.bin"])
        self.assertIn("2 binary, oversized or minified file(s)", report.to_markdown(result))
        self.assertEqual(json.loads(report.to_json(result))["files_skipped"], ["big.py", "model.bin"])

    def test_a_minified_bundle_is_skipped_and_a_long_ordinary_line_is_not(self):
        bundle = "import*as e from'x';" + "a=eval(b);" * 3000                      # one 30,000-character line
        root = git_repo({"a.py": "x = 1\n", "web/bundle.js": bundle + "\n",
                         "web/key.yaml": "data: " + "A" * 4000 + "\n",            # a base64 private key is about this long
                         "web/app.js": "eval(userInput)\n"})
        result = review(root, full=True, use_scanners=False)
        self.assertEqual(result.skipped, ["web/bundle.js"])
        self.assertIn("web/key.yaml", result.file_kinds)
        self.assertTrue([f for f in result.findings if f.path == "web/app.js" and f.rule_id == "ACR-APP-003"])
        self.assertEqual([f for f in result.findings if f.path == "web/bundle.js"], [])

    def test_a_staged_minified_file_is_skipped_too(self):
        root = git_repo({"a.py": "x = 1\n"})
        (root / "bundle.js").write_text("a=eval(b);" * 3000 + "\n")
        subprocess.run(["git", "-C", str(root), "add", "bundle.js"], check=True)
        result = review(root, staged=True, use_scanners=False)
        self.assertEqual(result.skipped, ["bundle.js"])

    def test_third_party_code_is_left_out_like_vendor(self):
        files = {"a.py": "x = 1\n", "src/own.py": "eval(user)\n"}
        for d in ("third_party/lib", "vendor/lib", "src/third_party/lib"):
            files[f"{d}/x.py"] = "eval(user)\n"
        result = review(git_repo(files), full=True, use_scanners=False)
        self.assertEqual(sorted({f.path for f in result.findings if f.rule_id == "ACR-APP-003"}), ["src/own.py"])

    def test_the_lock_files_the_dependency_rules_read_are_not_left_out(self):
        pin = '[[package]]\nname = "certifi"\nversion = "2024.7.4"\n\n[package.dependencies]\ntok' + 'enizers = ">=0.21,<0.22"\n'
        npm = '{\n  "resolved": "http://registry.example.com/x.tgz"\n}\n'
        files = {"uv.lock": pin, "svc/poetry.lock": pin, "web/package-lock.json": npm, "vendor/uv.lock": pin,
                 "node_modules/x/package-lock.json": npm, "Cargo.lock": pin}
        root = git_repo(files)
        found = {(f.path, f.rule_id) for f in review(root, full=True, use_scanners=False).findings}
        self.assertEqual(found, {("uv.lock", "ACR-DEP-001"), ("svc/poetry.lock", "ACR-DEP-001"), ("web/package-lock.json", "ACR-DEP-002")})
        result = review(root, full=True, use_scanners=False, excludes=("*.lock",))
        self.assertEqual({f.path for f in result.findings}, {"web/package-lock.json"})  # a team's own exclude still counts



class IncludeTests(unittest.TestCase):
    def test_include_limits_the_review(self):
        root = git_repo({"README.md": "x\n"})
        for rel in ("services/api/app.py", "services/web/app.py"):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text("os.system(cmd)\n")
        result = review(root, use_scanners=False, includes=("services/api/*",))
        self.assertEqual([f.path for f in result.findings], ["services/api/app.py"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["review", "--root", str(root), "--no-scanners", "--include", "services/web/*", "--format", "json", "--fail-on", "never"])
        self.assertEqual({f["path"] for f in json.loads(buf.getvalue())["findings"]}, {"services/web/app.py"})


class ScannerFailureTests(unittest.TestCase):
    def test_exec_classifies_failures(self):
        import subprocess
        ok = subprocess.CompletedProcess([], 1, stdout="[]", stderr="")
        crash = subprocess.CompletedProcess([], 2, stdout="", stderr="config error\nbad rule file")
        with mock.patch.object(tools.subprocess, "run", return_value=ok):
            self.assertEqual(tools._exec(["x"], tools.Path(".")), "[]")  # exit 1 with findings is normal
        with mock.patch.object(tools.subprocess, "run", return_value=crash):
            with self.assertRaisesRegex(tools.ScannerError, "exited with 2: bad rule file"):
                tools._exec(["x"], tools.Path("."))
        fatal = subprocess.CompletedProcess([], 1, stdout="", stderr="FATAL failed to download vulnerability DB")  # trivy
        with mock.patch.object(tools.subprocess, "run", return_value=fatal):
            with self.assertRaisesRegex(tools.ScannerError, "exited with 1: FATAL failed to download"):
                tools._exec(["x"], tools.Path("."))
        with mock.patch.object(tools.subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 1)):
            with self.assertRaisesRegex(tools.ScannerError, "timed out"):
                tools._exec(["x"], tools.Path("."))

    def test_failed_scanner_is_reported_not_silent(self):
        from agentic_code_review.scanners.tools import Scanner

        def boom(root, files):
            raise tools.ScannerError("timed out after 300s")
        fake = Scanner("semgrep", "semgrep", frozenset({"*"}), boom)
        root = git_repo({"README.md": "x\n"})
        (root / "a.py").write_text("x = 1\n")
        with mock.patch("agentic_code_review.engine.available_scanners", return_value=[fake]), \
                mock.patch("agentic_code_review.scanners.tools.ALL_SCANNERS", [fake]):
            result = review(root)
        self.assertEqual((result.scanners_run, result.scanners_failed), ([], {"semgrep": "timed out after 300s"}))
        self.assertIn("semgrep (timed out after 300s)", report.to_markdown(result))

    def test_a_failed_scanner_is_named_whatever_the_format_and_when_a_baseline_is_written(self):
        """An annotation, a Code Quality issue and a baseline entry are of findings: there a failure looked like a clean result."""
        def boom(root, files):
            raise tools.ScannerError("timed out after 300s")
        fake = tools.Scanner("semgrep", "semgrep", frozenset({"*"}), boom)
        root = git_repo({"README.md": "x\n"})
        (root / "a.py").write_text("x = 1\n")
        said = "acr: semgrep failed, so its checks did not run: timed out after 300s\n"
        for args in (["review", "--format", "github"], ["review", "--format", "gitlab"], ["baseline"]):
            with mock.patch("agentic_code_review.engine.available_scanners", return_value=[fake]), mock.patch.object(tools, "ALL_SCANNERS", [fake]), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main([*args, "--root", str(root)]), 0)
            self.assertEqual(err.getvalue(), said, args)

    def test_output_an_adapter_cannot_read_fails_that_scanner_only(self):
        odd = json.dumps([{"code": "DL3007", "file": None, "line": "x"}])
        fake = tools.Scanner("hadolint", "hadolint", frozenset({"*"}), tools.run_hadolint)
        root = git_repo({"README.md": "x\n"})
        (root / "a.py").write_text("os.system(cmd)\n")
        with mock.patch("agentic_code_review.engine.available_scanners", return_value=[fake]), \
                mock.patch.object(tools, "ALL_SCANNERS", [fake]), mock.patch.object(tools, "_exec", return_value=odd):
            result = review(root)
        self.assertEqual([f.rule_id for f in result.findings], ["ACR-APP-002"])
        self.assertIn("unexpected output", result.scanners_failed["hadolint"])


class ScannerSettingsTests(unittest.TestCase):
    def test_a_number_that_is_not_one_is_refused_and_an_empty_one_is_the_default(self):
        import os
        import sys
        root = git_repo({"README.md": "x\n"})

        def acr(**env):       # a process of its own: the values used to be read on import (and no Dockerfile, so nothing runs)
            return subprocess.run([sys.executable, "-m", "agentic_code_review", "review", "--root", str(root), "--scanners", "hadolint"],
                                  capture_output=True, text=True, env={**os.environ, **env})
        for name in ("ACR_SCANNER_TIMEOUT", "ACR_SCANNER_WORKERS"):
            for value in ("5m", "0", "-1"):
                proc = acr(**{name: value})
                self.assertEqual((proc.returncode, proc.stderr),
                                 (2, f"acr: error: {name} must be a whole number of 1 or more, not '{value}'.\n"))
            self.assertEqual(acr(**{name: ""}).returncode, 0)

    def test_an_empty_semgrep_config_or_effort_is_the_default(self):
        """A workflow sets a variable from an input or a repository variable that is not there."""
        import os

        from agentic_code_review.agent.claude import ClaudeReviewer
        for value, config, effort in (("", "p/default", "high"), ("low", "low", "low")):
            with mock.patch.dict(os.environ, {"ACR_SEMGREP_CONFIG": value, "ACR_EFFORT": value}), \
                    mock.patch.object(tools, "_exec", return_value="") as run:
                tools.run_semgrep(tools.Path("."), ["a.py"])
                self.assertEqual(run.call_args.args[0][2:4], ["--config", config])
                self.assertEqual(ClaudeReviewer().effort, effort)


class SarifInvocationTests(unittest.TestCase):
    def test_scanner_problems_become_notifications(self):
        from agentic_code_review.engine import ReviewResult
        r = ReviewResult([], {}, {}, scanners_missing=["trivy"], scanners_failed={"semgrep": "timed out after 300s"})
        inv = json.loads(report.to_sarif(r))["runs"][0]["invocations"][0]
        self.assertFalse(inv["executionSuccessful"])
        self.assertEqual([n["level"] for n in inv["toolExecutionNotifications"]], ["error", "note"])
        clean = json.loads(report.to_sarif(ReviewResult([], {}, {})))["runs"][0]["invocations"][0]
        self.assertEqual(clean, {"executionSuccessful": True, "toolExecutionNotifications": []})


class SarifRuleMetadataTests(unittest.TestCase):
    def test_builtin_rules_are_documented(self):
        from agentic_code_review.engine import ReviewResult
        acr = Finding("ACR-APP-002", "Shell command built from a string", Severity.HIGH, "a.py", 3, "acr", "app-security")
        ext = Finding("semgrep:x", "semgrep thing", Severity.LOW, "a.py", 4, "semgrep", "app-security")
        rules = {r["id"]: r for r in json.loads(report.to_sarif(ReviewResult([acr, ext], {}, {})))["runs"][0]["tool"]["driver"]["rules"]}
        self.assertIn("acr explain ACR-APP-002", rules["ACR-APP-002"]["help"]["text"])
        self.assertTrue(rules["ACR-APP-002"]["helpUri"].startswith("https://"))
        self.assertEqual(rules["ACR-APP-002"]["properties"]["precision"], "high")
        self.assertNotIn("precision", rules["semgrep:x"]["properties"])


    def test_two_findings_of_the_ai_reviewer_do_not_share_the_firsts_title(self):
        from agentic_code_review.engine import ReviewResult
        found = [Finding("ACR-AGENT", title, Severity.HIGH, "a.py", n, "agent", "app-security", ai_explanation="Why.")
                 for n, title in enumerate(("Token is logged", "Path is not checked"), start=1)]
        run = json.loads(report.to_sarif(ReviewResult(found, {}, {})))["runs"][0]
        rule, = run["tool"]["driver"]["rules"]
        self.assertEqual(rule["shortDescription"]["text"], "Issue found by the AI reviewer")
        self.assertNotIn("Token", json.dumps(rule))
        self.assertEqual([r["message"]["text"] for r in run["results"]], ["Token is logged Why.", "Path is not checked Why."])


class JsonGateTests(unittest.TestCase):
    def test_gate_section(self):
        root = git_repo({"a.py": "x = 1\n"})
        (root / "a.py").write_text("x = 1\nos.system(cmd)\nh = hashlib.md5(b)\n")

        def gate(level):
            buf = io.StringIO()
            with redirect_stdout(buf):
                main(["review", "--root", str(root), "--no-scanners", "--format", "json", "--fail-on", level])
            return json.loads(buf.getvalue())
        data = gate("high")
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["gate"], {"fail_on": "high", "blocking": 1, "passed": False})
        self.assertEqual(gate("low")["gate"]["blocking"], 2)
        self.assertEqual(gate("never")["gate"], {"fail_on": "never", "blocking": 0, "passed": True})


class ReportOnlyTests(unittest.TestCase):
    """--fail-on never reports and blocks nothing. Every report is made from the one result, so they say the same."""

    def run_with(self, level):
        root = git_repo({"a.py": "x = 1\n"})
        (root / "a.py").write_text('import jwt\nclaims = jwt.decode(t, options={"verify_signature": False})\n')
        md, js, out = root / "r.md", root / "r.json", io.StringIO()
        with redirect_stdout(out):
            code = main(["review", "--root", str(root), "--no-scanners", "--fail-on", level, "--format", "junit",
                         "--markdown", str(md), "--json", str(js)])
        return code, md.read_text(), json.loads(js.read_text()), out.getvalue()

    def test_a_critical_finding_with_the_gate_off(self):
        code, md, data, junit = self.run_with("never")
        self.assertEqual((code, data["counts"]["critical"], data["gate"]["passed"]), (0, 1, True))
        self.assertIn('failures="0"', junit)
        self.assertIn("No blocking issues", md)
        self.assertNotIn("Changes requested", md)
        self.assertIn("ACR-APP-008", md)                                 # reported all the same

    def test_the_same_finding_with_the_gate_on(self):
        code, md, data, junit = self.run_with("critical")
        self.assertEqual((code, data["gate"]["passed"]), (1, False))
        self.assertIn('failures="1"', junit)
        self.assertIn("Changes requested", md)

    def test_the_pull_request_review_with_the_gate_off(self):
        from agentic_code_review.engine import ReviewResult
        from agentic_code_review.github import build_review
        result = ReviewResult([Finding("ACR-APP-008", "JWT accepted without verifying", Severity.CRITICAL, "a.py", 2, "acr", "app-security")],
                              {}, {})
        self.assertIn("No blocking issues", build_review(result, None, "abc123")["body"])
        self.assertIn("Changes requested", build_review(result, Severity.CRITICAL, "abc123")["body"])


class MarkdownLinkTests(unittest.TestCase):
    def test_locations_link_to_the_pr_head_in_actions(self):
        import tempfile

        from agentic_code_review.engine import ReviewResult
        r = ReviewResult([Finding("ACR-APP-002", "Shell", Severity.HIGH, "src/my app.py", 7, "acr", "app-security")], {}, {})
        outside = {k: v for k, v in __import__("os").environ.items() if not k.startswith("GITHUB_")}
        with mock.patch.dict("os.environ", outside, clear=True):  # CI itself runs in GitHub Actions
            self.assertIn("| `src/my app.py:7` |", report.to_markdown(r))  # no links outside Actions
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"pull_request": {"head": {"sha": "abc123"}}}, fh)
        env = {"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": "merge1",
               "GITHUB_EVENT_PATH": fh.name}
        with mock.patch.dict("os.environ", env):
            md = report.to_markdown(r)
        self.assertIn("[`src/my app.py:7`](https://github.com/o/r/blob/abc123/src/my%20app.py#L7)", md)


class TableCellTests(unittest.TestCase):
    def test_a_file_name_or_a_title_does_not_split_the_row(self):
        from agentic_code_review.engine import ReviewResult
        f = Finding("ACR-AGENT", "Token is logged\nand a | b", Severity.HIGH, "src/a|b.py", 7, "agent", "app-security")
        with mock.patch.dict("os.environ", {"GITHUB_SERVER_URL": "", "GITHUB_REPOSITORY": ""}):
            md = report.to_markdown(ReviewResult([f], {}, {}))
        self.assertIn("| high | `src/a\\|b.py:7` | Token is logged and a \\| b | `ACR-AGENT` |\n", md)


class LongTableTests(unittest.TestCase):
    def test_rows_beyond_the_limit_are_collapsed(self):
        from agentic_code_review.engine import ReviewResult
        many = [Finding("ACR-APP-007", "Weak hash", Severity.LOW, "a.py", n, "acr", "app-security") for n in range(1, 31)]
        md = report.to_markdown(ReviewResult(many, {}, {}))
        self.assertIn("<details><summary>5 more finding(s)</summary>", md)
        self.assertEqual(md.count("| 🔵 | low |"), 30)
        self.assertNotIn("more finding(s)", report.to_markdown(ReviewResult(many[:25], {}, {})))


class ClassifyCommandTests(unittest.TestCase):
    def test_shows_kinds_and_rules(self):
        import os
        import tempfile
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, ".github", "workflows"))
        with open(os.path.join(d, ".github", "workflows", "ci.yml"), "w") as fh:
            fh.write("on: push\njobs: {}\n")
        cwd = os.getcwd()
        os.chdir(d)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["classify", ".github/workflows/ci.yml", "./.github/workflows/ci.yml"])
        finally:
            os.chdir(cwd)
        self.assertEqual(code, 0)
        out = buf.getvalue()
        self.assertEqual(out.count("kinds: github-actions"), 2)
        self.assertIn("ACR-GHA-001", out)
        self.assertNotIn("ACR-K8S-001", out)


class GitLabReportTests(unittest.TestCase):
    def test_code_quality_shape(self):
        from agentic_code_review.engine import ReviewResult
        a = Finding("ACR-APP-002", "Shell", Severity.CRITICAL, "a.py", 3, "acr", "app-security", fingerprint="f1")
        b = Finding("ACR-APP-007", "Hash", Severity.LOW, "a.py", 4, "acr", "app-security")
        fp = Finding("ACR-APP-003", "eval", Severity.HIGH, "a.py", 5, "acr", "app-security", ai_verdict="false_positive")
        issues = json.loads(report.to_gitlab(ReviewResult([a, b, fp], {}, {})))
        self.assertEqual([(i["check_name"], i["severity"], i["location"]) for i in issues],
                         [("ACR-APP-002", "blocker", {"path": "a.py", "lines": {"begin": 3}}),
                          ("ACR-APP-007", "minor", {"path": "a.py", "lines": {"begin": 4}})])
        self.assertEqual(issues[0]["fingerprint"], "f1")
        self.assertEqual(len({i["fingerprint"] for i in issues}), 2)


    def test_the_same_line_twice_in_a_file_is_two_issues(self):
        root = git_repo({"README.md": "x\n"})
        (root / "a.py").write_text("os.system(cmd)\nx = 1\nos.system(cmd)\nos.system(cmd)\n")
        result = review(root, use_scanners=False)
        issues = json.loads(report.to_gitlab(result))
        self.assertEqual([i["location"]["lines"]["begin"] for i in issues], [1, 3, 4])
        self.assertEqual(len({i["fingerprint"] for i in issues}), 3)
        self.assertEqual(issues[0]["fingerprint"], result.findings[0].fingerprint)     # the first keeps its own
        self.assertEqual(issues, json.loads(report.to_gitlab(result)))


class JUnitReportTests(unittest.TestCase):
    def test_failures_match_the_gate(self):
        import xml.etree.ElementTree as ET

        from agentic_code_review.engine import ReviewResult
        hi = Finding("ACR-APP-002", "Shell <cmd> & co", Severity.HIGH, "a.py", 3, "acr", "app-security")
        lo = Finding("ACR-APP-007", "Weak hash", Severity.LOW, "a.py", 4, "acr", "app-security")
        r = ReviewResult([hi, lo], {}, {}, scanners_failed={"semgrep": "timed out"})
        suite = ET.fromstring(report.to_junit(r, Severity.HIGH)).find("testsuite")
        self.assertEqual((suite.get("tests"), suite.get("failures"), suite.get("errors")), ("2", "1", "1"))
        failed = [c.get("name") for c in suite.iter("testcase") if c.find("failure") is not None]
        self.assertEqual(failed, ["ACR-APP-002 line 3: Shell <cmd> & co"])  # XML special characters survive escaping
        off = ET.fromstring(report.to_junit(r, None)).find("testsuite")
        self.assertEqual(off.get("failures"), "0")

    def test_empty_review_is_one_passing_case(self):
        import xml.etree.ElementTree as ET

        from agentic_code_review.engine import ReviewResult
        suite = ET.fromstring(report.to_junit(ReviewResult([], {}, {}))).find("testsuite")
        self.assertEqual((suite.get("tests"), suite.get("failures")), ("1", "0"))


    def test_a_control_character_does_not_break_the_file(self):
        import xml.etree.ElementTree as ET
        result = review(git_repo({"README.md": "x\n"}), use_scanners=False)
        result.scanners_failed = {"semgrep": "exited with 2: \x1b[31mbad rule\x1b[0m"}
        result.findings = [Finding("semgrep:x", "nul \x00 and caf\u00e9 \U0001f534", Severity.LOW, "a.py", 1, "semgrep")]
        suite = ET.fromstring(report.to_junit(result).encode())[0]
        self.assertEqual([c.get("name") for c in suite], ["semgrep:x line 1: nul  and caf\u00e9 \U0001f534", "semgrep"])
        self.assertEqual(suite[1][0].get("message"), "exited with 2: [31mbad rule[0m")


class MinSeverityTests(unittest.TestCase):
    def test_noise_floor_from_flag_and_config(self):
        root = git_repo({"a.py": "x = 1\n"})
        (root / "a.py").write_text("x = 1\nos.system(cmd)\nh = hashlib.md5(b)\n")

        def run(*extra, fmt="json"):
            buf = io.StringIO()
            with redirect_stdout(buf):
                main(["review", "--root", str(root), "--no-scanners", "--format", fmt, "--fail-on", "never", *extra])
            return buf.getvalue()
        self.assertEqual(len(json.loads(run())["findings"]), 2)
        self.assertEqual([f["rule_id"] for f in json.loads(run("--min-severity", "medium"))["findings"]], ["ACR-APP-002"])
        self.assertIn("1 finding(s) below the minimum severity", run("--min-severity", "medium", fmt="markdown"))
        (root / ".acr.yml").write_text("min_severity: high\n")
        self.assertEqual(len(json.loads(run())["findings"]), 1)
        self.assertEqual(len(json.loads(run("--min-severity", "info"))["findings"]), 2)  # the flag wins


class TimingTests(unittest.TestCase):
    def test_rules_and_scanners_are_timed(self):
        import time as _time

        from agentic_code_review.scanners.tools import Scanner

        def slow(root, files):
            _time.sleep(0.05)
            return []
        fake = Scanner("hadolint", "hadolint", frozenset({"*"}), slow)
        root = git_repo({"README.md": "x\n"})
        (root / "a.py").write_text("x = 1\n")
        with mock.patch("agentic_code_review.engine.available_scanners", return_value=[fake]), \
                mock.patch("agentic_code_review.scanners.tools.ALL_SCANNERS", [fake]):
            result = review(root)
        self.assertGreaterEqual(result.timings["scanner:hadolint"], 0.05)
        self.assertIn("rules", result.timings)
        self.assertIn("scanner:hadolint", json.loads(report.to_json(result))["timings_ms"])
        err = io.StringIO()
        from contextlib import redirect_stderr
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            main(["review", "--root", str(root), "--no-scanners", "--timings", "--fail-on", "never"])
        self.assertIn("acr: rules", err.getvalue())


class RulesCategoryTests(unittest.TestCase):
    def test_category_filter(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["rules", "--category", "ai-security", "--format", "json"])
        data = json.loads(buf.getvalue())
        self.assertTrue(data)
        self.assertEqual({r["category"] for r in data}, {"ai-security"})


class ReadmeStatusTable(unittest.TestCase):
    def test_the_status_row_counts_rules_and_scanners_from_the_code(self):
        from pathlib import Path

        from agentic_code_review.rules import base
        from agentic_code_review.scanners.tools import ALL_SCANNERS
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
        row = next(line for line in readme.splitlines() if line.startswith("| Diff-aware engine"))
        self.assertIn(f"{len(base.REGISTRY)} built-in rules, {len(ALL_SCANNERS)} scanner adapters", row)


class PinnedVersionTests(unittest.TestCase):
    def test_what_users_copy_installs_the_current_release(self):
        """The examples stayed at v0.5.0 for seven releases. A release that raises __version__ raises these with it."""
        import re
        from pathlib import Path

        from agentic_code_review import __version__
        root = Path(__file__).resolve().parents[1]
        pin = re.compile(r"(?:agentic-code-review-tool[@/]|rev: |ACR_VERSION: )v(\d[\w.]*\w)")
        for name, least in (("README.md", 2), ("docs/ci-integrations.md", 6), ("templates/gitlab-ci.yml", 2)):
            found = pin.findall((root / name).read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(found), least, name)
            self.assertEqual(set(found), {__version__}, name)


class CountOptionTests(unittest.TestCase):
    def test_counts_below_one_are_refused_before_anything_runs(self):
        # --ai-max-findings -1 sliced off the last finding and reported one more unverified than there were;
        # --max-steps 0 ended every AI review with "did not finish within 0 steps".
        for option in ("--max-steps", "--ai-max-findings"):
            for value in ("0", "-1"):
                with self.subTest(option=option, value=value), redirect_stderr(io.StringIO()) as err:
                    with self.assertRaises(SystemExit) as stop:
                        main(["review", option, value])
                    self.assertEqual(stop.exception.code, 2)
                    self.assertIn("must be 1 or more", err.getvalue())


class HeadWithoutBaseTests(unittest.TestCase):
    def test_head_alone_is_refused_rather_than_ignored(self):
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["review", "--head", "feature", "--no-scanners"]), 2)
        self.assertIn("--head needs --base", err.getvalue())

    def test_a_base_branch_with_all_is_refused_rather_than_ignored(self):
        root = str(git_repo({"app.py": "eval(x)\n"}))
        for more in ([], ["--head", "HEAD"]):
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(["review", "--root", root, "--all", "--base", "HEAD", "--fail-on", "never", "--no-scanners", *more]), 2)
            self.assertIn("--all cannot be combined with --base", err.getvalue())
            self.assertEqual(out.getvalue(), "")


class SarifUriTests(unittest.TestCase):
    def test_uris_are_valid(self):
        from agentic_code_review.engine import ReviewResult
        semgrep = json.dumps({"results": [{"check_id": "x.y", "path": "my docs/50%#1.py", "start": {"line": 4}, "end": {"line": 4},
                                           "extra": {"message": "m", "severity": "ERROR", "metadata": meta}} for meta in ({}, {"source": None})]})
        with mock.patch.object(tools, "_exec", return_value=semgrep):
            found = tools.run_semgrep(tools.Path("."), ["a.py"])
        run = json.loads(report.to_sarif(ReviewResult(found, {}, {})))["runs"][0]
        self.assertNotIn("helpUri", run["tool"]["driver"]["rules"][0])  # it was "", which is not a URI
        location = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
        self.assertEqual(location["uri"], "my%20docs/50%25%231.py")


class BrokenRuleTests(unittest.TestCase):
    def test_a_rule_that_crashed_is_reported_on_a_change_further_down_the_file(self):
        from agentic_code_review.rules import base

        def crash(path, text, lines):
            raise TypeError("cannot unpack")
        info = base.RuleInfo("ACR-X-001", "x", Severity.HIGH, "other", frozenset({"*"}))
        root = git_repo({"a.py": "x = 1\ny = 2\n"})
        (root / "a.py").write_text("x = 1\ny = 2\nz = 3\n")
        with mock.patch.object(base, "REGISTRY", [(info, crash)]):
            found = review(root, use_scanners=False).findings
        self.assertEqual([(f.rule_id, f.title, f.line) for f in found], [("ACR-INTERNAL", "Rule ACR-X-001 failed: TypeError", 3)])


class EncodingTests(unittest.TestCase):
    """A character the output cannot hold costs that character, not the review."""

    def acr(self, root, *args, **env):
        import os
        import sys
        proc = subprocess.run([sys.executable, "-m", "agentic_code_review", "review", "--root", str(root), "--no-scanners", *args],
                              capture_output=True, env={**os.environ, **env})
        self.assertEqual((proc.returncode, proc.stderr), (1, b""), args)
        return proc.stdout

    def test_a_terminal_that_is_not_utf_8_gets_the_report(self):
        root = git_repo({"app.py": "os.system(cmd)\n"})
        for encoding in ("latin-1", "ascii"):
            out = self.acr(root, "--all", PYTHONIOENCODING=encoding).decode(encoding)
            self.assertIn("\\u274c **Changes requested**", out)
            self.assertIn("`app.py:1`", out)

    def test_a_file_whose_name_is_not_utf_8_is_reviewed(self):
        import os
        import tempfile
        root = git_repo({"app.py": "os.system(cmd)\n"})
        git = lambda *a, **k: subprocess.run(["git", "-C", str(root), *a], check=True, capture_output=True, **k).stdout  # noqa: E731
        # Staged only: some file systems refuse the name.
        blob = git("hash-object", "app.py").decode().strip()
        git("update-index", "-z", "--index-info", input=f"100644 {blob}\t".encode() + b"caf\xe9.py\0")
        folder = tempfile.mkdtemp(prefix="acr-out-")
        extra = [part for kind in ("sarif", "json", "markdown") for part in (f"--{kind}", os.path.join(folder, kind))]
        env = {"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": "abc", "GITHUB_EVENT_PATH": ""}
        for fmt in ("markdown", "github", "gitlab", "junit"):
            self.assertIn(b"ACR-APP-002", self.acr(root, "--staged", "--format", fmt, *extra, **env), fmt)
        with open(os.path.join(folder, "sarif"), encoding="utf-8") as fh:
            result = json.load(fh)["runs"][0]["results"][0]
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "caf%E9.py")
        with open(os.path.join(folder, "markdown"), encoding="utf-8") as fh:
            self.assertIn("/caf%E9.py#L1", fh.read())
