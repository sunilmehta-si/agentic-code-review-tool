import io
import json
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout

from agentic_code_review.cli import main
from tests.helpers import git_repo


def run(root, *args):
    with redirect_stdout(io.StringIO()) as buf:
        code = main([*args, "--root", str(root), "--no-scanners"] + (["--format", "json"] if args[0] == "review" else []))
    return code, buf.getvalue()


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.root = git_repo({"app.py": "import subprocess\nsubprocess.run(cmd, shell=True)\n"})

    def test_known_findings_suppressed_new_ones_still_fail(self):
        code, out = run(self.root, "baseline")
        self.assertEqual(code, 0)
        self.assertTrue((self.root / ".acr-baseline.json").exists())
        # Code above the known finding moves it to line 4; it stays suppressed.
        (self.root / "app.py").write_text("import os\nimport subprocess\n\nsubprocess.run(cmd, shell=True)\n")
        code, out = run(self.root, "review", "--all")
        self.assertEqual(json.loads(out)["findings"], [])
        self.assertEqual(code, 0)
        # A genuinely new finding is still reported.
        (self.root / "app.py").write_text("import subprocess\nsubprocess.run(cmd, shell=True)\nos.system(user_cmd)\n")
        code, out = run(self.root, "review", "--all")
        self.assertEqual([f["line"] for f in json.loads(out)["findings"]], [3])
        self.assertEqual(code, 1)

    def test_corrupt_baseline_is_ignored_safely(self):
        (self.root / ".acr-baseline.json").write_text("{not json")
        with redirect_stderr(io.StringIO()):
            code, out = run(self.root, "review", "--all")
        self.assertEqual(len(json.loads(out)["findings"]), 1)


    def test_a_file_that_is_no_baseline_is_said_to_be_none(self):
        # --check found "0 stale of 0" in it and passed, and a review reported everything again without a word of why
        path = self.root / ".acr-baseline.json"
        for text in ('{"findings": [', "[]", '{"findings": "x"}', "\xff"):
            path.write_bytes(text.encode("latin-1"))
            with self.subTest(text=text), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(len(json.loads(run(self.root, "review", "--all")[1])["findings"]), 1)
                self.assertIn("acr: .acr-baseline.json: not a baseline", err.getvalue())
                self.assertEqual([run(self.root, "baseline", mode)[0] for mode in ("--check", "--prune")], [2, 2])
                self.assertEqual(path.read_bytes(), text.encode("latin-1"))
        path.unlink()
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(run(self.root, "baseline", "--check")[0], 0)
            run(self.root, "review", "--all")
        self.assertEqual(err.getvalue(), "")

    def test_a_baseline_named_by_the_user_that_is_not_there_is_said_to_be_missing(self):
        # the path starts at --root: one given from another directory suppressed nothing without a word, and --check passed
        for config, flag, option in (("", ["--baseline", "ci/known.json"], ["--output", "ci/known.json"]), ("baseline: ci/known.json\n", [], [])):
            (self.root / ".acr.yml").write_text(config)
            with self.subTest(config=config), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(run(self.root, "review", "--all", *flag)[0], 1)
                self.assertEqual(err.getvalue(), f"acr: ci/known.json: no such file under --root {self.root.resolve()}, so no finding is suppressed.\n")
                self.assertEqual([run(self.root, "baseline", mode, *option)[0] for mode in ("--check", "--prune")], [2, 2])
                self.assertFalse((self.root / "ci").exists())
        (self.root / "ci").mkdir()
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual([run(self.root, *args)[0] for args in (["baseline"], ["baseline", "--check"], ["review", "--all"])], [0, 0, 0])
        self.assertEqual(err.getvalue(), "")

    def test_a_bad_entry_is_named_and_the_others_still_count(self):
        path = self.root / ".acr-baseline.json"
        run(self.root, "baseline")
        good = json.loads(path.read_text())["findings"]
        for bad in ({"rule": "ACR-APP-002", "path": "app.py"}, "ACR-APP-002", None, {"fingerprint": ["a"]}, {"fingerprint": 7}):
            with self.subTest(bad=bad):
                path.write_text(json.dumps({"version": 1, "findings": [bad, *good]}))
                (self.root / "app.py").write_text("subprocess.run(cmd, shell=True)\nos.system(user_cmd)\n")
                with redirect_stderr(io.StringIO()) as err:
                    code, out = run(self.root, "review", "--all")
                    self.assertEqual([f["line"] for f in json.loads(out)["findings"]], [2])       # only what no entry lists
                    self.assertEqual(run(self.root, "baseline", "--check")[0], 0)
                said = "acr: .acr-baseline.json: skipped entry 1, which has no usable fingerprint or count; it suppresses nothing.\n"
                self.assertEqual(err.getvalue(), said * 2)
        for findings in (None, 5, {"fingerprint": good[0]["fingerprint"]}):                       # not a list of entries
            path.write_text(json.dumps({"version": 1, "findings": findings}))
            with redirect_stderr(io.StringIO()):
                self.assertEqual(len(json.loads(run(self.root, "review", "--all")[1])["findings"]), 2)
                self.assertEqual(run(self.root, "baseline", "--check")[0], 2)


class MergedFindingTests(unittest.TestCase):
    def test_a_finding_merged_into_a_scanners_is_known_when_the_scanner_does_not_run(self):
        from unittest import mock

        from agentic_code_review import baseline
        from agentic_code_review.engine import review
        from agentic_code_review.models import Finding, Severity
        from agentic_code_review.scanners.tools import Scanner
        root = git_repo({"app.py": "import subprocess\nsubprocess.run(cmd, shell=True)\n"})
        fake = Scanner("semgrep", "semgrep", frozenset({"app"}),
                       lambda root, files: [Finding("semgrep:shell", "shell", Severity.CRITICAL, "app.py", 2, "semgrep", "app-security")])
        with mock.patch("agentic_code_review.engine.available_scanners", return_value=[fake]):
            result = review(root, full=True)
            self.assertEqual([f.rule_id for f in result.findings], ["semgrep:shell"])          # credits ACR-APP-002
            self.assertEqual(baseline.write(root, result), 2)
            self.assertEqual((baseline.stale(root, result), baseline.lowered(root, result)), ([], []))
            self.assertEqual(baseline.apply(root, result, baseline.load(root)), 1)
        code, out = run(root, "review", "--all")                                               # --no-scanners, as the hook
        self.assertEqual((code, json.loads(out)["findings"]), (0, []))

    def test_a_new_finding_is_not_hidden_by_an_accepted_one_on_its_line(self):
        from agentic_code_review import baseline
        from agentic_code_review.engine import ReviewResult, dedupe
        from agentic_code_review.models import Finding, Severity
        root = git_repo({"requirements.txt": "requests==2.0\n"})
        cve = Finding("trivy:CVE-2026-1", "a hole", Severity.CRITICAL, "requirements.txt", 1, "trivy", "dependency", fingerprint="a" * 24)
        ours = Finding("ACR-DEP-005", "a git ref", Severity.HIGH, "requirements.txt", 1, "acr", "dependency", fingerprint="b" * 24)
        lint = Finding("semgrep:pin", "not pinned", Severity.LOW, "requirements.txt", 1, "semgrep", "dependency", fingerprint="c" * 24)

        def left(*known, count=1):
            merged = []
            copies = [Finding(**f.__dict__) for f in (cve, ours, lint)]
            result = ReviewResult(dedupe(copies, merged), {}, {}, merged=merged, occurrences={f.fingerprint: 1 for f in copies})
            suppressed = baseline.apply(root, result, {f.fingerprint: count for f in known})
            return suppressed, [(f.rule_id, f.detail) for f in result.findings]
        also = "Also reported by semgrep (semgrep:pin)."
        self.assertEqual(left(cve), (1, [("ACR-DEP-005", also)]))                    # the scanner was there, the rule is new
        self.assertEqual(left(cve, ours), (1, [("semgrep:pin", "")]))
        self.assertEqual(left(cve, ours, lint), (1, []))
        self.assertEqual(left(cve, count=None), (1, []))           # an entry of a version that did not list merged findings
        self.assertEqual(left(ours), (0, [("trivy:CVE-2026-1", f"Also reported by acr (ACR-DEP-005). {also}")]))


class CopiesOfOneLine(unittest.TestCase):
    """Two lines with the same text in a file have the same fingerprint, so an entry says how many it stands for."""
    LINE = "os.system(cmd)\n"

    def repo(self, body):
        root = git_repo({"a.py": body})
        run(root, "baseline")
        return root

    def stage(self, root):
        subprocess.run(["git", "add", "-A"], cwd=root, check=True, capture_output=True)

    def lines(self, root, *args):
        self.stage(root)
        return [f["line"] for f in json.loads(run(root, "review", *args)[1])["findings"]]

    def test_a_second_copy_of_an_accepted_line_is_new(self):
        root = self.repo("x = 1\n" + self.LINE)
        self.stage(root)
        subprocess.run(["git", "commit", "-qm", "baseline"], cwd=root, check=True, capture_output=True)
        (root / "a.py").write_text("x = 1\n" + self.LINE + "y = 2\n" + self.LINE)
        self.assertEqual(self.lines(root, "--all"), [4])
        self.assertEqual(self.lines(root, "--staged"), [4])           # a diff shows only the new copy
        (root / "a.py").write_text(self.LINE + "x = 1\n" + "y = 2\n")
        self.assertEqual(self.lines(root, "--staged"), [])            # the one copy, moved
        (root / "a.py").write_text("def f():\n    " + self.LINE + "    y = 2\n    " + self.LINE)
        self.assertEqual(self.lines(root, "--staged"), [4])           # both on changed lines, one of them listed

    def test_every_copy_that_was_there_is_accepted(self):
        root = self.repo(self.LINE + "x = 1\n" + self.LINE)
        self.assertEqual(self.lines(root, "--all"), [])
        self.assertEqual(run(root, "baseline", "--check")[0], 0)

    def test_a_baseline_written_before_copies_were_counted_covers_them_all(self):
        root = self.repo(self.LINE + "x = 1\n" + self.LINE)
        path = root / ".acr-baseline.json"
        doc = json.loads(path.read_text())
        for e in doc["findings"]:
            del e["count"]
        path.write_text(json.dumps(doc))
        self.assertEqual(self.lines(root, "--all"), [])
        self.assertEqual(run(root, "baseline", "--check")[0], 0)
        run(root, "baseline", "--prune")
        self.assertEqual(json.loads(path.read_text()), doc)

    def test_a_fixed_copy_is_stale_and_pruned(self):
        root = self.repo(self.LINE + "x = 1\n" + self.LINE)
        (root / "a.py").write_text(self.LINE)
        code, out = run(root, "baseline", "--check")
        self.assertEqual((code, "1 stale of 1" in out, "found 1 time, 2 listed" in out), (1, True, True), out)
        self.assertIn("removed 0 stale entries and lowered the count of 1; 1 remain", run(root, "baseline", "--prune")[1])
        self.assertEqual(run(root, "baseline", "--check")[0], 0)
        (root / "a.py").write_text(self.LINE + "x = 1\n" + self.LINE)
        self.assertEqual(self.lines(root, "--all"), [3])

    def test_a_count_that_is_not_a_number_of_copies_suppresses_nothing(self):
        root = self.repo(self.LINE)
        path = root / ".acr-baseline.json"
        for count in (0, -1, "2", 1.5, True, None):
            doc = json.loads(path.read_text())
            doc["findings"][0]["count"] = count
            path.write_text(json.dumps(doc))
            with self.subTest(count=count), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(self.lines(root, "--all"), [1])
                self.assertIn("skipped entry 1", err.getvalue())


class FingerprintTests(unittest.TestCase):
    def test_engine_fingerprint_matches_baseline_and_ignores_line_moves(self):
        import json

        from agentic_code_review import baseline, report
        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        root = git_repo({"a.py": "x = 1\n"})
        (root / "a.py").write_text("x = 1\nos.system(cmd)\n")
        first = review(root, use_scanners=False).findings[0]
        self.assertEqual(first.fingerprint, baseline.fingerprint(root, first.__class__(**{**first.__dict__, "fingerprint": ""})))
        (root / "a.py").write_text("x = 1\n\n\n   os.system(cmd)\n")
        moved = review(root, use_scanners=False)
        self.assertEqual(moved.findings[0].fingerprint, first.fingerprint)
        sarif = json.loads(report.to_sarif(moved))["runs"][0]["results"][0]
        self.assertEqual(sarif["partialFingerprints"], {"acrFingerprint/v1": first.fingerprint})


class BaselineCheckTests(unittest.TestCase):
    def test_check_reports_fixed_findings(self):
        root = git_repo({"a.py": "os.system(a)\nos.popen(b)\n"})
        run(root, "baseline")
        self.assertEqual(run(root, "baseline", "--check")[0], 0)
        (root / "a.py").write_text("os.system(a)\nsafe = 1\n")  # one accepted finding is fixed
        code, out = run(root, "baseline", "--check")
        self.assertEqual(code, 1)
        self.assertIn("1 stale of 2", out)
        self.assertIn("ACR-APP-002 in a.py", out)


class BaselinePruneTests(unittest.TestCase):
    def test_prune_removes_fixed_entries_without_accepting_new_ones(self):
        import json as _json
        root = git_repo({"a.py": "os.system(a)\nos.popen(b)\n"})
        run(root, "baseline")
        (root / "a.py").write_text("os.system(a)\nsafe = 1\nexec(new_problem)\n")  # one fixed, one new
        code, out = run(root, "baseline", "--prune")
        self.assertEqual(code, 0)
        self.assertIn("removed 1 stale entry; 1 remain", out)
        rules = [e["rule"] for e in _json.loads((root / ".acr-baseline.json").read_text())["findings"]]
        self.assertEqual(rules, ["ACR-APP-002"])  # the new exec() finding was not accepted
        self.assertEqual(run(root, "baseline", "--check")[0], 0)

    def test_entries_of_a_scanner_that_did_not_run_are_kept(self):
        root = git_repo({"a.py": "os.system(a)\n", "Dockerfile": "FROM a:1\nUSER 1\n"})
        entry = lambda rule, path, n: {"fingerprint": str(n) * 24, "rule": rule, "path": path}  # noqa: E731
        (root / ".acr-baseline.json").write_text(json.dumps({"version": 1, "findings": [
            entry("trivy:DS-0002", "Dockerfile", 1), entry("trivy:DS-0002", "gone/Dockerfile", 2), entry("ACR-APP-004", "a.py", 3)]}))
        code, out = run(root, "baseline", "--check")  # --no-scanners: nothing says the trivy finding was fixed
        self.assertEqual((code, "2 stale of 3" in out), (1, True), out)
        self.assertIn("1 entry not checked", out)
        run(root, "baseline", "--prune")
        left = json.loads((root / ".acr-baseline.json").read_text())["findings"]
        self.assertEqual([(e["rule"], e["path"]) for e in left], [("trivy:DS-0002", "Dockerfile")])
        self.assertEqual(run(root, "baseline", "--check")[0], 0)
