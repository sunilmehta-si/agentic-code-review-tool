import io
import json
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
        code, out = run(self.root, "review", "--all")
        self.assertEqual(len(json.loads(out)["findings"]), 1)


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
                said = "acr: .acr-baseline.json: skipped entry 1, which has no usable fingerprint; it suppresses nothing.\n"
                self.assertEqual(err.getvalue(), said * 2)
        for findings in (None, 5, {"fingerprint": good[0]["fingerprint"]}):                       # not a list of entries
            path.write_text(json.dumps({"version": 1, "findings": findings}))
            self.assertEqual(len(json.loads(run(self.root, "review", "--all")[1])["findings"]), 2)
            self.assertIn("0 stale of 0", run(self.root, "baseline", "--check")[1])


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
