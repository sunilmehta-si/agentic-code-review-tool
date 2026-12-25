import os
import subprocess
import sys
import unittest
from pathlib import Path

from tests.helpers import git_repo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_secrets  # noqa: E402

KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


class WhatGitIsToldToShow(unittest.TestCase):
    """scripts/check_secrets.py reads added lines from git's diff. What git prints is the repository's and the
    developer's to configure: a .gitattributes line or an external diff tool must not empty what the scan reads."""

    def repo(self, files):
        root = git_repo({"README.md": "hello\n"})
        here = os.getcwd()
        self.addCleanup(os.chdir, here)
        os.chdir(root)
        for name, body in files.items():
            (root / name).write_text(body)
        subprocess.run(["git", "add", "-A"], check=True, capture_output=True)
        return root

    def rules(self, findings):
        return sorted((f.rule, f.where.split(":")[-1]) for f in findings)

    def test_a_staged_file_that_gitattributes_marks_as_not_text(self):
        self.repo({".gitattributes": "*.cfg -diff\n*.dat binary\n", "deploy.cfg": f"aws_key = {KEY}\n", "seed.dat": f"{KEY}\n"})
        self.assertEqual(self.rules(check_secrets.run_staged()), [("aws-access-key-id", "deploy.cfg"), ("aws-access-key-id", "seed.dat")])

    def test_a_staged_file_with_an_external_diff_tool_configured(self):
        self.repo({"deploy.cfg": f"aws_key = {KEY}\n"})
        subprocess.run(["git", "config", "diff.external", "true"], check=True)       # stands for difftastic and the like
        self.assertEqual(self.rules(check_secrets.run_staged()), [("aws-access-key-id", "deploy.cfg")])

    def test_a_commit_in_the_history_of_a_file_marked_as_not_text(self):
        self.repo({".gitattributes": "*.cfg -diff\n", "deploy.cfg": f"aws_key = {KEY}\n"})
        subprocess.run(["git", "commit", "-qm", "add"], check=True, capture_output=True)
        self.assertEqual(self.rules(check_secrets.run_history()), [("aws-access-key-id", "deploy.cfg")])


if __name__ == "__main__":
    unittest.main()
