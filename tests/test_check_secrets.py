import hashlib
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import git_repo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_secrets  # noqa: E402

KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


class InARepository(unittest.TestCase):
    def repo(self, files):
        """A throwaway repository with `files` staged, and the scanner run from inside it."""
        root = git_repo({"README.md": "hello\n"})
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(root)
        for name, body in files.items():
            (root / name).write_text(body)
        subprocess.run(["git", "add", "-A"], check=True, capture_output=True)
        return root

    def commit(self):
        subprocess.run(["git", "commit", "-qm", "add"], check=True, capture_output=True)

    def found(self, findings):
        return sorted((f.rule, f.where.split(":")[-1]) for f in findings)


class WhatGitIsToldToShow(InARepository):
    """scripts/check_secrets.py reads added lines from git's diff. What git prints is the repository's and the
    developer's to configure: a .gitattributes line or an external diff tool must not empty what the scan reads."""

    def test_a_staged_file_that_gitattributes_marks_as_not_text(self):
        self.repo({".gitattributes": "*.cfg -diff\n*.dat binary\n", "deploy.cfg": f"aws_key = {KEY}\n", "seed.dat": f"{KEY}\n"})
        self.assertEqual(self.found(check_secrets.run_staged()), [("aws-access-key-id", "deploy.cfg"), ("aws-access-key-id", "seed.dat")])

    def test_a_staged_file_with_an_external_diff_tool_configured(self):
        self.repo({"deploy.cfg": f"aws_key = {KEY}\n"})
        subprocess.run(["git", "config", "diff.external", "true"], check=True)       # stands for difftastic and the like
        self.assertEqual(self.found(check_secrets.run_staged()), [("aws-access-key-id", "deploy.cfg")])

    def test_a_commit_in_the_history_of_a_file_marked_as_not_text(self):
        self.repo({".gitattributes": "*.cfg -diff\n", "deploy.cfg": f"aws_key = {KEY}\n"})
        self.commit()
        self.assertEqual(self.found(check_secrets.run_history()), [("aws-access-key-id", "deploy.cfg")])

    def test_settings_that_leave_out_the_first_commit_or_other_directories(self):
        root = self.repo({"first.cfg": f"aws_key = {KEY}\n", "b.pem": "x\n"})
        subprocess.run(["git", "commit", "-q", "--amend", "-m", "first"], check=True, capture_output=True)
        (root / "docs").mkdir()
        (root / "docs/a.txt").write_text("x\n")
        (root / "second.cfg").write_text(f"aws_key = {KEY}\n")
        subprocess.run(["git", "add", "-A"], check=True, capture_output=True)
        os.chdir(root / "docs")
        for setting, value in (("log.showRoot", "false"), ("diff.relative", "true")):
            subprocess.run(["git", "config", setting, value], check=True)
            self.assertEqual(self.found(check_secrets.run_history()), [("aws-access-key-id", "first.cfg"), ("forbidden-file", "b.pem")], setting)
            self.assertEqual(self.found(check_secrets.run_staged()), [("aws-access-key-id", "second.cfg")], setting)
            subprocess.run(["git", "config", "--unset", setting], check=True)


class EveryAddedLine(InARepository):
    """A line of the diff is an added one by its first +, whatever the line itself holds."""

    def test_a_line_that_starts_with_two_plus_signs(self):
        self.repo({"patch.txt": f"++ aws_key = {KEY}\n", "count.c": f"++n; // {KEY}\n"})
        self.assertEqual(self.found(check_secrets.run_staged()), [("aws-access-key-id", "count.c"), ("aws-access-key-id", "patch.txt")])

    def test_what_follows_a_page_break_or_a_lone_carriage_return(self):
        self.repo({"a.txt": f"one\x0c{KEY}\n", "b.txt": f"one\u2028{KEY}\n"})
        Path("c.txt").write_bytes(f"one\r{KEY}\r\n".encode())
        subprocess.run(["git", "add", "-A"], check=True, capture_output=True)
        self.assertEqual(self.found(check_secrets.run_staged()), [("aws-access-key-id", n) for n in ("a.txt", "b.txt", "c.txt")])
        self.commit()
        self.assertEqual(self.found(check_secrets.run_history()), [("aws-access-key-id", n) for n in ("a.txt", "b.txt", "c.txt")])

    def test_the_finding_names_the_file_the_line_is_in(self):
        for name in ("first.txt", 'we"ird.txt', "café.txt", "prod server.cfg"):
            with self.subTest(name=name):
                self.repo({"0-before.txt": "x\n", name: f"{KEY}\n"})
                self.assertEqual(self.found(check_secrets.run_staged()), [("aws-access-key-id", name)])
                for setting in ("diff.noprefix", "diff.mnemonicPrefix"):
                    subprocess.run(["git", "config", setting, "true"], check=True)
                    self.assertEqual(self.found(check_secrets.run_staged()), [("aws-access-key-id", name)], setting)


class FilesThatAreNotUtf8(InARepository):
    def test_the_whole_tree_reads_a_file_with_a_latin_1_letter_in_it(self):
        self.repo({"README.md": "hello\n"})
        Path("settings.ini").write_bytes(b"owner = Jos\xe9\naws_key = " + KEY.encode() + b"\n")
        subprocess.run(["git", "add", "-A"], check=True, capture_output=True)
        self.assertEqual([f.where for f in check_secrets.run_all()], ["settings.ini:2"])
        self.assertEqual(self.found(check_secrets.run_staged()), [("aws-access-key-id", "settings.ini")])       # as before


class LinesThatHoldACredential(unittest.TestCase):
    def test_a_google_key_that_ends_in_a_hyphen(self):
        key = "AI" + "za" + "Sy4x" * 8 + "Q9-"
        self.assertEqual(check_secrets.scan_line(f'maps_js = "{key}"'), ["google-api-key"])
        self.assertEqual(check_secrets.scan_line(f"{key}7"), [])

    def test_a_token_after_an_escape_or_beside_an_underscore(self):
        tokens = {"aws-access-key-id": KEY, "github-token": "gh" + "p_" + "Ab1" * 12, "slack-token": "xo" + "xb-" + "1234567890" + "-AbCd",
                  "google-api-key": "AI" + "za" + "Sy4x" * 8 + "Q9x", "huggingface-token": "h" + "f_" + "Ab1" * 11,
                  "anthropic-api-key": "sk-" + "ant-" + "Ab1" * 8, "jwt": ".".join(("ey" + "J" + "Ab1" * 5,) * 2 + ("c2lnbmF0dXJl",))}
        for rule, token in tokens.items():
            for before, after in (("\\n", '"'), ("\\t", "\\n"), ("\\u003d", '"'), ("?k%3D", "&"), ("_", ".")):
                self.assertIn(rule, check_secrets.scan_line(f'"text{before}{token}{after}'), before)
        for line in ("x" + KEY, KEY + "7", "7" + tokens["github-token"], "task-" + "management-and-scheduling-overview-page"):
            self.assertEqual(check_secrets.scan_line(line), [], line[:6])

    def test_a_placeholder_does_not_hide_the_value_after_it(self):
        line = 'pass' + 'word="changeme-please", api_' + 'key="' + "Zx81kQ0pLm42" + '"'
        self.assertEqual(check_secrets.scan_line(line), ["hardcoded-credential"])
        self.assertEqual(check_secrets.scan_line(line.replace("Zx81kQ0pLm42", "your-key-here")), [])

    def test_a_name_in_quotes(self):
        value = "Zx81kQ0p" + "Lm42"
        for name in ('"password":', "'api_key':", '"db.token" :', 'config["secret"] ='):       # JSON, a dict, a subscript
            self.assertEqual(check_secrets.scan_line(f'{name} "{value}"'), ["hardcoded-credential"], name)
            self.assertEqual(check_secrets.scan_line(f'{name} "your-key-here"'), [], name)
        self.assertEqual(check_secrets.scan_line(f'"password", "{value}"'), [])                # a list of words

    def test_a_long_line_takes_no_time_to_speak_of(self):
        for word in ("a", "a.b-", "token"):                 # a minified bundle, an SVG path, a word list
            started = time.monotonic()
            self.assertEqual(check_secrets.scan_line(word * (60000 // len(word))), [])
            self.assertLess(time.monotonic() - started, 3, word)


class LinesAlreadyInTheHistory(InARepository):
    """A test's sample that is already committed cannot be given the marker: it is listed by its file and its hash."""

    def test_only_that_very_line_in_that_very_file_is_let_through(self):
        line = '"pass' + 'word": "' + "Zx81kQ0p" + 'Lm42",'
        listed = {("a.json", hashlib.sha256(line.encode()).hexdigest())}
        self.repo({"a.json": f"{line}\n", "b.json": f"{line}\n"})
        with mock.patch.object(check_secrets, "ALLOWED_LINES", listed):
            self.assertEqual([f.where for f in check_secrets.run_all()], ["b.json:1"])
            self.assertEqual([f.where for f in check_secrets.run_staged()], ["b.json"])
            Path("a.json").write_text(f"{line}\n{line.replace('42', '43')}\n {line}\n")
            self.assertEqual([f.where for f in check_secrets.run_all()], ["a.json:2", "a.json:3", "b.json:1"])
            self.commit()
            self.assertEqual(self.found(check_secrets.run_history()), [("hardcoded-credential", "b.json")])


class FilesThatMustNotBeCommitted(InARepository):
    """git prints a name with a non-ASCII letter in quotes with escapes ("caf\\303\\251.pem"), which ends in a quote and
    not in .pem; and a list of names split on spaces cuts a name with a space in two."""
    FILES = {"café.pem": "x\n", "prod server.key": "x\n", "notes on .env files.md": "x\n"}
    FORBIDDEN = [("forbidden-file", "café.pem"), ("forbidden-file", "prod server.key")]

    def test_staged_names_git_would_quote_or_that_hold_a_space(self):
        self.repo(self.FILES)
        self.assertEqual(self.found(check_secrets.run_staged()), self.FORBIDDEN)

    def test_the_same_names_in_the_history(self):
        self.repo(self.FILES)
        self.commit()
        self.assertEqual(self.found(check_secrets.run_history()), self.FORBIDDEN)

    def test_the_whole_tree_reads_a_file_with_such_a_name(self):
        self.repo({**self.FILES, "café.txt": f"aws_key = {KEY}\n"})
        self.assertEqual(self.found(check_secrets.run_all()), [("aws-access-key-id", "1"), *self.FORBIDDEN])


if __name__ == "__main__":
    unittest.main()
