import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import yaml

from agentic_code_review.engine import review
from agentic_code_review.github import GitHubError, build_review, post_review
from agentic_code_review.models import Severity
from tests.helpers import git_repo

ROOT = Path(__file__).resolve().parents[1]


class GitHubReviewTests(unittest.TestCase):
    def setUp(self):
        root = git_repo({"README.md": "x\n"})
        (root / "Dockerfile").write_text("FROM python:latest\nUSER 1000\n")
        self.result = review(root, use_scanners=False)
        fd, self.event = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as fh:
            json.dump({"pull_request": {"number": 7, "head": {"sha": "abc123"}}}, fh)
        self.env = mock.patch.dict(os.environ, {"GITHUB_EVENT_PATH": self.event, "GITHUB_REPOSITORY": "o/r",
                                                "GITHUB_TOKEN": "t"})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        os.unlink(self.event)

    def test_inline_comments_target_changed_lines(self):
        payload = build_review(self.result, Severity.HIGH, "abc123")
        self.assertEqual(payload["commit_id"], "abc123")
        self.assertEqual({(c["path"], c["line"], c["side"]) for c in payload["comments"]}, {("Dockerfile", 1, "RIGHT")})

    def test_posts_to_the_pull_request(self):
        sent = []
        url = post_review(self.result, Severity.HIGH,
                          request=lambda m, u, t, b: sent.append((m, u, b)) or ([] if m == "GET" else {"html_url": "https://x/7"}))
        self.assertEqual(url, "https://x/7")
        self.assertTrue(sent[0][1].endswith("/repos/o/r/pulls/7/comments?per_page=100&page=1"))
        self.assertTrue(sent[1][1].endswith("/repos/o/r/pulls/7/reviews"))

    def test_another_pull_request_than_the_events_does_not_get_the_events_commit(self):
        for pr, sha in ((7, "abc123"), (None, "abc123"), (8, None)):
            sent = []
            post_review(self.result, Severity.HIGH, pr=pr, request=lambda m, u, t, b: sent.append((u, b)) or ([] if m == "GET" else {}))
            url, body = sent[-1]
            self.assertTrue(url.endswith(f"/pulls/{pr or 7}/reviews"))
            self.assertEqual(body.get("commit_id"), sha, pr)

    def test_falls_back_to_summary_when_github_rejects_positions(self):
        attempts = []

        def request(method, url, token, body):
            if method == "GET":
                return []
            attempts.append(len(body["comments"]))
            if body["comments"]:
                raise GitHubError("GitHub API 422: pull_request_review_thread.line must be part of the diff")
            return {"html_url": "u"}

        post_review(self.result, Severity.HIGH, request=request)
        self.assertEqual(attempts, [len(self.result.findings), 0])


class ActionStepTests(unittest.TestCase):
    """The steps of action.yml run in the checkout of the pull request, whose files are not to be trusted."""

    def run_step(self, name, files, reports=None, **env):
        """Run one step in a checkout with `files`; `reports` are what acr writes there."""
        steps = yaml.safe_load((ROOT / "action.yml").read_text())["runs"]["steps"]
        script = next(s for s in steps if s.get("name") == name)["run"]
        with tempfile.TemporaryDirectory() as d:
            work, tools = Path(d) / "work", Path(d) / "bin"
            work.mkdir()
            tools.mkdir()
            for path, body in files.items():
                (work / path).write_text(body)
            subprocess.run(["sh", "-ec", env.pop("CHECKOUT", "")], cwd=work, check=True, capture_output=True)
            (Path(d) / "reports").mkdir()
            for path, body in (reports or {}).items():
                (Path(d) / "reports" / path).write_text(body)
            env["ACR"] = "\n".join([f'cp "{d}/reports/{path}" .' for path in reports or {}] + [env.get("ACR", "exit 0")])
            for tool, body in (("python", env.pop("PYTHON", f'exec "{sys.executable}" "$@"')), ("acr", 'echo "$@" > args\n' + env.pop("ACR"))):
                (tools / tool).write_text(f"#!/bin/sh\n{body}\n")
                (tools / tool).chmod(0o755)
            proc = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], cwd=work, capture_output=True,
                                  text=True, env={"PATH": f"{tools}:/usr/bin:/bin", "GITHUB_OUTPUT": str(work / "out"),
                                                  "GITHUB_STEP_SUMMARY": str(work / "summary"), **env})
            read = lambda name: (work / name).read_text() if (work / name).exists() else ""  # noqa: E731
            return proc, read("out"), read("ran") or read("args")

    REPORT = """{"findings": [{"ai_verdict": null}, {"ai_verdict": "false_positive"}], "gate": {"blocking": 1}}"""
    REPORTS = {"acr-report.json": REPORT, "acr-summary.md": "x\n"}

    def test_a_module_in_the_pull_request_is_not_imported(self):
        planted = 'open("ran", "w").write("planted")\n'
        _, _, did = self.run_step("Install agentic-code-review-tool", {"pip.py": planted}, AI="none", ACTION_PATH="/nonexistent")
        self.assertNotIn("planted", did)
        proc, out, did = self.run_step("Review the pull request", {"json.py": planted}, self.REPORTS)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("planted", did)
        self.assertIn("findings=1\nblocking=1\n", out)


    def test_the_gate_of_the_repositorys_config_is_not_overridden(self):
        action = yaml.safe_load((ROOT / "action.yml").read_text())
        self.assertEqual(action["inputs"]["fail-on"]["default"], "")
        self.assertNotIn("--fail-on", self.run_step("Review the pull request", {}, self.REPORTS, FAIL_ON="")[2])
        self.assertIn("--fail-on medium", self.run_step("Review the pull request", {}, self.REPORTS, FAIL_ON="medium")[2])

    def test_an_event_without_a_base_branch_is_said_to_review_nothing(self):
        proc, _, _ = self.run_step("Review the pull request", {}, self.REPORTS, ANNOTATIONS="true", GITHUB_EVENT_NAME="push", ACR="cat summary >&2")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("::warning title=agentic-code-review-tool::Nothing was reviewed: the event push has no pull request", proc.stdout)
        self.assertIn("Nothing was reviewed", proc.stderr)                                  # in the job summary, before acr's own
        proc, _, did = self.run_step("Review the pull request", {}, self.REPORTS, BASE_REF="main", GITHUB_EVENT_NAME="pull_request")
        self.assertNotIn("::warning", proc.stdout)
        self.assertIn("--base origin/main", did)

    def test_a_checkout_of_the_base_branch_is_said_to_review_nothing(self):
        # What actions/checkout gives on pull_request_target: the base branch, which has nothing of the pull request.
        commit = "git -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m"
        base = f"git init -q; {commit} base; git update-ref refs/remotes/origin/main HEAD; "
        for event, checkout, nothing in (("pull_request_target", base, True), ("pull_request", base + f"{commit} change", False)):
            proc, _, did = self.run_step("Review the pull request", {}, self.REPORTS, BASE_REF="main", GITHUB_EVENT_NAME=event, CHECKOUT=checkout,
                                         POST_REVIEW="true", ANNOTATIONS="true", ACR="cat summary >&2 || true")
            self.assertEqual("::warning title=agentic-code-review-tool::Nothing was reviewed: " in proc.stdout, nothing, event)
            self.assertEqual("Nothing was reviewed" in proc.stderr, nothing, event)
            self.assertEqual("--github-review" in did, not nothing, event)       # no comment that there are no blocking issues
            self.assertIn("--base origin/main", did)

    def test_the_ai_reviewer_of_the_repositorys_config_is_used_unless_the_input_names_one(self):
        self.assertEqual(yaml.safe_load((ROOT / "action.yml").read_text())["inputs"]["ai"]["default"], "")
        for value, want in (("", None), ("none", "--ai none"), ("claude", "--ai claude")):
            did = self.run_step("Review the pull request", {}, self.REPORTS, AI=value)[2]
            self.assertIn(want, did) if want else self.assertNotIn("--ai", did)

        def installs(ai, config):
            return "[claude]" in self.run_step("Install agentic-code-review-tool", {".acr.yml": config}, AI=ai, ACTION_PATH="/a",
                                               PYTHON='echo "$@" > args')[2]
        self.assertEqual([installs(*case) for case in (("claude", ""), ("", "ai: claude\n"), ("", 'ai: "claude"  # verify\n'), ("none", "ai: claude\n"),
                                                       ("", "# ai: claude\n"), ("openai", "ai: claude\n"))], [True, True, True, False, False, False])

    def test_reports_that_the_pull_request_brings_are_not_taken_for_acrs(self):
        clean = {"acr-report.json": '{"findings": [], "gate": {"blocking": 0}}', "acr-summary.md": "all clean\n", "acr.sarif": "{}\n"}
        proc, out, did = self.run_step("Review the pull request", clean, SARIF="acr.sarif", ACR="ls > ran; exit 2")
        self.assertEqual((proc.returncode, out), (2, "sarif=acr.sarif\n"))
        self.assertNotIn("acr", did)

    def test_a_run_that_stopped_early_keeps_its_exit_code(self):
        proc, out, _ = self.run_step("Review the pull request", {}, ACR="echo 'acr: config error' >&2; exit 2")
        self.assertEqual((proc.returncode, out), (2, ""))
        self.assertEqual(proc.stderr.strip(), "acr: config error")


class GitLabTemplateTests(unittest.TestCase):
    def test_the_settings_of_the_repositorys_config_are_not_overridden(self):
        job = yaml.safe_load((ROOT / "templates/gitlab-ci.yml").read_text())["acr-review"]

        def args(**env):
            with tempfile.TemporaryDirectory() as d:
                (Path(d) / "acr").write_text("#!/bin/sh\nprintf '%s|' \"$@\"\n")
                (Path(d) / "acr").chmod(0o755)
                return subprocess.run(["sh", "-ec", job["script"][-1]], capture_output=True, text=True, check=True,
                                      env={"PATH": f"{d}:/usr/bin:/bin", "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main",
                                           **job["variables"], **env}).stdout
        report = "--format|gitlab|--output|gl-code-quality-report.json|--markdown|acr-summary.md|"
        self.assertEqual(args(), "review|--base|origin/main|" + report)
        self.assertEqual(args(ACR_FAIL_ON="medium", ACR_MIN_SEVERITY="low"),
                         "review|--base|origin/main|--fail-on|medium|--min-severity|low|" + report)


class DocumentedPipelineTests(unittest.TestCase):
    """The commands of docs/ci-integrations.md, run as the CI runs them, up to the installation of acr."""

    def setUp(self):
        origin = git_repo({"README.md": "x\n"})
        for args in (("branch", "-M", "main"), ("checkout", "-qb", "feature")):
            subprocess.run(["git", "-C", str(origin), *args], check=True)
        (origin / "app.py").write_text("os.system(cmd)\n")
        for args in (("add", "."), ("commit", "-qm", "feature")):
            subprocess.run(["git", "-C", str(origin), *args], check=True)
        self.origin, self.work = origin, Path(tempfile.mkdtemp(prefix="acr-ci-"))

    def run_documented(self, section, *clone_options, **env):
        text = (ROOT / "docs/ci-integrations.md").read_text().split(f"## {section}\n")[1]
        step = yaml.safe_load(text.split("```yaml\n")[1].split("```")[0])[0]
        lines = step["script"].splitlines() if "script" in step else step["step"]["script"]
        subprocess.run(["git", "clone", "-q", "--branch", "feature", *clone_options, f"file://{self.origin}", str(self.work / "c")], check=True)
        (self.work / "acr").write_text(f'#!/bin/sh\nPYTHONPATH="{ROOT}" exec "{sys.executable}" -m agentic_code_review "$@"\n')
        (self.work / "acr").chmod(0o755)
        script = "\n".join(line for line in lines if "apt-get" not in line and "pip install" not in line)
        return subprocess.run(["sh", "-ec", script], cwd=self.work / "c", capture_output=True, text=True,
                              env={**os.environ, "PATH": f"{self.work}:{os.environ['PATH']}", **env})

    def test_bitbucket_which_clones_one_branch(self):
        proc = self.run_documented("Bitbucket Pipelines", "--depth", "50", "--single-branch", BITBUCKET_PR_DESTINATION_BRANCH="main")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("ACR-APP-002", (self.work / "c/test-results/acr.xml").read_text())

    def test_azure_devops_which_names_the_branch_by_its_full_ref(self):
        proc = self.run_documented("Azure DevOps", SYSTEM_PULLREQUEST_TARGETBRANCH="refs/heads/main")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("ACR-APP-002", (self.work / "c/acr.xml").read_text())


class SubdirectoryRootTests(unittest.TestCase):
    def test_what_github_and_gitlab_place_on_a_file_has_its_path_in_the_repository(self):
        """--root services/api: the findings' paths start there, but a comment or an alert on Dockerfile is on no file."""
        from agentic_code_review import report
        repo = git_repo({"services/my api/x.txt": "x\n"})
        root = repo / "services" / "my api"
        (root / "Dockerfile").write_text("FROM python:latest\nUSER 1000\n")
        result = review(root, use_scanners=False)
        self.assertEqual([f.path for f in result.findings], ["Dockerfile"])
        where = "services/my api/Dockerfile"
        with mock.patch.dict(os.environ, {"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": "abc",
                                          "GITHUB_EVENT_PATH": ""}):
            posted = build_review(result, Severity.HIGH, None)
        self.assertEqual([c["path"] for c in posted["comments"]], [where])
        self.assertIn("(https://github.com/o/r/blob/abc/services/my%20api/Dockerfile#L1)", posted["body"])
        self.assertIn(f"file={where},line=1", report.to_github(result))
        self.assertEqual(json.loads(report.to_gitlab(result))[0]["location"]["path"], where)
        placed = json.loads(report.to_sarif(result))["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(placed["artifactLocation"]["uri"], "services/my%20api/Dockerfile")


class RepeatCommentTests(unittest.TestCase):
    def test_findings_commented_earlier_are_not_repeated(self):
        root = git_repo({"README.md": "x\n"})
        (root / "Dockerfile").write_text("FROM python:latest\nRUN curl -k https://x -o y\nUSER 1000\n")
        result = review(root, use_scanners=False)
        first = build_review(result, Severity.HIGH, "abc")
        self.assertEqual(len(first["comments"]), 2)
        self.assertIn("<!-- acr:", first["comments"][0]["body"])
        earlier = [{"body": first["comments"][0]["body"]}]

        def request(method, url, token, body):
            return earlier if method == "GET" else {"html_url": "u", "sent": body}
        with mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "t", "GITHUB_EVENT_PATH": ""}):
            sent = []
            post_review(result, Severity.HIGH, pr=7, request=lambda m, u, t, b: sent.append(b) or request(m, u, t, b))
        posted = sent[-1]
        self.assertEqual(len(posted["comments"]), 1)
        self.assertIn("already commented on in an earlier run", posted["body"])

    def test_one_more_copy_of_a_commented_line_gets_its_own_comment(self):
        """Two lines with the same text have one fingerprint, as in the baseline and the GitLab report."""
        root = git_repo({"README.md": "x\n"})
        line = "os.system(cmd)\n"

        def comments(text, earlier):
            (root / "app.py").write_text(text)
            sent = []

            def request(method, url, token, body):
                sent.append(body)
                return earlier if method == "GET" else {}
            with mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "t", "GITHUB_EVENT_PATH": ""}):
                post_review(review(root, use_scanners=False), Severity.HIGH, pr=7, request=request)
            return sent[-1]["comments"]
        first = comments(line, [])
        self.assertEqual([c["line"] for c in first], [1])
        for now, text, new in ((1, line + "x = 1\n" + line, [3]), (3, line + "x = 1\n" + line, [1]),      # added below, above
                               (None, line + "x = 1\n" + line, [3]), (None, "x = 1\n" + line, []),        # GitHub lost the place
                               (1, line, [])):
            self.assertEqual([c["line"] for c in comments(text, [{"body": first[0]["body"], "line": now}])], new, (now, text))

    def test_listing_failure_does_not_block_the_review(self):
        from agentic_code_review.github import _posted_markers

        def failing(method, url, token, body):
            raise GitHubError("GitHub API 403: forbidden")
        self.assertEqual(_posted_markers("o/r", 7, "t", failing), {})


class RetryTests(unittest.TestCase):
    def _http_error(self, code, body=b"", headers=None):
        import io
        import urllib.error
        from email.message import Message
        msg = Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        return urllib.error.HTTPError("https://api", code, "x", msg, io.BytesIO(body))

    def test_transient_errors_are_retried_then_succeed(self):
        import io

        from agentic_code_review import github
        ok = mock.MagicMock()
        ok.__enter__.return_value = io.BytesIO(b'{"html_url": "u"}')
        waits = []
        outcomes = [self._http_error(502), self._http_error(403, b"API rate limit exceeded", {"Retry-After": "7"}), ok]
        with mock.patch.object(github.urllib.request, "urlopen", side_effect=outcomes), \
                mock.patch.object(github, "_sleep", waits.append):
            self.assertEqual(github._request("POST", "https://api", "t", {}), {"html_url": "u"})
        self.assertEqual(waits, [1.0, 7.0])

    def test_a_connection_dropped_while_the_answer_is_read(self):
        import http.client
        import io

        from agentic_code_review import github
        ok = mock.MagicMock()
        ok.__enter__.return_value = io.BytesIO(b'{"html_url": "u"}')
        dropped = [http.client.RemoteDisconnected("closed"), TimeoutError("timed out"), http.client.IncompleteRead(b"{")]
        with mock.patch.object(github, "_sleep"):
            with mock.patch.object(github.urllib.request, "urlopen", side_effect=[*dropped, ok]):
                self.assertEqual(github._request("GET", "https://api", "t"), {"html_url": "u"})
            for error in dropped:
                with mock.patch.object(github.urllib.request, "urlopen", side_effect=[error] * 4):
                    with self.assertRaisesRegex(GitHubError, f"Could not reach the GitHub API: {type(error).__name__}"):
                        github._request("GET", "https://api", "t")

    def test_a_review_whose_answer_is_lost_is_not_posted_again(self):
        import http.client
        import io

        from agentic_code_review import github
        ok = mock.MagicMock()
        ok.__enter__.return_value = io.BytesIO(b'{"html_url": "u"}')
        with mock.patch.object(github, "_sleep"):
            for error in (http.client.RemoteDisconnected("closed"), TimeoutError("timed out"), http.client.IncompleteRead(b"{")):
                with mock.patch.object(github.urllib.request, "urlopen", side_effect=[error, ok]) as sent:
                    with self.assertRaisesRegex(GitHubError, "may have been posted"):
                        github._request("POST", "https://api", "t", {})
                    self.assertEqual(sent.call_count, 1)
            # no connection, so nothing was sent
            refused = urllib.error.URLError(ConnectionRefusedError("refused"))
            with mock.patch.object(github.urllib.request, "urlopen", side_effect=[refused, ok]):
                self.assertEqual(github._request("POST", "https://api", "t", {}), {"html_url": "u"})

    def test_client_errors_fail_immediately(self):
        from agentic_code_review import github
        waits = []
        with mock.patch.object(github.urllib.request, "urlopen", side_effect=[self._http_error(422, b"bad line")]), \
                mock.patch.object(github, "_sleep", waits.append):
            with self.assertRaisesRegex(GitHubError, "422: bad line"):
                github._request("POST", "https://api", "t", {})
        self.assertEqual(waits, [])


class BodyLimitTests(unittest.TestCase):
    def test_huge_summaries_are_cut_below_githubs_limit(self):
        from agentic_code_review import github
        from agentic_code_review.engine import ReviewResult
        from agentic_code_review.models import Finding
        long = [Finding("ACR-APP-007", "W" * 100, Severity.LOW, f"src/f{n}.py", 1, "acr", "app-security", detail="d" * 70_000)
                for n in range(700)]
        payload = github.build_review(ReviewResult(long, {}, {}), Severity.HIGH, None)
        self.assertLessEqual(len(payload["body"]), github.MAX_BODY + 200)
        self.assertIn("too long for GitHub", payload["body"])
        self.assertTrue(all(len(c["body"]) <= github.MAX_BODY for c in payload["comments"]))


class CommentLineTests(unittest.TestCase):
    def test_a_finding_over_several_lines_is_commented_on_a_line_of_the_diff(self):
        from agentic_code_review.engine import ReviewResult
        from agentic_code_review.models import ChangedFile, Finding
        block = Finding("checkov:CKV_AWS_24", "open ingress", Severity.HIGH, "main.tf", 3, "checkov", "iac", end_line=20)
        plain = Finding("ACR-TF-001", "one line", Severity.HIGH, "main.tf", 12, "acr", "iac")
        result = ReviewResult([block, plain], {"main.tf": ChangedFile("main.tf", {12, 14, 40})}, {"main.tf": {"terraform"}})
        self.assertEqual([c["line"] for c in build_review(result, Severity.HIGH, None)["comments"]], [12, 12])
