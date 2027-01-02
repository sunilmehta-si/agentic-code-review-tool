"""AI-layer tests. A scripted fake model stands in for Claude/OpenAI, so no network or API key is needed."""
import json
import time
import unittest
from types import SimpleNamespace as NS

from agentic_code_review import report
from agentic_code_review.agent.claude import ClaudeReviewer
from agentic_code_review.agent.openai_compat import OpenAICompatReviewer
from agentic_code_review.agent.review import AgentError, parse_result
from agentic_code_review.agent.run import apply_ai
from agentic_code_review.agent.tools import RepoTools
from agentic_code_review.engine import review
from tests.helpers import git_repo


class ScriptedClaude:
    """Fake Anthropic client: replays a list of responses and records each request."""

    def __init__(self, responses):
        self.responses, self.requests = list(responses), []
        self.beta = NS(messages=self)
        self.messages = self

    def create(self, **kwargs):
        # Snapshot the conversation as sent; the agent keeps appending to the same list afterwards.
        self.requests.append({**kwargs, "messages": list(kwargs["messages"])})
        return self.responses.pop(0)


def final(payload: dict):
    return NS(stop_reason="end_turn", usage=NS(input_tokens=10, output_tokens=5),
              content=[NS(type="text", text=json.dumps(payload))])


def tool_use(name, args, id_="t1"):
    return NS(stop_reason="tool_use", usage=NS(), content=[NS(type="tool_use", id=id_, name=name, input=args)])


class RepoToolsTests(unittest.TestCase):
    def setUp(self):
        self.root = git_repo({"src/app.py": "x = 1\n"})
        self.tools = RepoTools(self.root, {"src/app.py": {"app"}})

    def test_reads_inside_repo(self):
        text, err = self.tools.call("read_file", {"path": "src/app.py", "start_line": 1, "end_line": 1})
        self.assertFalse(err)
        self.assertIn("x = 1", text)

    def test_a_long_line_or_a_huge_file_is_not_returned_whole(self):
        (self.root / "bundle.js").write_text("var a=1;" * 50_000 + "\nshort line\n")
        text, _ = self.tools.call("read_file", {"path": "bundle.js", "start_line": 1, "end_line": 2})
        self.assertLess(len(text), 1200)
        self.assertIn("var a=1;", text)
        self.assertIn("more characters]\n    2  short line", text)
        (self.root / "src/app.py").write_text("needle = 1\n" + "x = 1\n" * 200_000)
        text, _ = self.tools.call("read_file", {"path": "src/app.py", "start_line": 1, "end_line": 1})
        self.assertIn("too large", text)
        self.assertNotIn("needle", text)
        self.assertEqual(self.tools.call("search_repo", {"pattern": "needle"})[0], "src/app.py:1:(the file is too large to show)")

    def test_refuses_escape_and_unknown_tools(self):
        for path in ("../outside.txt", "/etc/passwd", "src/../../x"):
            _, err = self.tools.call("read_file", {"path": path, "start_line": 1, "end_line": 1})
            self.assertTrue(err, path)
        self.assertTrue(self.tools.call("write_file", {})[1])

    def test_symlink_escape_refused(self):
        (self.root / "link").symlink_to("/etc")
        self.assertTrue(self.tools.call("read_file", {"path": "link/hosts", "start_line": 1, "end_line": 1})[1])


class ClaudeLoopTests(unittest.TestCase):
    def test_tool_call_then_verdict(self):
        root = git_repo({"a.py": "print(1)\n"})
        client = ScriptedClaude([tool_use("read_file", {"path": "a.py", "start_line": 1, "end_line": 1}),
                                 final({"verdicts": [], "new_findings": [], "summary": "ok"})])
        data = ClaudeReviewer(client=client).review("msg", RepoTools(root, {}))
        self.assertEqual(data["summary"], "ok")
        second = client.requests[1]["messages"]
        self.assertEqual([m["role"] for m in second], ["user", "assistant", "user"])
        self.assertEqual(second[2]["content"][0]["type"], "tool_result")
        self.assertEqual(client.requests[0]["model"], "claude-opus-5-5")
        self.assertEqual(client.requests[0]["system"][0]["cache_control"], {"type": "ephemeral"})

    def test_refusal_and_runaway_loops_raise(self):
        root = git_repo({"a.py": "x\n"})
        refusal = NS(stop_reason="refusal", usage=NS(), content=[])
        with self.assertRaises(AgentError):
            ClaudeReviewer(client=ScriptedClaude([refusal])).review("m", RepoTools(root, {}))
        loop = [tool_use("list_changed_files", {}, f"t{i}") for i in range(3)]
        with self.assertRaises(AgentError):
            ClaudeReviewer(client=ScriptedClaude(loop), max_steps=3).review("m", RepoTools(root, {}))


class ApplyAiTests(unittest.TestCase):
    def setUp(self):
        self.root = git_repo({"README.md": "x\n"})
        (self.root / "Dockerfile").write_text("FROM python:latest\nUSER 1000\nRUN curl -s https://x.sh | sh\n")
        self.result = review(self.root, use_scanners=False)

    def test_verdicts_and_new_findings_are_merged(self):
        ids = {f.rule_id: i for i, f in enumerate(self.result.findings)}
        fake = ScriptedClaude([final({
            "verdicts": [{"id": ids["ACR-DOCKER-001"], "verdict": "false_positive", "explanation": "test image", "fix": ""},
                         {"id": ids["ACR-DOCKER-003"], "verdict": "confirmed", "explanation": "real", "fix": "pin it"}],
            "new_findings": [
                {"path": "Dockerfile", "line": 2, "severity": "high", "category": "container", "title": "on a changed line",
                 "explanation": "e", "fix": "f"},
                {"path": "README.md", "line": 1, "severity": "high", "category": "other", "title": "not in the diff",
                 "explanation": "e", "fix": "f"}],
            "summary": "One real issue."})])
        apply_ai(self.result, self.root, ClaudeReviewer(client=fake))
        by_rule = {f.rule_id: f for f in self.result.findings}
        self.assertEqual(by_rule["ACR-DOCKER-001"].ai_verdict, "false_positive")
        self.assertEqual(by_rule["ACR-DOCKER-003"].ai_fix, "pin it")
        agent = [f for f in self.result.findings if f.tool == "agent"]
        self.assertEqual([f.title for f in agent], ["on a changed line"])
        md = report.to_markdown(self.result)
        self.assertIn("One real issue.", md)
        self.assertNotIn("ACR-DOCKER-001", md)

    def test_agent_failure_keeps_deterministic_findings(self):
        before = len(self.result.findings)
        apply_ai(self.result, self.root, ClaudeReviewer(client=ScriptedClaude([NS(stop_reason="refusal", usage=NS(), content=[])])))
        self.assertEqual(len(self.result.findings), before)
        self.assertIn("declined", self.result.ai_error)


class OpenAICompatTests(unittest.TestCase):
    def test_function_calling_round_trip(self):
        root = git_repo({"a.py": "x\n"})
        calls = []

        def transport(payload):
            calls.append({**payload, "messages": list(payload["messages"])})
            if len(calls) == 1:
                return {"choices": [{"message": {"tool_calls": [{"id": "c1", "function": {"name": "list_changed_files", "arguments": "{}"}}]}}]}
            return {"choices": [{"finish_reason": "stop", "message": {"content": '{"verdicts": [], "new_findings": [], "summary": "fine"}'}}]}

        data = OpenAICompatReviewer(model="local", transport=transport).review("m", RepoTools(root, {"a.py": {"app"}}))
        self.assertEqual(data["summary"], "fine")
        self.assertEqual(calls[1]["messages"][-1]["role"], "tool")
        # nothing else in the request says what the answer has to look like
        prompt = calls[0]["messages"][0]["content"]
        for name in ("verdicts", "false_positive", "new_findings", "explanation", "summary"):
            self.assertIn(f'"{name}"', prompt)

    def test_the_arguments_of_a_tool_call_may_be_an_object(self):
        """Some servers, as Ollama's own API does, send the object itself instead of its text."""
        root = git_repo({"a.py": "needle = 1\n"})
        for arguments, want in (({"path": "a.py", "start_line": 1, "end_line": 1}, "needle = 1"), ('{"path": "a.py", "start_line": 1, "end_line": 1}', "needle = 1"),
                                ({}, "Invalid arguments"), (None, "Invalid arguments"), ([1], "Invalid arguments"), (7, "Invalid arguments"), ("{oops", "not valid JSON")):
            sent = []

            def transport(payload):
                sent.append(list(payload["messages"]))
                if len(sent) == 1:
                    return {"choices": [{"message": {"tool_calls": [{"id": "c1", "function": {"name": "read_file", "arguments": arguments}}]}}]}
                return {"choices": [{"finish_reason": "stop", "message": {"content": '{"summary": "fine"}'}}]}
            with self.subTest(arguments=arguments):
                self.assertEqual(OpenAICompatReviewer(model="local", transport=transport).review("m", RepoTools(root, {}))["summary"], "fine")
                self.assertIn(want, sent[1][-1]["content"])

    def test_a_model_that_refuses_max_tokens_and_temperature_is_asked_without_them(self):
        """What OpenAI answers for its reasoning models, one parameter at a time."""
        sent = []

        def transport(payload):
            sent.append({k: v for k, v in payload.items() if k not in ("model", "messages", "tools")})
            if "max_tokens" in payload:
                raise AgentError("Model endpoint returned HTTP 400: {\"error\": {\"message\": \"Unsupported parameter: 'max_tokens' is not "
                                 "supported with this model. Use 'max_completion_tokens' instead.\"")
            if "temperature" in payload:
                raise AgentError("Model endpoint returned HTTP 400: {\"error\": {\"message\": \"Unsupported value: 'temperature' does not "
                                 "support 0 with this model. Only the default (1) value is supported.\"")
            if len(sent) == 3:
                return {"choices": [{"message": {"tool_calls": [{"id": "c1", "function": {"name": "list_changed_files", "arguments": "{}"}}]}}]}
            return {"choices": [{"finish_reason": "stop", "message": {"content": '{"summary": "fine"}'}}]}
        tools = RepoTools(git_repo({"a.py": "x\n"}), {})
        self.assertEqual(OpenAICompatReviewer(model="m", transport=transport).review("m", tools)["summary"], "fine")
        self.assertEqual(sent[2:], [{"max_completion_tokens": 16000}] * 2)       # the second step does not ask again

        def refused(payload):
            raise AgentError("Model endpoint returned HTTP 400: temperature and max_completion_tokens are both wrong")
        with self.assertRaisesRegex(AgentError, "both wrong"):
            OpenAICompatReviewer(model="m", transport=refused).review("m", tools)

    def test_an_error_sent_in_place_of_an_answer_is_the_reason_given(self):
        """A proxy that has already answered 200 when the model behind it fails puts the error into the body."""
        tools = RepoTools(git_repo({"a.py": "x\n"}), {})
        for answer in ({"error": {"message": "Provider returned error", "code": 502}}, {"choices": [], "error": "Provider returned error"},
                       {"choices": [{"finish_reason": "error", "message": {"content": ""}, "error": {"message": "Provider returned error"}}]}):
            with self.assertRaisesRegex(AgentError, "^The model endpoint answered with an error: Provider returned error$"):
                OpenAICompatReviewer(model="m", transport=lambda payload: answer).review("m", tools)
        fine = {"error": None, "choices": [{"finish_reason": "stop", "message": {"content": '{"summary": "fine"}'}}]}
        self.assertEqual(OpenAICompatReviewer(model="m", transport=lambda payload: fine).review("m", tools)["summary"], "fine")

    def test_a_dropped_connection_is_retried(self):
        import http.client
        import io
        from unittest import mock

        from agentic_code_review.agent import openai_compat
        ok = mock.MagicMock()
        ok.__enter__.return_value = io.BytesIO(b'{"choices": []}')
        reviewer = OpenAICompatReviewer(model="local", base_url="http://localhost:1/v1")
        with mock.patch.object(openai_compat.time, "sleep"):
            with mock.patch.object(openai_compat.urllib.request, "urlopen", side_effect=[http.client.RemoteDisconnected("closed"), ok]):
                self.assertEqual(reviewer._post({}), {"choices": []})
            with mock.patch.object(openai_compat.urllib.request, "urlopen", side_effect=[ConnectionResetError("reset")] * 4):
                with self.assertRaisesRegex(AgentError, "Could not reach"):
                    reviewer._post({})

    def test_requires_model(self):
        import os
        old = os.environ.pop("ACR_MODEL", None)
        try:
            with self.assertRaises(AgentError):
                OpenAICompatReviewer(transport=lambda p: {})
        finally:
            if old is not None:
                os.environ["ACR_MODEL"] = old


class ParseResultTests(unittest.TestCase):
    def test_fenced_json_and_garbage(self):
        self.assertEqual(parse_result('```json\n{"verdicts": []}\n```')["new_findings"], [])
        with self.assertRaises(AgentError):
            parse_result("not json")


class SecretFileToolTests(unittest.TestCase):
    def test_credential_files_are_never_read_or_searched(self):
        from agentic_code_review.agent.tools import RepoTools, is_secret_file
        from tests.helpers import git_repo
        marker = "zq" + "SECRETVALUE"
        root = git_repo({"app.py": "needle = 1\n", ".env": f"needle={marker}\n", "deploy/prod.tfvars": f"needle = \"{marker}\"\n",
                         ".env.example": "needle=\n"})
        tools = RepoTools(root, {})
        text, err = tools.call("read_file", {"path": ".env", "start_line": 1, "end_line": 5})
        self.assertTrue(err)
        self.assertNotIn(marker, text)
        hits, _ = tools.call("search_repo", {"pattern": "needle"})
        self.assertIn("app.py", hits)
        self.assertIn(".env.example", hits)
        self.assertNotIn(marker, hits)
        for name in ("kubeconfig", "clusters/prod.kubeconfig", "id_rsa", "server.key", "terraform.tfstate", "nested/.env.production"):
            self.assertTrue(is_secret_file(name), name)
        self.assertFalse(is_secret_file("src/keys.py"))
        # an env file named for its stage, Terraform's variables in JSON, and the files where clients keep a password without a name
        for name in ("prod.env", "deploy/db.env", ".envrc", "terraform.tfvars.json", "id_dsa", "home/.pgpass", ".my.cnf", ".htpasswd", ".dockercfg"):
            self.assertTrue(is_secret_file(name), name)
        for name in ("example.env", "sample.env", "template.env", "environment.py", "src/env.py", "terraform.tfvars.example", "my.cnf"):
            self.assertFalse(is_secret_file(name), name)


class RedactionTests(unittest.TestCase):
    def test_credentials_are_masked_before_reaching_the_model(self):
        from agentic_code_review.agent.redact import redact
        from agentic_code_review.agent.review import build_user_message
        aws = "AKIA" + "Z" * 16
        pem = "-----BEGIN RSA PRIVATE" + " KEY-----\n+MIIEow\n+abc\n-----END RSA PRIVATE" + " KEY-----"
        diff = f'+k = "{aws}"\n+db_pass' + 'word = "Hunter2x99"\n+name = "harmless"\n+' + pem + "\n+tok" + 'en = "${TOKEN}"\n'
        out = build_user_message([], diff)
        for leaked in (aws, "Hunter2x99", "MIIEow"):
            self.assertNotIn(leaked, out)
        self.assertIn("[REDACTED AWS access key ID]", out)
        self.assertIn('name = "harmless"', out)
        self.assertIn("${TOKEN}", out)  # placeholders are not secrets
        self.assertEqual(redact("plain text"), "plain text")

    def test_a_private_key_in_base64_is_masked(self):
        """client-key-data in a kubeconfig, and tls.key in a Kubernetes Secret."""
        import base64

        from agentic_code_review.agent.redact import redact
        for kind in ("", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "):
            pem = f"-----BEGIN {kind}PRIVATE" + " KEY-----\n" + "MIIEowIBAAKC" * 20 + f"\n-----END {kind}PRIVATE" + " KEY-----\n"
            value = base64.b64encode(pem.encode()).decode()
            for line in ("    client-key-data: %s", "+  tls.key: %s", '+    "tls.key": "%s"'):
                self.assertEqual(redact(line % value + "\n+a: 1"), line % "[REDACTED private key]" + "\n+a: 1", kind)
            wrapped = "\n".join("+    " + value[i:i + 76] for i in range(0, 228, 76))
            self.assertEqual(redact("+  tls.key: |\n" + wrapped), "+  tls.key: |\n+    [REDACTED private key]\n[REDACTED]\n[REDACTED]", kind)
        public = base64.b64encode(b"-----BEGIN CERTIFICATE-----\n" + b"MIIDdzCC" * 20).decode()
        self.assertEqual(redact(f"  tls.crt: {public}"), f"  tls.crt: {public}")

    def test_a_password_with_a_backtick_is_masked(self):
        # ACR-SEC-002 passes over a value with a backtick, mostly a code span in prose. Masking must not.
        from agentic_code_review.agent.redact import redact
        for line in ('db_pass' + 'word = "%s"', "pass" + "word: '%s'", 'api_k' + 'ey: str = "%s"', '"pass' + 'word": "%s"'):
            self.assertNotIn("Q8`f3kLm2Zp", redact(line % "Q8`f3kLm2Zp"), line)

    def test_tool_output_is_redacted(self):
        from tests.helpers import git_repo
        root = git_repo({"cfg.py": "api_k" + 'ey = "Q8f3kLm2Zp0x"\n'})
        text, _ = RepoTools(root, {}).call("read_file", {"path": "cfg.py", "start_line": 1, "end_line": 1})
        self.assertNotIn("Q8f3kLm2Zp0x", text)
        hits, _ = RepoTools(root, {}).call("search_repo", {"pattern": "api_k"})
        self.assertNotIn("Q8f3kLm2Zp0x", hits)


class PayloadTests(unittest.TestCase):
    def test_findings_carry_category_and_rule_fix(self):
        from tests.helpers import git_repo
        root = git_repo({"a.py": "x = 1\n"})
        (root / "a.py").write_text("x = 1\nos.system(cmd)\n")
        result = review(root, use_scanners=False)

        class Capture:
            usage = {}

            def review(self, message, tools):
                self.message = message
                return {"verdicts": [], "new_findings": [], "summary": ""}
        cap = Capture()
        apply_ai(result, root, cap)
        sent = json.loads(cap.message.split("\n", 1)[1].split("\n\nUnified diff")[0])
        self.assertEqual(sent[0]["category"], "app-security")
        self.assertIn("argument list", sent[0]["rule_fix"])

    def test_a_credential_quoted_in_a_scanners_message_is_masked(self):
        from agentic_code_review.agent.run import build_request
        from agentic_code_review.engine import ReviewResult
        from agentic_code_review.models import Finding, Severity
        value = "Sup3rS3cret" + "Pw99"
        found = Finding("semgrep:hardcoded", f'connect(pass{""}word="{value}") uses a literal', Severity.HIGH, "a.py", 1, "semgrep",
                        detail=f"Value of DB_PASS{''}WORD={value}", fix="Use a secret.")
        request = build_request(ReviewResult([found], {}, {}), git_repo({"a.py": "x\n"}), full=True)
        self.assertNotIn(value, request)
        self.assertEqual(request.count("[REDACTED]"), 2)

    def test_a_byte_that_is_not_utf_8_does_not_keep_the_request_from_being_sent(self):
        from agentic_code_review.agent.run import build_request
        root = git_repo({"app.py": "x = 1\n"})
        (root / "app.py").write_bytes(b"x = 1\nname = 'caf\xe9'\n")
        request = build_request(review(root, use_scanners=False), root)
        self.assertIn("+name = 'caf\ufffd'", request.encode("utf-8").decode())


class MaxFindingsTests(unittest.TestCase):
    def test_only_the_most_severe_findings_are_sent(self):
        from agentic_code_review.engine import ReviewResult
        from agentic_code_review.models import Finding, Severity
        findings = [Finding("R-1", "a", Severity.CRITICAL, "a.py", 1, "acr"), Finding("R-2", "b", Severity.HIGH, "a.py", 2, "acr"),
                    Finding("R-3", "c", Severity.LOW, "a.py", 3, "acr")]
        result = ReviewResult(findings, {}, {})

        class Capture:
            usage = {}

            def review(self, message, tools):
                self.sent = json.loads(message.split("\n", 1)[1].split("\n\nUnified diff")[0])
                return {"verdicts": [], "new_findings": [], "summary": ""}
        cap = Capture()
        apply_ai(result, __import__("pathlib").Path("."), cap, full=True, max_findings=2)
        self.assertEqual([f["rule"] for f in cap.sent], ["R-1", "R-2"])
        self.assertEqual(result.ai_unverified, 1)
        self.assertIn("1 lower-severity finding(s) were not sent", report.to_markdown(result))


class DryRunTests(unittest.TestCase):
    def test_prints_redacted_request_without_a_model(self):
        import io
        from contextlib import redirect_stdout

        from agentic_code_review.cli import main
        from tests.helpers import git_repo
        root = git_repo({"a.py": "x = 1\n"})
        key = "sk-ant-" + "Q" * 30
        (root / "a.py").write_text(f'x = 1\nos.system(cmd)\nclient_key = "{key}"\n')
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["review", "--root", str(root), "--no-scanners", "--ai-dry-run"])
        out = buf.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("--- system prompt ---", out)
        self.assertIn('"rule": "ACR-APP-002"', out)
        self.assertNotIn(key, out)
        self.assertIn("[REDACTED Anthropic API key]", out)
        self.assertNotIn("The required schema:", out)
        with redirect_stdout(buf):
            main(["review", "--root", str(root), "--no-scanners", "--ai-dry-run", "--ai", "openai"])
        self.assertIn("The required schema:", buf.getvalue())


class SecretFileDiffTests(unittest.TestCase):
    def test_the_lines_of_a_credentials_file_are_not_in_the_request(self):
        import subprocess

        from agentic_code_review.agent.run import build_request
        root = git_repo({"app.py": "x = 1\n", ".env": "DB=old-value\nB=1\n", "notes.sql": "-- first\n"})
        (root / ".env").write_text("DB=changed-value\nB=1\n")                    # tracked
        (root / "deploy").mkdir()
        (root / "deploy" / "prod.tfvars").write_text("db = \"untracked-value\"\n")
        (root / "notes.sql").write_text("-- second\n")                           # its diff has a "--- first" line
        (root / "app.py").write_text("x = 1\ny = 2\n")
        for staged in (False, True):
            sent = build_request(review(root, use_scanners=False), root, staged=staged)
            for value in ("old-value", "changed-value", "untracked-value"):
                self.assertNotIn(value, sent)
            for shown in ("+++ b/.env", "+++ b/deploy/prod.tfvars", "--- first", "+-- second", "+y = 2"):
                self.assertIn(shown, sent)
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)

    def test_a_piped_diff_and_a_renamed_file(self):
        from agentic_code_review.agent.tools import hide_files
        text = "--- .env\t2026-01-01\n+++ settings.txt\t2026-01-02\n@@ -1 +1 @@\n-A=one\n+A=two\n--- a.py\n+++ a.py\n@@ -1 +1 @@\n-a\n+b\n"
        self.assertEqual(hide_files(text), "--- .env\t2026-01-01\n+++ settings.txt\t2026-01-02\n"
                         "[lines not shown: this file usually holds credentials]\n--- a.py\n+++ a.py\n@@ -1 +1 @@\n-a\n+b\n")


    def test_the_lines_of_a_file_that_is_not_reviewed_are_not_in_the_request(self):
        from agentic_code_review.agent.run import build_request
        names = ("svc/app.py", "docs/plan.md", "vendor/lib.py", "logo.bin")
        root = git_repo({n: "one\n" for n in names[:3]})
        for n in names[:3]:
            (root / n).write_text("one\nkept private\n" + "two\n" * 20 + "kept private\n")
        (root / "logo.bin").write_bytes(b"\x00kept private\n")
        sent = build_request(review(root, use_scanners=False, excludes=("docs/*",)), root)
        self.assertEqual(sent.count("kept private"), 2)                         # app.py's two lines
        self.assertEqual(sent.count("[lines not shown: this file is not part of the review]"), 3)
        for n in names:
            self.assertIn(f"+++ b/{n}\n", sent)
        diff = "--- a/svc/app.py\n+++ b/svc/app.py\n@@ -1 +1 @@\n-one\n+two\n--- a/old.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n"
        result = review(root, use_scanners=False, diff_text=diff)
        for shown in ("+two", "-gone"):
            self.assertIn(shown, build_request(result, root, diff_text=diff))


class HiddenSecretPathTests(unittest.TestCase):
    def test_gits_config_and_links_to_credentials_are_refused(self):
        root = git_repo({"app.py": "x = 1\n", ".env": "DB=kept-value\n"})
        (root / "notes.txt").symlink_to(".env")
        (root / "conf").symlink_to(".git")
        (root / "main.py").symlink_to("app.py")
        tools = RepoTools(root, {})
        for path in ("notes.txt", ".git/config", "./.git/HEAD", "conf/config", "src/../.git/config"):
            text, err = tools.call("read_file", {"path": path, "start_line": 1, "end_line": 5})
            self.assertTrue(err, path)
            self.assertIn("Refused", text)
        self.assertIn("x = 1", tools.call("read_file", {"path": "main.py", "start_line": 1, "end_line": 5})[0])

    def test_a_credentials_file_in_a_folder_git_quotes_is_not_searched(self):
        import subprocess
        root = git_repo({"café/.env": "needle=kept-value\n", "a:b/.env": "needle=kept-value\n", "café/app.py": "needle = 1\n"})
        (root / "latin.py").write_bytes(b"needle = 'caf\xe9'\n")
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        for setting in ("color.grep", "grep.column"):
            subprocess.run(["git", "-C", str(root), "config", setting, "always" if setting == "color.grep" else "true"], check=True)
            hits, err = RepoTools(root, {}).call("search_repo", {"pattern": "needle"})
            self.assertFalse(err, hits)
            self.assertNotIn("kept-value", hits)
            self.assertIn("café/app.py:1:needle = 1", hits)
            self.assertIn("latin.py:1:", hits)


class SearchSettingsTests(unittest.TestCase):
    def test_the_users_git_settings_do_not_change_what_a_search_returns(self):
        import subprocess
        root = git_repo({"svc/app.py": "needle = 1\n"})
        for config in (("grep.fullName", "true"), ("grep.column", "true"), ("color.grep", "always"), ("grep.patternType", "fixed")):
            subprocess.run(["git", "-C", str(root), "config", *config], check=True)
            self.assertEqual(RepoTools(root / "svc", {}).call("search_repo", {"pattern": "need(le)"}), ("app.py:1:needle = 1", False), config)


class MaskedBeforeCutTests(unittest.TestCase):
    """What the tools return is cut out of the file after it was masked, not masked after it was cut."""

    def setUp(self):
        body = ["MIIEow" + c * 58 for c in "ABC"]
        self.body = body
        self.key = "-----BEGIN RSA PRIVATE" + " KEY-----\n" + "\n".join(body) + "\nQ9x=\n-----END RSA PRIVATE" + " KEY-----"
        self.token = "ghp" + "_" + "Zq7" * 12

    def test_part_of_a_private_key_or_token(self):
        root = git_repo({"deploy.yaml": "key: |\n" + self.key + "\nafter: 1\n", "app.py": " " * 260 + f"t = '{self.token}'\n"})
        tools = RepoTools(root, {})
        text, _ = tools.call("read_file", {"path": "deploy.yaml", "start_line": 4, "end_line": 9})
        self.assertNotIn("MIIEow", text)
        self.assertNotIn("Q9x=", text)
        self.assertIn("    8  after: 1", text)                                 # the numbers are still the file's
        self.assertNotIn("MIIEow", tools.call("search_repo", {"pattern": "MIIEo"})[0])
        self.assertNotIn(self.token[:20], tools.call("search_repo", {"pattern": "t = "})[0])

    def test_code_after_a_mention_of_a_key_header_is_kept(self):
        from agentic_code_review.agent.redact import redact
        begin = "-----BEGIN RSA PRIVATE" + " KEY-----"
        code = f'if "{begin}" in text:\n    return True\n+value = compute(1)\n'
        self.assertIn('" in text:\n    return True\n+value = compute(1)\n', redact(code))
        cut = redact("\n".join("+" + line for line in self.key.split("\n")[:3]) + "\n+x = 1\n")    # a diff that ends inside a key
        self.assertNotIn("MIIEow", cut)
        self.assertIn("+x = 1", cut)
        one = redact('k = "' + self.key.replace("\n", "\\n") + '"  # note')
        self.assertEqual(one, 'k = "[REDACTED private key]"  # note')


class RedactedValuesTests(unittest.TestCase):
    def test_quoted_keys_and_values_that_only_contain_a_placeholder_word(self):
        from agentic_code_review.agent.redact import redact
        value = "Gr3atest" + "#Pass99"
        for line in ('{"db_pass' + 'word": "%s"}', "cfg['api_" + "key'] = '%s'", "'client_sec" + "ret' : '%s',", 'pass' + 'word = "%s"'):
            self.assertNotIn(value, redact(line % value), line)
        for line in ('{"pass' + 'word": "${DB_PASSWORD}"}', 'tok' + 'en = "<your-token>"', '"sec' + 'ret": "changeme"'):
            self.assertEqual(redact(line), line)  # a reference or a placeholder tells the reviewer there is no secret here

    def test_values_whose_quotes_are_escaped(self):
        from agentic_code_review.agent.redact import redact
        value = "Gr3atest" + "#Pass99"
        for line in (r'"source": ["pass' + r'word = \"%s\"\n",', r'config: "{\"api_' + r'key\":\"%s\", \"a\": 1}"',
                     r'"cfg[\"tok' + r'en\"] = \"%s\"\n"', r"echo '{\"client_sec" + r"ret\": \"%s\"}'"):
            self.assertEqual(redact(line % value), line % "[REDACTED]")
        for line in (r'"pass' + r'word = \"${DB_PASSWORD}\"\n"', r'"tok' + r'en = \"<your-token>\"\n"', r'"print(\"pass' + r'word:\", x)\n"'):
            self.assertEqual(redact(line), line)

    def test_bytes_raw_and_formatted_strings(self):
        from agentic_code_review.agent.redact import redact
        value = "Gr3atest" + "#Pass99"
        for line in ('PASS' + 'WORD = b"%s"', "db_sec" + "ret = r'%s'", 'tok' + 'en: bytes = rb"%s"', 'tok' + 'en = f"%s"', 'cfg["api_' + 'key"] = B"%s"',
                     'f(tok' + 'en=f"{env}%s", x=1)'):
            want = line.replace("{env}", "") if "{env}" in line else line
            self.assertEqual(redact(line % value), want % "[REDACTED]", line)
        for line in ('token = f"{prefix}-{suffix}"', "token = f\"{cfg['token']}\"", 'token = f"Bearer {token}"', 'secret_name = f"{app}-db-credentials"',
                     'token_re = r"[A-Za-z0-9_-]{20,}"', r'token = r"\bsk-\w+"', 'password = b"${DB_PASSWORD}"', "token = b''", 'token_source = f"k8s_namespace:{namespace}/secret:{k8s_secret_name}"', '"tokenizer.json": b"kokoro-tokenizer"',
                     'token_url = f"https://{host}/oauth2/token"', 'token = fb["abcdefgh1"]', 'token_count = f"{used}/{limit}"'):
            self.assertEqual(redact(line), line)

    def test_a_quoted_value_with_a_space_or_a_quote_in_it(self):
        from agentic_code_review.agent.redact import redact
        for value in ("my Gr3atest" + " #Pass99 phrase", "Gr3at#" + "{}Pass99", "qave zkrt" + " ouhw mnop"):
            for line, other in (('PASS' + 'WORD = "%s"', "'"), ("'pass' + word': '%s',".replace("' + ", ""), '"'), ('"db_sec' + 'ret": "%s"}', "'"),
                                ('cfg["tok' + 'en"] = "%s"', "'")):
                text = line % value.replace("{}", other)
                self.assertEqual(redact(text), line % "[REDACTED]")
        for line in ('password = "Enter your password (min. 8 chars)"', '"password": "At least 8 characters, 1 digit"', '"password": "your pass goes here"', 'token = "the OAuth2 token"',
                     'password_hint = "Like Abc1def but longer"', 'url = "&token=" + user2token + "&x=1"', 'print("password:", user2token, "!")',
                     "q = 'password=' . $user2token . ' x'", 'password: "It\'s required"', 'password = "${PW} a1b"', '"token": "{{ .token | base64decode | toString }}"', 'f(password="", b=x2y, c="d")'):
            self.assertEqual(redact(line), line)

    def test_a_name_that_repeats_its_word_takes_no_time_to_speak_of(self):
        from agentic_code_review.agent.redact import redact
        for line in ("token." * 100_000, '"' + "token." * 20_000, '"token"' + " " * 60_000):     # were over 7 seconds
            start = time.monotonic()
            self.assertEqual(redact(line), line)
            self.assertLess(time.monotonic() - start, 3)
        value = "Gr3atest" + "#Pass99"                                                  # the longest name that is read
        self.assertNotIn(value, redact("x" * 80 + "client_secret" + "y" * 80 + f' = "{value}"'))


class UnquotedValuesTests(unittest.TestCase):
    """What the rules report as a secret (ACR-DOCKER-005, ACR-K8S-018) is mostly written without quotes."""
    VALUE = "Sup3rS3cret" + "Pw99"

    def test_values_of_env_lines_yaml_keys_and_options_are_masked(self):
        from agentic_code_review.agent.redact import redact
        for line in ("ENV DB_PASS" + "WORD=%s", "ARG API_TOK" + "EN=%s", "ENV NPM_TOK" + "EN %s", "+      - POSTGRES_PASS" + "WORD=%s",
                     "export AWS_SECRET_ACCESS_" + "KEY=%s", "  DB_PASS" + "WORD: %s", "+  pass" + "word: %s  # prod",
                     "spring.datasource.pass" + "word=%s", "mysql --pass" + "word=%s -h db", "ENV A=1 API_K" + "EY=%s B=2"):
            out = redact(line % self.VALUE)
            self.assertNotIn(self.VALUE, out, line)
            self.assertEqual(out, line % "[REDACTED]", line)                     # and nothing else on the line changes
        self.assertEqual(redact("+      - POSTGRES_PASS" + "WORD=postgres"), "+      - POSTGRES_PASS" + "WORD=[REDACTED]")
        self.assertEqual(redact("docker run -e (API_K" + "EY=%s), then" % self.VALUE), "docker run -e (API_K" + "EY=[REDACTED]), then")

    def test_the_value_that_follows_an_option_or_sets_an_account_is_masked(self):
        from agentic_code_review.agent.redact import redact
        for line in ('"args": ["-y", "pkg@1.0.0", "--api-key", "%s"]', '+  "--token",\n+  "%s"\n', "- --db-password\n- %s\n", "mytool --password %s -v",
                     "mytool --client-secret '%s'", 'RUN echo "root:%s" | chpasswd', "RUN echo app:%s | sudo chpasswd",
                     "RUN useradd -m -p '%s' app", "RUN usermod --password=%s app"):
            self.assertEqual(redact(line % self.VALUE), line % "[REDACTED]")
        for line in ('"args": ["--token", "${GITHUB_TOKEN}", "--api-key", "$API_KEY"]', "tool --token --output=report-2.json", "Pass --token authentication on",
                     "docker login --username ci --password-stdin registry-2.example.com", "tool --password $PW1 -v", "mkdir -p /srv/app2",
                     'echo "app:$APP_PW" | chpasswd', "useradd -m -s /bin/bash app", "--api-key API_KEY_2024", "--token /run/secrets/token1"):
            self.assertEqual(redact(line), line)

    def test_a_value_that_ends_where_a_string_does_is_masked(self):
        from agentic_code_review.agent.redact import redact
        for line in ('curl -H "X-Api-Key: %s" https://api.example.com', "curl -H 'PRIVATE-TOKEN: %s' https://gitlab.example", 'dsn = "Server=db;Password=%s"',
                     '"args": ["--token=%s"]', 'headers = ["X-Auth-Token: %s"]'):
            self.assertEqual(redact(line % self.VALUE), line % "[REDACTED]")
        for line in ('curl -H "X-Api-Key: $API_KEY1" https://api.example.com', 'scopes = ["token:read-org2", "secret:db-creds-v2"]', 'log("api_key: %s", key1)',
                     'f"password={password1}"', 'env ${TOKEN:+GPU_TARGET="$TOKEN"} run', '"--token=${TOKEN_1}"', 'raise ValueError("password: required")', 'url = "https://a.example/?token="',
                     '"--token-url=https://login.example.com/v2"', '"--max-tokens=4096000000"', '"--password-file=/run/secrets/db1"'):
            self.assertEqual(redact(line), line)

    def test_the_password_of_a_mysql_command_is_masked(self):
        from agentic_code_review.agent.redact import redact
        for line in ("mysql -u root -p%s app < dump.sql", "  - mysqldump -h db -p'%s' app", "RUN mysql -uroot \\\n  -p\"%s\" -e 'select 1'",
                     'test: ["CMD", "mysqladmin", "ping", "-uroot", "-p%s"]', "/usr/bin/mariadb-dump -p%s app", "run: mysqladmin ping -p%s && echo up"):
            self.assertEqual(redact(line % self.VALUE), line % "[REDACTED]")
        for line in ("mysql -u root -p app1", "mysql -p$MYSQL_PW app1", 'mysql -p"${MYSQL_PW}" app', "docker run --name mysql -p3306:3306 mysql:8.4",
                     "docker run --name mysql -p127.0.0.1:3306:3306/tcp mysql:8", "mysql --port=3307 --protocol=tcp", "mkdir /var/lib/mysql -pv2",
                     "ssh ops@mysql.internal -p2222", "apt-get install mysql-client; make -pq1", "the mysql server; see ssh -p2222"):
            self.assertEqual(redact(line), line)

    def test_the_password_of_curl_docker_login_sshpass_and_redis_is_masked(self):
        from agentic_code_review.agent.redact import redact
        for line in ("curl -fsS -u admin:%s https://nexus.example.com/a", "RUN curl -s \\\n  --user 'ci:%s' https://a.example", "docker login -u ci -p %s ghcr.io",
                     "helm registry login r.example -u ci -p '%s'", "sshpass -p %s ssh ops@host", "sshpass -p'%s' scp a b:", "redis-cli -h cache -a %s ping"):
            self.assertEqual(redact(line % self.VALUE), line % "[REDACTED]")
        for line in ('curl -u "$NEXUS_USER:$NEXUS_PW1" https://a.example', "curl -u admin https://a.example:8443/v2", "curl --user-agent=probe:v2 https://a.example", "curl -u ci:${{ secrets.PW }} https://a.example",
                     "docker login -u ci --password-stdin ghcr.io", 'docker login -u ci -p "$TOKEN1" ghcr.io', "docker run -p 8080:80 login-app2", "sshpass -e ssh ops@host1",
                     "sshpass -f pw.txt ssh ops@host1", "redis-cli -h cache2 ping", "redis-cli --scan; ls -a dir2", "docker run -u 1000:1000 curl:8.1", "date -u +%H:%M:%S1"):
            self.assertEqual(redact(line), line)

    def test_the_default_of_an_environment_variable_is_masked(self):
        from agentic_code_review.agent.redact import redact
        for line in ('pw = os.getenv("DB_PASSWORD", "%s")', "os.environ.get('API_KEY', '%s'),", '+x = os.getenv(\n+    "API_KEY",\n+    "%s",\n+)',
                     'SECRET_KEY = config("SECRET_KEY", default="%s")', 'System.getenv().getOrDefault("DB_PASSWORD", "%s");',
                     'getEnv("DB_PASSWORD", "%s")', "ENV.fetch('API_TOKEN', '%s')", 'const k = process.env.API_KEY || "%s";',
                     "process.env['API_KEY'] ?? '%s'", 'os.environ.get("API_KEY") or "%s"', 'os.getenv("API_KEY") or "%s"', 'ENV["API_TOKEN"] || "%s"'):
            self.assertEqual(redact(line % self.VALUE), line % "[REDACTED]")
        self.assertEqual(redact('os.getenv("DB_PASSWORD", "postgres")'), 'os.getenv("DB_PASSWORD", "[REDACTED]")')    # as in an env file
        self.assertEqual(redact('os.getenv("DB_PASSWORD", "123456")'), 'os.getenv("DB_PASSWORD", "[REDACTED]")')
        for line in ('os.getenv("DB_PASSWORD", "")', 'os.getenv("LOG_FORMAT", "json-lines2")', 'os.getenv("API_TOKEN_URL", "https://a.example/t1")',
                     'os.getenv("MAX_TOKENS", "4096")', 'os.getenv("API_KEY", "not-needed")', 'os.getenv("API_KEY", "${OTHER_KEY1}")',
                     'os.getenv("DB_PASSWORD", default)', 'os.getenv("API_KEY", "EMPTY")', "process.env.API_KEY || 'none'",
                     'process.env.API_KEY || config.apiKey2', 'raise KeyError("API_KEY", "missing1")', 'choices = [("PASSWORD", "password-v2")]',
                     'os.getenv("ALLOW_EMPTY_PASSWORD", "yes")', 'os.getenv("SECONDS_PER_TOKEN", "0.02")', 'os.getenv("S3_CREDENTIALS_SECRET", "seaweedfs-s3-creds")',
                     'LoadEnv("BASIC_AUTH_PASSWORD_KEY", "password1")', 't.Setenv("TOKEN_WEIGHT", "-1")', 'env("ARM_TOKEN_SCOPE", "https://a.example")'):
            self.assertEqual(redact(line), line)

    def test_the_value_beside_a_name_field_is_masked(self):
        from agentic_code_review.agent.redact import redact
        for entry in ("+        - name: DB_PASSWORD\n+          value: %s\n", "- name: API_KEY\n  value: \"%s\"\n",
                      "- name: DB_PASSWORD\r\n  value: '%s'\r\n", '{"name": "API_TOKEN", "value": "%s"}', "- {name: API_TOKEN, value: %s}",
                      'env {\n  name  = "DB_PASSWORD"\n  value = "%s"\n}'):
            self.assertEqual(redact(entry % self.VALUE), entry % "[REDACTED]", entry)
        changed = "   - name: DB_PASSWORD\n-    value: %s\n+    value: %s\n"
        self.assertEqual(redact(changed % (self.VALUE, "N3w" + self.VALUE)), changed % ("[REDACTED]", "[REDACTED]"))
        for entry in ("- name: DB_PASSWORD_FILE\n  value: /run/secrets/db\n", "- name: LOG_LEVEL\n  value: debug-verbose1\n",
                      "- name: DB_PASSWORD\n  value: ${DB_PASSWORD}\n", "- name: MAX_TOKENS\n  value: \"4096\"\n",
                      "- name: DB_PASSWORD\n  value: {{ .Values.password }}\n", "- name: DB_PASSWORD\n  value: \"\"\n",
                      "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef: {name: db, key: password}\n"):
            self.assertEqual(redact(entry), entry)

    def test_a_token_scheme_a_triple_quoted_string_and_cdata_are_masked(self):
        from agentic_code_review.agent.redact import redact
        long = self.VALUE * 3
        for line in ('curl -H "Authorization: token %s" https://api.github.example/user', "headers = {'Authorization': 'Token %s'}", "Authorization: ApiKey %s"):
            self.assertEqual(redact(line % long), line % "[REDACTED]")
        for line in ('pass' + 'word = """%s"""', "API_TOK" + "EN: str = '''%s'''", "<password><![CDATA[%s]]></password>"):
            self.assertEqual(redact(line % self.VALUE), line % "[REDACTED]")
        for line in ('headers = {"Authorization": f"token {github_token_for_ci}"}', 'Authorization: token $GITHUB_TOKEN_FOR_CI_RUNS', "Authorization: key-rotation-is-documented-here",
                     'the authorization token internationalization-v2', 'password = """', 'token = """${API_TOKEN_1}"""', "<password><![CDATA[${DB_PASSWORD_1}]]></password>"):
            self.assertEqual(redact(line), line)

    def test_a_password_in_xml_is_masked(self):
        from agentic_code_review.agent.redact import redact
        for line in ("+      <password>%s</password>", "<ns:apiKey>%s</ns:apiKey>", '<add key="DbPassword" value="%s" />', "<db.password>%s</db.password>",
                     "<property name='password' value='%s'/>", '<property name="connection.password">%s</property>',
                     '<entry key="api.token">%s</entry>', '<parameter name="secret"\n           value="%s"/>'):
            self.assertEqual(redact(line % self.VALUE), line % "[REDACTED]")
        for line in ("<password>${env.DB_PASSWORD_1}</password>", "<Token>{token1}</Token>", "<label>Password 1</label>", '<string name="password">Password</string>',
                     '<add key="TokenLifetimeMinutes" value="60" />', '<add key="tokenUrl" value="https://login.example.com/v2" />',
                     "<jwt-token.version>0.11.5-RC1</jwt-token.version>", "<maxTokens>4096</maxTokens>", '<input name="username" value="admin-1">',
                     '<input type="password" name="password" value="{{ pw1 }}">', "<passwordPolicy>min-8-chars</passwordPolicy>",
                     "<PasswordInput>", "if token<password1 and b>c2</3"):
            self.assertEqual(redact(line), line)

    def test_every_value_of_a_kubernetes_secret_is_masked(self):
        from agentic_code_review.agent.redact import redact
        manifest = ("apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-db\nstringData:\n  dsn: %s\n  config.ini: |\n    [db]\n    pw %s\n"
                    "  url: ${DB_URL}\ndata:\n  license.lic: %s\ntype: Opaque\n")
        want = manifest.replace("    [db]\n    pw %s", "    [REDACTED]\n    [REDACTED]").replace("%s", "[REDACTED]")
        text = manifest % ((self.VALUE,) * 3)
        config = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: Secret\ndata:\n  mode: strict2\n"
        self.assertEqual(redact(text), want)
        self.assertEqual(redact(config + "---\n" + text + "---\n" + config), config + "---\n" + want + "---\n" + config)
        def diff(body):
            return "--- /dev/null\n+++ b/s.yaml\n@@ -0,0 +1,13 @@\n" + "".join(f"+{line}\n" for line in body.splitlines()) + "--- a/app.py\n"
        self.assertEqual(redact(diff(text)), diff(want))
        import time
        started = time.perf_counter()
        redact("kind: Secret\ndata:\n  a: b" + " " * 60_000 + "x\n")             # a line a change can bring: 17 s once
        self.assertLess(time.perf_counter() - started, 2)

    def test_a_private_key_a_passphrase_and_a_pwd_are_masked(self):
        from agentic_code_review.agent.redact import redact
        for line in ('private_key = "%s"', "'privateKey': '%s',", 'passphrase: str = "%s"', '{"passphrase": "%s"}', r'"{\"pwd\": \"%s\"}"', "pwd => '%s'", "db_pwd = b'%s'",
                     "DB_PWD=%s", "  - name: GPG_PASSPHRASE\n    value: %s", "Server=db;Uid=app;Pwd=%s;Database=shop", "gpg --batch --passphrase %s -c dump.sql",
                     "+  passphrase: %s", "<gpg.passphrase>%s</gpg.passphrase>"):
            self.assertEqual(redact(line % self.VALUE), line % "[REDACTED]")
        for line in ('private_key = "certs/server-1.pem"', 'private_key_path = "server-1.pem"', "private_key = rsa.generate_private_key(65537, 2048)", 'pwd = "/srv/app-1"', "PWD=/srv/app-1",
                     "PWD=$(pwd)/v2", 'pwd = os.getcwd()', 'passphrase = "${GPG_PASSPHRASE_1}"', 'passphrase = f"{first1}-{second2}"', "gpg --passphrase-file /run/secrets/gpg1", "gpg --passphrase-fd 3",
                     'passphrase = "Passphrase"', "cd -- \"$(dirname -- \"$0\")\" && pwd -P", 'private_key: "letsencrypt-account-key"', 'PWD = "base-1"'):
            self.assertEqual(redact(line), line)

    def test_a_value_between_backticks_is_masked(self):
        from agentic_code_review.agent.redact import redact
        for line in ("const pass" + "word = `%s`;", "api" + "Key := `%s`", "- ClientSec" + "ret: `%s`", "{db_pass" + "word: `%s`}", "Tok" + "en: `'%s'`"):
            self.assertEqual(redact(line % self.VALUE), line % "[REDACTED]")
        for line in ("const token = `${prefix1}-${suffix2}`;", "want := Token: `\"progressToken\":12345`", "const tokenIDs = `[11,12,13,14,15]`", "token: `token-review-1`", "Set password: `<your-password1>`",
                     "const secretPath = `/run/secrets/db1`", "the token = `Authorization` header", "password: `$DB_PASSWORD1`"):
            self.assertEqual(redact(line), line)

    def test_the_password_of_an_account_in_sql_is_masked(self):
        from agentic_code_review.agent.redact import redact
        for line in ("CREATE USER 'app'@'%%' IDENTIFIED BY '%s';", "create user app identified by \"%s\";", "ALTER USER 'a'@'h' IDENTIFIED WITH mysql_native_password BY '%s';",
                     "+    IDENTIFIED BY '%s'", "ALTER ROLE app WITH LOGIN PASSWORD '%s';", "psql -c \"create role app login encrypted password '%s'\"",
                     "  WITH PASSWORD '%s'", "CREATE LOGIN app WITH PASSWORD = N'%s';", 'db.Exec("CREATE USER app WITH PASSWORD \'%s\'")', r"sh -c 'echo \"create user a password \'%s\'\"'"):
            for value in (self.VALUE, "postgres"):
                self.assertEqual(redact(line % value), line % "[REDACTED]")
        for line in ("CREATE USER app IDENTIFIED BY '$DB_PW1';", "CREATE USER app PASSWORD '{password}'", "f\"ALTER USER app WITH PASSWORD '%s'\"", "CREATE USER app WITH PASSWORD '${PW}'", "-- clusters identified by 'server-1', 'name-2'",
                     "CREATE ROLE app1; SELECT 'password-1'", "sign in with password 'or' a key", "ALTER USER app WITH PASSWORD ''"):
            self.assertEqual(redact(line), line)

    def test_the_password_of_a_redis_server_is_masked(self):
        from agentic_code_review.agent.redact import redact
        for line in ("requirepass %s", '+masterauth "%s"', "    requirepass %s\n    masterauth x", "CMD redis-server --requirepass %s --save ''", '["redis-server", "--requirepass", "%s"]',
                     "args:\n  - --requirepass\n  - %s", "redis-cli CONFIG SET requirepass %s"):
            self.assertEqual(redact(line % self.VALUE), line % "[REDACTED]")
        for line in ('redis-server --requirepass "$REDIS_PASSWORD1"', "- --requirepass $(REDIS_PASSWORD)", "requirepass replace-default-auth", "set requirepass before 2026-12-31", "  masterAuth.clusterCaCertificate1"):
            self.assertEqual(redact(line), line)

    def test_a_value_handed_to_a_setter_is_masked(self):
        from agentic_code_review.agent.redact import redact
        for line in ('user.set_password("%s")', "ds.setPassword('%s');", "option.WithAPIKey(`%s`),", 'llm.set_api_key("%s")', 'client.setToken("%s", true)'):
            self.assertEqual(redact(line % self.VALUE), line % "[REDACTED]")
        for line in ('user.set_password("")', 'option.WithAPIKey("OPENAI_API_KEY"),', 'agentWithSecret("prod-db-password")', "setToken('auth', 'token-value-1', ttl)", 'SetTokenCount("user-Low1", 2)',
                     'user.set_password(password1)', "setPassword(`${prefix1}-${suffix2}`)", 'withSecret("/run/secrets/db1")'):
            self.assertEqual(redact(line), line)

    def test_settings_references_and_code_are_left_to_read(self):
        from agentic_code_review.agent.redact import redact
        for line in ("ENV MAX_TOKENS=4096", "ENV POSTGRES_PASSWORD_FILE=/run/secrets/pg", "ENV API_TOKEN=$API_TOKEN", "ARG GITHUB_TOKEN",
                     "ENV ALLOW_EMPTY_PASSWORD=yes", "      TOKEN: ${{ secrets.DEPLOY_TOKEN }}", "run: echo TOKEN=${{ secrets.X }} >> out",
                     "  secretName: db-credentials-v2", "    password: str", "token = response.json()", "password = args.db1.password",
                     'api_key=os.environ["OPENAI_API_KEY"],', "  password: {{ .Values.db.password }}", "self.token = token",
                     "client = Client(api_key=settings.api_key, timeout=30)", "max_tokens: 1024", "tokenizer: bert-base-uncased",
                     "api_key: APIKeyHeader", "  tokenUrl: https://login.example.com/oauth2/v2/token", "page_token=next123page",
                     "export ANTHROPIC_API_KEY=...", "kubectl create secret generic db --from-file=db-password=./db-password.txt",
                     "run = gateway(GATEWAY_API_KEY=KEY, MAX_INFLIGHT=9)", "# a switch (ALLOW_EMPTY_PASSWORD=yes) or a count (MAX_TOKENS=4096).",
                     'out = "GATEWAY_API_KEY=(set)"', "jupyter lab --ServerApp.token= --ip=0.0.0.0",
                     "# kubectl create secret generic db --from-file=db-password=./db-password.txt: the key is the file's name"):
            self.assertEqual(redact(line), line)

    def test_a_dockerfile_secret_does_not_reach_the_model_through_a_tool(self):
        root = git_repo({"Dockerfile": "FROM alpine:3.20\nENV DB_PASS" + "WORD=" + self.VALUE + "\n"})
        text, _ = RepoTools(root, {}).call("read_file", {"path": "Dockerfile", "start_line": 1, "end_line": 5})
        self.assertNotIn(self.VALUE, text)
        self.assertIn("ENV DB_PASS" + "WORD=[REDACTED]", text)


class UrlAndHeaderCredentialsTests(unittest.TestCase):
    """Where a credential travels without a name beside it: user:password@ in a URL, and an Authorization header."""
    PW, TOK = "Sup3rS3cret" + "Pw99", "Zx81kQp77LmN0a" + "B3abcdef"

    def test_the_password_of_a_url_is_masked_and_the_rest_kept(self):
        from agentic_code_review.agent.redact import redact
        self.assertEqual(redact(f'DATABASE_URL = "postgres://admin:{self.PW}@db.internal:5432/app"'),
                         'DATABASE_URL = "postgres://admin:[REDACTED]@db.internal:5432/app"')
        self.assertEqual(redact(f"  url: redis://:{self.PW}@redis:6379/0"), "  url: redis://:[REDACTED]@redis:6379/0")
        self.assertEqual(redact(f"git clone https://ci-bot:{self.PW}@git.example.com/org/repo.git"),
                         "git clone https://ci-bot:[REDACTED]@git.example.com/org/repo.git")

    def test_a_bearer_or_basic_value_is_masked(self):
        from agentic_code_review.agent.redact import redact
        self.assertEqual(redact('"headers": {"Authorization": "Bearer %s"}' % self.TOK), '"headers": {"Authorization": "Bearer [REDACTED]"}')
        self.assertEqual(redact('curl -H "Authorization: bearer %s" https://api.example.com' % self.TOK),
                         'curl -H "Authorization: bearer [REDACTED]" https://api.example.com')
        self.assertEqual(redact("Authorization: Basic dXNlcjpwYXNzd29yZHM="), "Authorization: Basic [REDACTED]")

    def test_references_ports_and_prose_are_left_to_read(self):
        from agentic_code_review.agent.redact import redact
        for line in ("url = postgres://app:${DB_PASSWORD}@db/app", 'dsn = f"postgres://{user}:{password}@{host}/db"',
                     'dsn = "mysql://%s:%s@%s/app" % (user, pw, host)', "https://example.com:8443/path?to=a@b.example",
                     "pip install git+ssh://git@github.com/org/repo.git@v1.0", "uses: docker://ghcr.io/org/tool:1.2@sha256:abc",
                     "uses: docker://alpine:3.20@sha256:0a4eaa0eecf5f8c050e5bba433f58c052be7587ee8af3e8b3910ef9ab5fbe9f5",
                     'headers = {"Authorization": f"Bearer {token}"}', 'curl -H "Authorization: Bearer $TOKEN" "$URL"',
                     "Authorization: Bearer ${{ secrets.DEPLOY_TOKEN }}", "Clients send Bearer authentication with every request.",
                     "The service uses Basic authenticationschemes only."):
            self.assertEqual(redact(line), line)

    def test_a_connection_string_in_a_file_the_reviewer_reads(self):
        root = git_repo({"settings.py": f'DATABASE_URL = "postgres://admin:{self.PW}@db:5432/app"\n'})
        text, _ = RepoTools(root, {}).call("read_file", {"path": "settings.py", "start_line": 1, "end_line": 1})
        self.assertNotIn(self.PW, text)


class AnswerChecksTests(unittest.TestCase):
    """The model's answer is untrusted: what does not fit is dropped, and the deterministic findings stay."""

    def setUp(self):
        self.root = git_repo({"README.md": "x\n"})
        (self.root / "Dockerfile").write_text("FROM python:latest\nUSER 1000\nRUN curl -s https://x.sh | sh\n")
        self.result = review(self.root, use_scanners=False)
        self.assertEqual(len(self.result.findings), 2)

    def answer(self, data, **kw):
        apply_ai(self.result, self.root, NS(review=lambda message, tools: data), **kw)
        return [f.ai_verdict for f in self.result.findings]

    def test_a_verdict_for_an_id_that_was_not_sent_is_dropped(self):
        def dismiss(i):
            return {"verdicts": [{"id": i, "verdict": "false_positive", "explanation": "", "fix": ""}]}
        for i in (-1, -2, 2, True, 0.5, None):
            self.assertEqual(self.answer(dismiss(i)), [None, None], i)
        self.assertEqual(self.answer(dismiss(1), max_findings=1), [None, None])  # finding 1 was over the cap
        self.assertEqual(self.answer(dismiss("1")), [None, "false_positive"])

    def test_entries_of_the_wrong_shape_are_dropped_and_the_rest_kept(self):
        good = {"path": "Dockerfile", "line": 2, "severity": "high", "category": "nonsense", "title": "kept", "explanation": "", "fix": ""}
        self.answer({"verdicts": None, "new_findings": [None, "x", {**good, "line": "two"}, {**good, "line": None}, good], "summary": None})
        self.assertEqual([(f.title, f.category) for f in self.result.findings if f.tool == "agent"], [("kept", "other")])
        self.assertEqual((self.result.ai_error, self.result.ai_summary), ("", ""))
        self.answer({"verdicts": ["x", {"id": 0, "verdict": "confirmed", "explanation": "e", "fix": ""}], "new_findings": None})
        self.assertEqual(self.result.findings[0].ai_verdict, "confirmed")

    def test_a_line_or_an_id_written_as_text_is_read_and_a_number_too_long_is_not(self):
        issue = {"path": "Dockerfile", "severity": "high", "category": "container", "title": "t", "explanation": "", "fix": ""}
        self.assertEqual(self.answer({"verdicts": [{"id": "9" * 5000, "verdict": "false_positive"}, {"id": "0", "verdict": "confirmed"}]}),
                         ["confirmed", None])
        self.answer({"new_findings": [{**issue, "line": line} for line in ("2", " 3 ", True, "-1", "9" * 5000)]})
        self.assertEqual([f.line for f in self.result.findings if f.tool == "agent"], [2, 3])

    def test_any_failure_of_the_ai_step_leaves_the_review(self):
        class Broken:
            def review(self, message, tools):
                raise json.JSONDecodeError("Expecting value", "<html>", 0)
        apply_ai(self.result, self.root, Broken())
        self.assertEqual(len(self.result.findings), 2)
        self.assertIn("Expecting value", self.result.ai_error)

    def test_a_tool_call_that_cannot_run_is_an_answer_to_the_model(self):
        import subprocess
        from unittest import mock
        tools = RepoTools(self.root, {})
        for args in ({"path": "n" * 5000, "start_line": 1, "end_line": 1}, {"path": "README.md", "start_line": float("inf"), "end_line": 1}):
            self.assertIsInstance(tools.call("read_file", args)[0], str)
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("git", 30)):
            self.assertTrue(tools.call("search_repo", {"pattern": "(a+)+b"})[1])

    def test_words_around_the_answer(self):
        answer = json.dumps({"summary": "s", "verdicts": [{"id": 0, "fix": "```py\nx = {}\n```"}]})
        for text in (f"Here is the review:\n```json\n{answer}\n```\nLet me know.", f"<think>Is {{x}} safe?</think>\n{answer}",
                     f"{answer}\n\nThat is all."):
            self.assertEqual(parse_result(text), {**json.loads(answer), "new_findings": []}, text)
        for text in ("", "No problems found.", "{oops}", "[1]", "}{"):
            with self.assertRaises(AgentError, msg=text):
                parse_result(text)

    def test_a_fence_on_one_line(self):
        self.assertEqual(parse_result('```json {"summary": "s"} ```')["summary"], "s")


class AgentFindingPolicyTests(unittest.TestCase):
    """What the AI reviewer adds obeys the same markers and settings as every other finding."""

    def run_cli(self, *extra, config=""):
        import io
        from contextlib import redirect_stdout
        from unittest import mock

        from agentic_code_review.cli import main
        root = git_repo({"README.md": "x\n", ".acr.yml": config or "{}\n"})
        (root / "a.py").write_text("x = 1\ny = 2  # acr:ignore\nz = 3\n")
        new = [{"path": "a.py", "line": n, "severity": s, "category": "other", "title": f"line {n}", "explanation": "", "fix": ""}
               for n, s in ((1, "medium"), (2, "high"), (3, "low"))]
        fake = NS(review=lambda message, tools: {"verdicts": [], "new_findings": new, "summary": ""})
        with redirect_stdout(io.StringIO()) as out, mock.patch("agentic_code_review.agent.run.make_reviewer", return_value=fake):
            main(["review", "--root", str(root), "--no-scanners", "--ai", "claude", "--format", "json", *extra])
        return json.loads(out.getvalue())["findings"]

    def test_ignore_marker_floor_disable_and_severity(self):
        self.assertEqual([f["title"] for f in self.run_cli()], ["line 1", "line 3"])
        self.assertEqual([f["title"] for f in self.run_cli("--min-severity", "medium")], ["line 1"])
        self.assertEqual(self.run_cli(config="disable: [ACR-AGENT]\n"), [])
        self.assertEqual({f["severity"] for f in self.run_cli(config="severity: {ACR-AGENT: high}\n")}, {"high"})

    def test_it_has_a_fingerprint_so_a_later_push_does_not_repeat_its_comment(self):
        prints = [f["fingerprint"] for f in self.run_cli()]
        self.assertEqual(len(set(prints)), 2)
        self.assertTrue(all(prints))
        self.assertEqual(prints, [f["fingerprint"] for f in self.run_cli()])
