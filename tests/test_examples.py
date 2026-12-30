"""End-to-end: the deliberately insecure demo must trigger every rule family."""
import unittest
from pathlib import Path

from agentic_code_review.engine import review

DEMO = Path(__file__).resolve().parents[1] / "examples" / "insecure-app"


class DemoTests(unittest.TestCase):
    def test_every_category_is_caught(self):
        result = review(DEMO, full=True, use_scanners=False)
        categories = {f.category for f in result.findings}
        for cat in ("secrets", "app-security", "ai-security", "kubernetes", "container", "ci-cd", "iac", "dependency"):
            self.assertIn(cat, categories)
        rules = {f.rule_id for f in result.findings}
        for rid in ("ACR-AI-001", "ACR-AI-002", "ACR-AI-004", "ACR-AI-005", "ACR-MCP-001", "ACR-MCP-002",
                    "ACR-SKILL-001", "ACR-SKILL-002", "ACR-SKILL-003", "ACR-GHA-001", "ACR-K8S-008", "ACR-TF-001",
                    # 0.3.0 rules
                    "ACR-AI-010", "ACR-AI-011", "ACR-MCP-004", "ACR-GHA-008", "ACR-GHA-009", "ACR-DOCKER-008",
                    "ACR-K8S-012", "ACR-TF-008", "ACR-APP-010", "ACR-APP-011",
                    # 0.4.0 rules
                    "ACR-K8S-013", "ACR-K8S-014", "ACR-K8S-015", "ACR-K8S-016", "ACR-K8S-017", "ACR-GHA-010",
                    "ACR-GHA-011", "ACR-DOCKER-009", "ACR-TF-009", "ACR-TF-010", "ACR-TF-011", "ACR-TF-012",
                    "ACR-AI-012", "ACR-AI-013", "ACR-SKILL-004", "ACR-APP-012", "ACR-APP-013", "ACR-APP-014",
                    "ACR-APP-015",
                    # 0.5.0 rules
                    "ACR-COMPOSE-001", "ACR-COMPOSE-002", "ACR-COMPOSE-003", "ACR-COMPOSE-004", "ACR-GHA-012",
                    "ACR-GHA-013", "ACR-TF-013", "ACR-TF-014", "ACR-K8S-018", "ACR-K8S-019", "ACR-AI-014", "ACR-AI-015",
                    "ACR-APP-016", "ACR-APP-017", "ACR-APP-018", "ACR-DOCKER-010",
                    # 0.7.0 rules
                    "ACR-DEP-001", "ACR-DEP-002", "ACR-DEP-003", "ACR-APP-019", "ACR-APP-020", "ACR-APP-021",
                    "ACR-GHA-017", "ACR-K8S-020",
                    "ACR-APP-022", "ACR-APP-023", "ACR-DEP-005",
                    "ACR-APP-024", "ACR-APP-025", "ACR-APP-026", "ACR-GHA-018", "ACR-K8S-021", "ACR-DOCKER-012",
                    # 0.12.0 rules
                    "ACR-K8S-022", "ACR-K8S-023", "ACR-K8S-025", "ACR-K8S-026", "ACR-K8S-027", "ACR-K8S-028",
                    "ACR-COMPOSE-005", "ACR-COMPOSE-006", "ACR-GHA-019", "ACR-GHA-020", "ACR-GHA-021", "ACR-GHA-022",
                    "ACR-DOCKER-013", "ACR-APP-027", "ACR-TF-015", "ACR-AI-018", "ACR-DEP-007",
                    "ACR-K8S-024", "ACR-K8S-029", "ACR-AI-019", "ACR-AI-020", "ACR-DEP-008", "ACR-TF-016"):
            self.assertIn(rid, rules)

    def test_the_readme_quotes_what_the_demo_reports(self):
        # The README said 88 findings across 17 files long after new rules and new demo files had made it 146 across 26.
        import re
        readme = (DEMO.parents[1] / "README.md").read_text(encoding="utf-8")
        quoted = re.search(r"reports \*\*(\d+) findings across (\d+) files\*\* "
                           r"\((\d+) critical, (\d+) high, (\d+) medium, (\d+) low\)", readme)
        self.assertIsNotNone(quoted, "the README no longer states the demo's totals")
        found = review(DEMO, full=True, use_scanners=False).findings
        by_severity = [sum(1 for f in found if f.severity.label() == label) for label in ("critical", "high", "medium", "low")]
        self.assertEqual([int(n) for n in quoted.groups()], [len(found), len({f.path for f in found}), *by_severity])
        # and each row of the sample table below it is a finding the run still reports
        rows = re.findall(r"^\| \S+ \| \w+ \| `([^`:]+):(\d+)` \| [^|]+ \| `(ACR-[A-Z0-9]+-\d+)` \|$", readme, re.M)
        self.assertGreaterEqual(len(rows), 10)
        reported = {(f.path, f.line, f.rule_id) for f in found}
        for path, line, rule_id in rows:
            self.assertIn((path, int(line), rule_id), reported)

    def test_clean_pod_only_trips_the_rule_it_demonstrates(self):
        result = review(DEMO, full=True, use_scanners=False)
        self.assertEqual({f.rule_id for f in result.findings if f.path == "k8s/sandbox.yaml"}, {"ACR-K8S-012"})

    def test_agent_instruction_file_is_checked(self):
        result = review(DEMO, full=True, use_scanners=False)
        self.assertIn("ACR-SKILL-003", {f.rule_id for f in result.findings if f.path == "AGENTS.md"})

    def test_runtime_socket_mount_is_critical_in_the_demo(self):
        result = review(DEMO, full=True, use_scanners=False)
        sock = [f for f in result.findings if f.rule_id == "ACR-K8S-003" and f.path == "k8s/trainer.yaml"]
        self.assertEqual([f.severity.label() for f in sock], ["critical"])


class CiTemplateTests(unittest.TestCase):
    def test_gitlab_template_uses_valid_acr_flags(self):
        import os
        import subprocess

        import yaml

        from agentic_code_review.cli import _parser
        job = yaml.safe_load((DEMO.parents[1] / "templates" / "gitlab-ci.yml").read_text())["acr-review"]
        commands = [c for c in job["script"] if c.strip().startswith("acr ")]
        self.assertTrue(commands)
        env = {**os.environ, **job["variables"], "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main"}
        for cmd in commands:  # expanded by a shell, as GitLab would
            words = subprocess.run(["sh", "-uc", f"printf '%s\\n' {cmd}"], env=env, capture_output=True, text=True, check=True).stdout
            args = _parser().parse_args(words.splitlines()[1:])
            self.assertEqual((args.command, args.format), ("review", "gitlab"))
        self.assertEqual(job["artifacts"]["reports"]["codequality"], "gl-code-quality-report.json")
