import unittest

from agentic_code_review.rules.base import run_rules
from tests.helpers import ids

C = {"compose"}


def service(body: str) -> str:
    return "services:\n  app:\n    image: nginx:1.29\n" + body


class ComposeCapabilities(unittest.TestCase):
    def found(self, src):
        return [(f.line, f.severity.name, f.detail) for f in run_rules("compose.yaml", src, C)
                if f.rule_id == "ACR-COMPOSE-005"]

    def test_escape_capabilities_are_high_in_either_list_form(self):
        self.assertEqual(self.found(service("    cap_add: [SYS_ADMIN, CHOWN]\n")), [(4, "HIGH", "Adds SYS_ADMIN.")])
        self.assertEqual(self.found(service("    cap_add:\n      - CAP_SYS_PTRACE\n      - SYS_TIME\n      - IPC_LOCK\n")),
                         [(5, "HIGH", "Adds SYS_PTRACE."), (6, "MEDIUM", "Adds SYS_TIME."), (7, "LOW", "Adds IPC_LOCK.")])

    def test_drops_defaults_and_comments_are_quiet(self):
        src = service("    cap_drop:\n      - ALL\n    cap_add:\n      # NET_ADMIN once\n      - NET_BIND_SERVICE\n"
                      "    ports:\n      - 8080:80\n")
        self.assertEqual(self.found(src), [])


class ComposeUnconfined(unittest.TestCase):
    def test_each_unconfined_option_is_reported(self):
        for opt in ("seccomp:unconfined", "seccomp=unconfined", "apparmor:unconfined", "'apparmor=unconfined'",
                    "label:disable", "systempaths=unconfined"):
            self.assertIn("ACR-COMPOSE-006", ids("compose.yaml", service(f"    security_opt:\n      - {opt}\n"), C), opt)
        self.assertIn("ACR-COMPOSE-006", ids("compose.yaml", service('    security_opt: ["seccomp:unconfined"]\n'), C))

    def test_profiles_and_no_new_privileges_are_quiet(self):
        src = service("    security_opt:\n      - no-new-privileges:true\n      - seccomp=./seccomp.json\n"
                      "      - apparmor=docker-default\n      - label=type:container_t\n")
        self.assertNotIn("ACR-COMPOSE-006", ids("compose.yaml", src, C))
