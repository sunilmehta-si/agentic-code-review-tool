"""Kubernetes rules added in 0.12 outside Pod Security: RBAC subjects, Services, service account tokens."""
import unittest

from agentic_code_review.rules.base import run_rules
from tests.helpers import ids

K8S = {"kubernetes"}


def binding(subject_kind: str, subject: str, role: str = "view", kind: str = "ClusterRoleBinding") -> str:
    return (f"apiVersion: rbac.authorization.k8s.io/v1\nkind: {kind}\nmetadata:\n  name: open\nroleRef:\n"
            f"  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: {role}\nsubjects:\n"
            f"  - kind: ServiceAccount\n    name: app\n    namespace: default\n"
            f"  - apiGroup: rbac.authorization.k8s.io\n    kind: {subject_kind}\n    name: {subject}\n")


class PublicBindingRule(unittest.TestCase):
    def found(self, src):
        return [(f.line, f.severity.name, f.detail) for f in run_rules("rb.yaml", src, K8S) if f.rule_id == "ACR-K8S-026"]

    def test_anonymous_and_unauthenticated_are_critical_authenticated_high(self):
        self.assertEqual(self.found(binding("Group", "system:unauthenticated")),
                         [(15, "CRITICAL", "ClusterRoleBinding 'open' grants ClusterRole 'view' to system:unauthenticated.")])
        self.assertEqual(self.found(binding("User", "system:anonymous", kind="RoleBinding"))[0][1], "CRITICAL")
        self.assertEqual(self.found(binding("Group", "'system:authenticated'", role="edit"))[0][:2], (15, "HIGH"))

    def test_discovery_roles_and_ordinary_subjects_are_quiet(self):
        for role in ("system:discovery", "system:basic-user", "system:public-info-viewer"):
            self.assertEqual(self.found(binding("Group", "system:authenticated", role=role)), [], role)
        self.assertEqual(self.found(binding("Group", "system:serviceaccounts:ci")), [])
        self.assertEqual(self.found(binding("User", "system:anonymous").replace("subjects:\n", "subjects: oops\n#")), [])
