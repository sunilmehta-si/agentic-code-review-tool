"""Pod Security baseline controls added in 0.12: sysctls, SELinux, HostProcess, probe hosts."""
import unittest

from agentic_code_review.rules.base import run_rules
from tests.helpers import ids

K8S = {"kubernetes"}


def pod(security_context: str = "", container: str = "") -> str:
    return ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n" + security_context +
            "  containers:\n    - name: app\n      image: nginx:1.29\n" + container)


class SysctlRule(unittest.TestCase):
    def test_a_sysctl_outside_the_safe_set_is_reported_on_its_line(self):
        src = pod("  securityContext:\n    sysctls:\n      - name: net.ipv4.tcp_syncookies\n        value: '1'\n"
                  "      - name: kernel.msgmax\n        value: '65536'\n")
        found = [f for f in run_rules("pod.yaml", src, K8S) if f.rule_id == "ACR-K8S-022"]
        self.assertEqual([(f.line, f.detail) for f in found], [(10, "Pod 'web' sets kernel.msgmax.")])

    def test_safe_sysctls_in_either_spelling_and_pods_without_any_are_quiet(self):
        safe = pod("  securityContext:\n    sysctls:\n      - name: net.ipv4.tcp_keepalive_time\n        value: '600'\n"
                   "      - name: kernel/shm_rmid_forced\n        value: '1'\n"
                   "      - name: net.ipv4.tcp_notsent_lowat\n        value: '16384'\n")
        self.assertNotIn("ACR-K8S-022", ids("pod.yaml", safe, K8S))
        self.assertNotIn("ACR-K8S-022", ids("pod.yaml", pod(), K8S))

    def test_deployments_and_malformed_lists_are_read_without_crashing(self):
        dep = ("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n"
               "      securityContext:\n        sysctls:\n          - name: vm.max_map_count\n            value: '262144'\n"
               "      containers:\n        - name: app\n          image: x:1\n")
        self.assertIn("ACR-K8S-022", ids("dep.yaml", dep, K8S))
        self.assertNotIn("ACR-K8S-022", ids("pod.yaml", pod("  securityContext:\n    sysctls: oops\n"), K8S))
        self.assertNotIn("ACR-K8S-022", ids("testdata/pod.yaml", dep, K8S))


class SelinuxRule(unittest.TestCase):
    def test_an_unconfined_type_or_a_custom_user_or_role_is_reported(self):
        spc = pod("  securityContext:\n    seLinuxOptions:\n      type: spc_t\n")
        found = [f for f in run_rules("pod.yaml", spc, K8S) if f.rule_id == "ACR-K8S-023"]
        self.assertEqual([(f.line, f.detail) for f in found], [(8, "Pod 'web' sets SELinux type spc_t for the pod.")])
        user = pod(container="      securityContext:\n        seLinuxOptions:\n          user: system_u\n"
                             "          role: system_r\n")
        found = [f for f in run_rules("pod.yaml", user, K8S) if f.rule_id == "ACR-K8S-023"]
        self.assertEqual([(f.line, f.detail) for f in found],
                         [(11, "Pod 'web' sets SELinux user system_u, role system_r for container 'app'.")])

    def test_the_container_types_and_a_level_alone_are_allowed(self):
        for t in ("container_t", "container_init_t", "container_kvm_t", "container_engine_t", '""'):
            src = pod(f"  securityContext:\n    seLinuxOptions:\n      type: {t}\n      level: s0:c123,c456\n")
            self.assertNotIn("ACR-K8S-023", ids("pod.yaml", src, K8S), t)
