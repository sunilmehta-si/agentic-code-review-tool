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


class HostProcessRule(unittest.TestCase):
    def test_host_process_true_is_critical_wherever_it_is_set(self):
        src = pod("  securityContext:\n    windowsOptions:\n      hostProcess: true\n      runAsUserName: "
                  "'NT AUTHORITY\\\\SYSTEM'\n  hostNetwork: true\n")
        found = [f for f in run_rules("pod.yaml", src, K8S) if f.rule_id == "ACR-K8S-024"]
        self.assertEqual([(f.line, f.severity.name) for f in found], [(8, "CRITICAL")])
        self.assertIn("ACR-K8S-024", ids("templates/ds.yaml", "      windowsOptions:\n        hostProcess: true\n",
                                         {"helm-template"}))

    def test_false_or_absent_is_quiet(self):
        self.assertNotIn("ACR-K8S-024", ids("pod.yaml", pod("  securityContext:\n    windowsOptions:\n"
                                                            "      hostProcess: false\n"), K8S))


class ProbeHostRule(unittest.TestCase):
    def test_a_probe_or_hook_with_a_host_is_reported_at_that_host(self):
        src = pod(container="      livenessProbe:\n        httpGet:\n          host: 169.254.169.254\n"
                            "          path: /latest/meta-data/\n          port: 80\n"
                            "      lifecycle:\n        preStop:\n          tcpSocket:\n            host: db.internal\n"
                            "            port: 5432\n")
        found = [f for f in run_rules("pod.yaml", src, K8S) if f.rule_id == "ACR-K8S-025"]
        self.assertEqual([(f.line, f.detail) for f in found], [
            (11, "Container 'app' livenessProbe httpGet targets 169.254.169.254."),
            (17, "Container 'app' lifecycle.preStop tcpSocket targets db.internal."),
        ])

    def test_probes_on_the_pod_ip_and_exec_probes_are_quiet(self):
        src = pod(container="      readinessProbe:\n        httpGet:\n          path: /healthz\n          port: 8080\n"
                            "          httpHeaders:\n            - name: Host\n              value: example.com\n"
                            "      startupProbe:\n        exec:\n          command: [cat, /tmp/ready]\n"
                            "      livenessProbe:\n        tcpSocket:\n          port: 8080\n          host: ''\n")
        self.assertNotIn("ACR-K8S-025", ids("pod.yaml", src, K8S))


class CapabilityRule(unittest.TestCase):
    def found(self, src):
        return [(f.line, f.severity.name, f.detail) for f in run_rules("p.yaml", src, K8S) if f.rule_id == "ACR-K8S-004"]

    def test_escape_capabilities_are_high_and_other_non_baseline_ones_medium(self):
        self.assertEqual(self.found('capabilities:\n  add: ["SYS_ADMIN", "CHOWN"]\n'),
                         [(2, "HIGH", "Adds SYS_ADMIN, outside the Pod Security baseline set.")])
        self.assertEqual(self.found("capabilities:\n  add:\n    - SYS_TIME\n    - NET_BIND_SERVICE\n    - CAP_BPF\n"),
                         [(3, "MEDIUM", "Adds SYS_TIME, outside the Pod Security baseline set."),
                          (5, "HIGH", "Adds BPF, outside the Pod Security baseline set.")])

    def test_the_rdma_pair_is_low_and_says_why(self):
        self.assertEqual(self.found("capabilities:\n  add: [IPC_LOCK, SYS_RAWIO]\n"),
                         [(2, "LOW", "Adds IPC_LOCK, SYS_RAWIO, outside the Pod Security baseline set; expected only for "
                                     "RDMA (InfiniBand, GPUDirect).")])

    def test_an_anchored_list_and_one_that_opens_on_the_next_line(self):
        for src, line in (("capabilities:\n  add: &caps [SYS_ADMIN, CHOWN]\n", 2), ("capabilities:\n  add: &caps\n  - SYS_ADMIN\n", 3),
                          ("capabilities:\n  add:\n    [CHOWN,\n     SYS_ADMIN]\n", 4), ("capabilities:\n  add:\n  - &admin SYS_ADMIN\n", 3)):
            self.assertEqual(self.found(src), [(line, "HIGH", "Adds SYS_ADMIN, outside the Pod Security baseline set.")], src)
        self.assertEqual(self.found("capabilities:\n  add: &caps [CHOWN]\n  drop: &no\n  - SYS_ADMIN\n"), [])

    def test_baseline_capabilities_drops_and_comments_are_quiet(self):
        src = ("capabilities:\n  drop: [ALL]\n  add:\n    # SYS_ADMIN was needed before 2.0\n    - NET_BIND_SERVICE\n"
               "    - SETUID  # SYS_PTRACE is not\nports:\n  - containerPort: 80\n")
        self.assertEqual(self.found(src), [])


class BaselineCoverage(unittest.TestCase):
    """The README's claim: one rule per Pod Security baseline control, and each fires on that control's violation."""
    VIOLATIONS = {
        "HostProcess": pod("  securityContext:\n    windowsOptions:\n      hostProcess: true\n"),
        "Host namespaces": pod("  hostPID: true\n"),
        "Privileged containers": pod(container="      securityContext:\n        privileged: true\n"),
        "Capabilities": pod(container="      securityContext:\n        capabilities:\n          add: [SYS_TIME]\n"),
        "HostPath volumes": pod(container="  volumes:\n    - name: root\n      hostPath:\n        path: /\n"),
        "Host ports": pod(container="      ports:\n        - containerPort: 80\n          hostPort: 80\n"),
        "Host probes and lifecycle hooks": pod(container="      livenessProbe:\n        tcpSocket:\n"
                                                         "          host: 10.0.0.1\n          port: 22\n"),
        "AppArmor": pod("  securityContext:\n    appArmorProfile:\n      type: Unconfined\n"),
        "SELinux": pod("  securityContext:\n    seLinuxOptions:\n      type: spc_t\n"),
        "/proc mount type": pod(container="      securityContext:\n        procMount: Unmasked\n"),
        "Seccomp": pod("  securityContext:\n    seccompProfile:\n      type: Unconfined\n"),
        "Sysctls": pod("  securityContext:\n    sysctls:\n      - name: kernel.sem\n        value: '1'\n"),
    }

    def test_the_readme_table_names_every_control_and_its_rule_fires(self):
        from pathlib import Path
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
        table = readme.split("| Baseline control | Rule |", 1)[1].split("\n\n", 1)[0]
        rows = dict(line.strip("|").split(" | ") for line in table.strip().splitlines()[1:])
        rows = {k.strip(): v.strip() for k, v in rows.items()}
        self.assertEqual(set(rows), set(self.VIOLATIONS))
        for control, manifest in self.VIOLATIONS.items():
            self.assertIn(rows[control], ids("pod.yaml", manifest, K8S), control)


class InitContainerNonRootTests(unittest.TestCase):
    def test_an_init_container_that_may_run_as_root_is_reported(self):
        pod = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  initContainers:\n  - name: setup\n"
               "    image: busybox:1.37\n  containers:\n  - name: app\n    image: app:1\n"
               "    securityContext:\n      runAsNonRoot: true\n")
        found = [f for f in run_rules("pod.yaml", pod, K8S) if f.rule_id == "ACR-K8S-009"]
        self.assertEqual([(f.line, f.detail) for f in found], [(7, "Container 'setup' may run as root.")])
        pod_level = pod.replace("spec:\n  initContainers", "spec:\n  securityContext:\n    runAsNonRoot: true\n  initContainers")
        self.assertNotIn("ACR-K8S-009", ids("pod.yaml", pod_level, {"kubernetes"}))


class ValidSpellingsOfAField(unittest.TestCase):
    """Flow style, quoted keys and True are the same YAML to the API server as the usual block style."""

    def test_flow_style_quoted_keys_and_capitalised_booleans(self):
        for sc, rule in (("{capabilities: {drop: [ALL], add: [SYS_ADMIN]}}", "ACR-K8S-004"),
                         ('{"capabilities": {"add": ["NET_ADMIN"]}}', "ACR-K8S-004"),
                         ("{runAsUser: 0}", "ACR-K8S-006"), ("{privileged: false, runAsNonRoot: False}", "ACR-K8S-006"),
                         ("{seccompProfile: {type: Unconfined}}", "ACR-K8S-012"), ('{"procMount": "Unmasked"}', "ACR-K8S-014"),
                         ("{windowsOptions: {hostProcess: true}}", "ACR-K8S-024"), ('{"privileged": true}', "ACR-K8S-001"),
                         ("\n        allowPrivilegeEscalation: True", "ACR-K8S-001")):
            self.assertIn(rule, ids("pod.yaml", pod(container=f"      securityContext: {sc}\n"), K8S), sc)
        self.assertIn("ACR-K8S-002", ids("pod.yaml", pod("  hostNetwork: True\n"), K8S))
        ns = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: n\n  labels:\n    \"pod-security.kubernetes.io/enforce\": privileged\n"
        self.assertIn("ACR-K8S-016", ids("ns.yaml", ns, K8S))
        ing = ("apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  annotations:\n"
               "    \"nginx.ingress.kubernetes.io/server-snippet\": |\n      x\n")
        self.assertIn("ACR-K8S-015", ids("ing.yaml", ing, K8S))

    def test_a_capability_list_closed_on_a_later_line(self):
        src = pod(container="      securityContext:\n        capabilities:\n          add: [\n            NET_BIND_SERVICE,\n"
                            "            SYS_ADMIN,\n          ]\n          drop: [ALL]\n")
        self.assertEqual([(f.line, f.detail) for f in run_rules("pod.yaml", src, K8S) if f.rule_id == "ACR-K8S-004"],
                         [(13, "Adds SYS_ADMIN, outside the Pod Security baseline set.")])

    def test_the_safe_values_in_the_same_spellings_are_quiet(self):
        src = pod(container='      securityContext: {"privileged": false, runAsUser: 1000, runAsNonRoot: True, '
                            'capabilities: {add: [], drop: [ALL]}, seccompProfile: {type: RuntimeDefault}}\n')
        self.assertEqual([i for i in ids("pod.yaml", src, K8S) if i not in ("ACR-K8S-007", "ACR-K8S-021")], [])
