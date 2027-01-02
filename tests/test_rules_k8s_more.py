"""Kubernetes rules added in 0.12 outside Pod Security: RBAC subjects, Services, service account tokens."""
import time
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


SERVICE = "apiVersion: v1\nkind: Service\nmetadata:\n  name: web\nspec:\n  selector:\n    app: web\n  ports:\n    - port: 80\n"


class ExternalIpsRule(unittest.TestCase):
    def test_a_service_with_external_ips_is_reported_at_the_field(self):
        src = SERVICE + "  externalIPs:\n    - 10.0.0.1\n    - 8.8.8.8\n    - 1.1.1.1\n    - 9.9.9.9\n"
        found = [(f.line, f.detail) for f in run_rules("svc.yaml", src, K8S) if f.rule_id == "ACR-K8S-027"]
        self.assertEqual(found, [(10, "Service 'web' claims 10.0.0.1, 8.8.8.8, 1.1.1.1 and more.")])

    def test_empty_or_absent_external_ips_and_load_balancers_are_quiet(self):
        self.assertNotIn("ACR-K8S-027", ids("svc.yaml", SERVICE, K8S))
        self.assertNotIn("ACR-K8S-027", ids("svc.yaml", SERVICE + "  externalIPs: []\n", K8S))
        self.assertNotIn("ACR-K8S-027", ids("svc.yaml", SERVICE + "  type: LoadBalancer\n  loadBalancerIP: 1.2.3.4\n", K8S))


class LegacyTokenRule(unittest.TestCase):
    def test_a_service_account_token_secret_is_reported(self):
        src = ("apiVersion: v1\nkind: Secret\nmetadata:\n  name: ci-token\n  annotations:\n"
               "    kubernetes.io/service-account.name: ci\ntype: kubernetes.io/service-account-token\n")
        found = [(f.line, f.detail) for f in run_rules("s.yaml", src, K8S) if f.rule_id == "ACR-K8S-028"]
        self.assertEqual(found, [(7, "Secret 'ci-token' asks for a non-expiring token for service account 'ci'.")])
        self.assertNotIn("ACR-K8S-011", ids("s.yaml", src, K8S))      # no data: not a committed value

    def test_other_secret_types_are_quiet(self):
        for t in ("Opaque", "kubernetes.io/tls", "kubernetes.io/dockerconfigjson"):
            src = f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: x\ntype: {t}\n"
            self.assertNotIn("ACR-K8S-028", ids("s.yaml", src, K8S), t)


class ComponentOpenAccess(unittest.TestCase):
    def test_kubelet_configuration_and_flags(self):
        src = ("apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nauthentication:\n  anonymous:\n"
               "    enabled: true\n  webhook:\n    enabled: true\nauthorization:\n  mode: AlwaysAllow\n")
        found = [(f.line, f.detail) for f in run_rules("kubelet.yaml", src, K8S) if f.rule_id == "ACR-K8S-029"]
        self.assertEqual(found, [(5, "KubeletConfiguration enables anonymous requests."),
                                 (9, "KubeletConfiguration authorises every request (AlwaysAllow).")])
        for line in ("kubelet --anonymous-auth=true --kubeconfig /etc/kubernetes/kubelet.conf\n",
                     "kube-apiserver --authorization-mode=Node,AlwaysAllow \\\n"):
            self.assertIn("ACR-K8S-029", ids("start.sh", line, {"shell"}), line)
        kubeadm = ("apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\napiServer:\n  extraArgs:\n"
                   "    - name: authorization-mode\n      value: Node,AlwaysAllow\n"
                   "    - name: anonymous-auth\n      value: \"false\"\n")
        self.assertEqual([f.line for f in run_rules("kubeadm.yaml", kubeadm, K8S) if f.rule_id == "ACR-K8S-029"], [6])
        self.assertIn("ACR-K8S-029", ids("kubeadm.yaml", "kubeletExtraArgs:\n  anonymous-auth: \"true\"\n", K8S))

    def test_secure_settings_and_comments_are_quiet(self):
        src = ("apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nauthentication:\n  anonymous:\n"
               "    enabled: false\nauthorization:\n  mode: Webhook\n")
        self.assertNotIn("ACR-K8S-029", ids("kubelet.yaml", src, K8S))
        self.assertNotIn("ACR-K8S-029", ids("start.sh", "kubelet --anonymous-auth=false --authorization-mode=Webhook\n"
                                                        "# --authorization-mode=AlwaysAllow is for tests only\n", {"shell"}))


class GpuLineTests(unittest.TestCase):
    def test_the_finding_is_on_the_container_that_lacks_the_limit(self):
        from agentic_code_review.rules.base import run_rules
        pod = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: ok\n    image: a:1\n"
               "    resources:\n      limits:\n        nvidia.com/gpu: 1\n  - name: bad\n    image: b:1\n"
               "    resources:\n      requests:\n        nvidia.com/gpu: 1\n")
        found = [f for f in run_rules("pod.yaml", pod, {"kubernetes"}) if f.rule_id == "ACR-K8S-008"]
        self.assertEqual([f.line for f in found], [16])
        # so an acr:ignore on that line is what silences it
        ignored = pod.replace("requests:\n        nvidia.com/gpu: 1", "requests:\n        nvidia.com/gpu: 1  # acr:ignore[ACR-K8S-008]")
        self.assertEqual([f for f in run_rules("pod.yaml", ignored, {"kubernetes"}) if f.rule_id == "ACR-K8S-008"], [])


class FlowStyleTests(unittest.TestCase):
    def test_privileged_and_host_namespaces_in_flow_style(self):
        head = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n"
        for body, rule in (("      securityContext: {privileged: true}\n", "ACR-K8S-001"),
                           ("      securityContext: {runAsUser: 1000, allowPrivilegeEscalation: true}\n", "ACR-K8S-001"),
                           ("spec: {hostNetwork: true}\n", "ACR-K8S-002")):
            with self.subTest(body=body):
                self.assertIn(rule, ids("p.yaml", head + body, {"kubernetes"}))
        self.assertNotIn("ACR-K8S-001", ids("p.yaml", head + "      securityContext: {privileged: false}\n", {"kubernetes"}))
        self.assertNotIn("ACR-K8S-002", ids("p.yaml", head + "  labels: {notHostNetwork: true}\n", {"kubernetes"}))


class MalformedManifestTests(unittest.TestCase):
    """A field of the wrong type is the author's mistake to see from the API server, not a crash of the rule."""

    WORKLOAD = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "annotations": {}}, "spec": {
        "securityContext": {"sysctls": [{"name": "kernel.sem"}], "seLinuxOptions": {"type": "spc_t"}},
        "containers": [{"name": "a", "resources": {"requests": {"nvidia.com/gpu": 1}, "limits": {"memory": "1Gi"}},
                        "securityContext": {"capabilities": {"drop": ["ALL"]}},
                        "livenessProbe": {"httpGet": {"host": "x"}}, "lifecycle": {"preStop": {"tcpSocket": {"host": "x"}}}}]}}
    OTHERS = (
        {"kind": "CronJob", "spec": {"jobTemplate": {"spec": {"template": {"spec": {"containers": []}}}}}},
        {"kind": "ClusterRole", "metadata": {"name": "r"}, "rules": [{"verbs": ["*"], "resources": ["secrets"]}]},
        {"kind": "RoleBinding", "roleRef": {"kind": "Role", "name": "cluster-admin"},
         "subjects": [{"kind": "Group", "name": "system:authenticated"}]},
        {"kind": "Service", "spec": {"type": "NodePort", "ports": [{"port": 6379}], "externalIPs": ["1.2.3.4"]}},
        {"kind": "Secret", "type": "kubernetes.io/service-account-token", "metadata": {"annotations": {"a": "b"}},
         "data": {"p": "aHVudGVyMg=="}, "stringData": {"q": "hunter2!"}},
        {"kind": "ConfigMap", "data": {"password": "hunter2hunter2"}},
        {"kind": "NetworkPolicy", "spec": {"ingress": [{}]}},
        {"kind": "KubeletConfiguration", "authentication": {"anonymous": {"enabled": True}}, "authorization": {"mode": "x"}},
    )

    def variants(self, node):
        """The document with each value in turn replaced by one of another type."""
        for junk in ("oops", 5, True, None, ["oops"], [["x"]], {"x": {"y": "z"}}):
            yield junk
        for key in node if isinstance(node, dict) else range(len(node)) if isinstance(node, list) else ():
            for v in self.variants(node[key]):
                copy = dict(node) if isinstance(node, dict) else list(node)
                copy[key] = v
                yield copy

    def test_no_rule_fails_whatever_type_a_field_has(self):
        import yaml
        failed = {}
        for doc in (self.WORKLOAD, *self.OTHERS):
            for v in self.variants({"apiVersion": "v1", **doc}):
                src = yaml.safe_dump(v)
                for f in run_rules("x.yaml", src, K8S):
                    if f.rule_id == "ACR-INTERNAL":
                        failed.setdefault(f.title, src)
        self.assertEqual(failed, {})

    def test_an_impossible_date_or_a_bare_equals_sign_does_not_hide_the_rest_of_the_file(self):
        secret = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\ndata:\n  p: aHVudGVyMg==\n"
        for value in ("2026-13-45", "="):
            src = f"apiVersion: v1\nkind: ConfigMap\ndata:\n  v: {value}\n---\n" + secret
            self.assertEqual(ids("x.yaml", src, K8S), ["ACR-K8S-011"], value)


class ContainerLineTests(unittest.TestCase):
    """Structural findings sit on the container they are about: the changed-lines filter and acr:ignore both use the line."""

    def found(self, src, *rules):
        return [(f.rule_id[-3:], f.line) for f in run_rules("pod.yaml", src, K8S) if f.rule_id[-3:] in rules]

    def test_a_container_whose_entry_starts_with_another_key(self):
        pod = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - image: app:1\n    name: app\n"
               "    resources:\n      requests:\n        \"nvidia.com/gpu\": 1\n"
               "    livenessProbe:\n      httpGet: {path: /, port: 80, host: db.internal}\n")
        self.assertEqual(self.found(pod, "007", "008", "009", "021", "025"),
                         [("007", 7), ("008", 11), ("009", 7), ("021", 7), ("025", 13)])

    def test_the_same_container_name_in_two_workloads(self):
        def pod(name, limits):
            return (f"apiVersion: v1\nkind: Pod\nmetadata:\n  name: {name}\nspec:\n  containers:\n  - name: app\n    image: app:1\n"
                    f"    resources:\n      limits: {limits}\n")
        self.assertEqual(self.found(pod("a", "{memory: 1Gi}") + "---\n" + pod("b", "{cpu: 1}"), "007"), [("007", 18)])

    def test_a_container_merged_from_an_anchor_keeps_its_own_line(self):
        pod = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  initContainers:\n  - &base\n    name: base\n    image: a:1\n"
               "    securityContext: {runAsNonRoot: true}\n  containers:\n  - <<: *base\n    name: app\n    securityContext: {}\n")
        self.assertEqual(self.found(pod, "009"), [("009", 12)])


class StructuralLineTests(unittest.TestCase):
    """The line of the field in the document it is in, not of the first line in the file that looks like it."""

    HEAD = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  port: '1'\n  LOG_TOKEN: x\n---\n"

    def lines(self, src, rule_id):
        return [f.line for f in run_rules("x.yaml", self.HEAD + src, K8S) if f.rule_id == rule_id]

    def test_rbac_rules_with_the_star_in_a_block_list(self):
        role = ("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: {}\nrules:\n- apiGroups:\n  - ''\n"
                "  resources:\n  - pods\n  - '*'\n  verbs:\n  - get\n")
        self.assertEqual(self.lines(role.format("a") + "---\n" + role.format("b"), "ACR-K8S-010"), [18, 31])
        bind = ("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: ops-cluster-admin\n"
                "roleRef:\n  kind: ClusterRole\n  name: cluster-admin\n")
        self.assertEqual(self.lines(bind, "ACR-K8S-010"), [15])

    def test_an_escalation_verb_is_found_in_its_own_rule(self):
        role = ("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: secrets-reader\nrules:\n"
                "- resources: [secrets]\n  verbs: [create]\n- resources:\n  - secrets\n  verbs:\n  - list\n")
        self.assertEqual(self.lines(role, "ACR-K8S-020"), [17])

    def test_the_field_of_the_second_document(self):
        secret = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\nstringData:\n  p: hunter2hunter2\n"
        self.assertEqual(self.lines(secret, "ACR-K8S-011"), [13])
        config = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: d\ndata:\n  LOG_TOKEN: hunter2hunter2\n"
        self.assertEqual(self.lines(config, "ACR-K8S-018"), [14])
        svc = ("apiVersion: v1\nkind: Service\nmetadata: {{name: {}}}\nspec:\n  type: {}\n  ports:\n  - port: 6379\n---\n")
        self.assertEqual(self.lines(svc.format("a", "ClusterIP") + svc.format("b", "NodePort"), "ACR-K8S-017"), [23])

    def test_an_empty_ingress_rule_in_flow_style(self):
        policy = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: n\nspec:\n  ingress: [{}]\n"
        self.assertEqual(self.lines(policy, "ACR-K8S-019"), [14])


class HostPathTests(unittest.TestCase):
    def found(self, volumes):
        src = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  volumes:\n" + volumes
        return [(f.line, f.severity.name) for f in run_rules("p.yaml", src, K8S) if f.rule_id == "ACR-K8S-003"]

    def test_a_volume_entry_that_starts_with_host_path(self):
        self.assertEqual(self.found("  - hostPath:\n      path: /var/run/docker.sock\n    name: sock\n"
                                    "  - hostPath: {path: /etc}\n    name: etc\n"), [(7, "CRITICAL"), (10, "HIGH")])
        self.assertEqual(self.found("  - emptyDir: {}\n    name: hostPath\n"), [])

    def test_only_the_volume_with_the_socket_is_critical(self):
        self.assertEqual(self.found("  - name: etc\n    hostPath: {path: /etc}\n  - name: sock\n"
                                    "    hostPath: {path: /run/containerd/containerd.sock}\n"),
                         [(8, "HIGH"), (10, "CRITICAL")])

    def test_a_kind_cluster_mount_is_not_a_pod_volume(self):
        src = ("apiVersion: kind.x-k8s.io/v1alpha4\nkind: Cluster\nnodes:\n- role: worker\n  extraMounts:\n"
               "  - hostPath: /dev/null\n    containerPath: /x\n  - containerPath: /models\n    hostPath: /srv/models\n")
        self.assertNotIn("ACR-K8S-003", ids("kind.yaml", src, K8S))


class CommittedSecretValues(unittest.TestCase):
    def found(self, kind, field, value):
        src = f"apiVersion: v1\nkind: {kind}\nmetadata:\n  name: s\n{field}:\n  api-token: {value}\n"
        return [i for i in ids("s.yaml", src, K8S) if i in ("ACR-K8S-011", "ACR-K8S-018")]

    def test_a_sops_encrypted_value_is_not_a_committed_secret(self):
        enc = "ENC[AES256_GCM,data:p673w==,iv:YY=,aad:UQ=,tag:A==,type:str]"
        for kind, field in (("Secret", "data"), ("Secret", "stringData"), ("ConfigMap", "data")):
            self.assertEqual(self.found(kind, field, enc), [], field)

    def test_a_base64_encoded_placeholder(self):
        import base64
        for text in ("<YOUR_HUGGINGFACE_TOKEN>", "changeme", "${HF_TOKEN}", "REPLACE_WITH_TOKEN\n"):
            self.assertEqual(self.found("Secret", "data", base64.b64encode(text.encode()).decode()), [], text)

    def test_a_value_that_is_only_a_variable_is_filled_in_later(self):
        for value in ("$(DB_PASSWORD)", "$DB_PASSWORD", "'$(API_TOKEN)'"):
            for kind, field in (("Secret", "stringData"), ("ConfigMap", "data")):
                self.assertEqual(self.found(kind, field, value), [], value)
        for value in ("$ecret" + "Passw0rd", "pre$(X)" + "hunter2hunter2"):
            self.assertEqual(self.found("Secret", "stringData", value), ["ACR-K8S-011"], value)

    def test_real_values_are_still_reported(self):
        import base64
        for raw in (b"hunter2", b"\x8a<\x01>\xffkey", b"exchange-server-password"):
            self.assertEqual(self.found("Secret", "data", base64.b64encode(raw).decode()), ["ACR-K8S-011"], raw)
        self.assertEqual(self.found("Secret", "data", "not base64!"), ["ACR-K8S-011"])
        self.assertEqual(self.found("Secret", "stringData", "hunter2hunter2"), ["ACR-K8S-011"])
        self.assertEqual(self.found("ConfigMap", "data", "hunter2hunter2"), ["ACR-K8S-018"])


    def test_a_value_with_a_less_than_sign_in_it_is_not_a_placeholder(self):
        for value in ("'p<9Kz!x7Qw2'", "'7c>Vq<Tz81mNe4'", "'<<EOF8aGh2Lq'"):
            self.assertEqual(self.found("Secret", "stringData", value), ["ACR-K8S-011"], value)
            self.assertEqual(self.found("ConfigMap", "data", value), ["ACR-K8S-018"], value)
        for value in ("<api-token>", "'<YOUR API TOKEN>'", "Bearer <token>", "postgres://app:<password>@db:5432/app"):
            self.assertEqual(self.found("Secret", "stringData", value), [], value)
            self.assertEqual(self.found("ConfigMap", "data", value), [], value)

    def test_exchange_is_not_change_me(self):
        for value in ("exchange" + "-9fQ2xK7", "amqp://app:hunter2" + "hunter2@exchange-mq:5672"):
            self.assertEqual(self.found("Secret", "stringData", value), ["ACR-K8S-011"], value)
            self.assertEqual(self.found("ConfigMap", "data", value), ["ACR-K8S-018"], value)
        for value in ("CHANGE_ME", "please-change-this", "changeit"):
            self.assertEqual(self.found("Secret", "stringData", value), [], value)

    def test_each_url_in_a_config_map_is_judged_alone(self):
        def script(*body):
            src = "apiVersion: v1\nkind: ConfigMap\ndata:\n  run.sh: |\n" + "".join(f"    {line}\n" for line in body)
            return ids("cm.yaml", src, K8S)
        real = "psql postgres://app:" + "hunter2" + "hunter2@db:5432/app"
        self.assertEqual(script("# change the host to suit", real), ["ACR-K8S-018"])
        self.assertEqual(script('echo "connecting as ${USER}"', real), ["ACR-K8S-018"])
        for password in ("$PGPASSWORD", "$(DB_PASSWORD)", "${PGPASSWORD}", "<password>", "CHANGE_ME"):
            self.assertEqual(script(f"psql postgres://app:{password}@db:5432/app"), [], password)
        self.assertEqual(script("psql postgres://app:$PGPASSWORD@db/app", real), ["ACR-K8S-018"])

    def test_where_a_credential_is_kept_is_not_the_credential(self):
        for value in ("/var/secrets/google/key.json", "/var/run/secrets/tokens/vault-token", "/etc/ssl/App/Client.key",
                      "file:///run/secrets/db", "https://login.example.com/oauth2/token"):
            self.assertEqual(self.found("ConfigMap", "data", value), [], value)
        for value in ("/9fK2" + "xQ7+bR4/tLm8Wz1", "/hG7Kq2Lp" + "9Xv4Tz8Bn3", "https://app:hunter2" + "hunter2@example.com/token"):
            self.assertEqual(self.found("ConfigMap", "data", value), ["ACR-K8S-018"], value)


class ImagePinTests(unittest.TestCase):
    def found(self, src):
        return [(f.line, f.detail) for f in run_rules("x.yaml", src, K8S) if f.rule_id == "ACR-K8S-005"]

    def test_an_anchored_image_is_read_after_the_anchor(self):
        self.assertEqual(self.found("containers:\n- name: a\n  image: &img nginx:1.29\n- name: b\n  image: *img\n"), [])
        self.assertEqual(self.found("containers:\n- name: a\n  image: &img \"nginx\"\n"),
                         [(3, "Image 'nginx' can change underneath you.")])

    def test_images_in_flow_style(self):
        self.assertEqual(self.found("containers:\n- {name: a, image: nginx}\n- {image: 'redis:latest', name: b}\n"),
                         [(2, "Image 'nginx' can change underneath you."), (3, "Image 'redis:latest' can change underneath you.")])
        self.assertEqual([line for line, _ in self.found("containers: [{name: a, image: nginx}, {name: b, image: redis}]\n")], [1, 1])
        self.assertEqual(self.found("- {name: a, image: nginx:1.29}\n# - {name: a, image: nginx}\nb: 1  # {image: nginx}\n"), [])

    def test_json_values_in_a_config_map_are_no_container(self):
        self.assertEqual(self.found('data:\n  values: |-\n    {\n      "proxy": {\n        "image": "proxyv2",\n        "tag": "1.29.1"\n      }\n    }\n'), [])

    def test_an_image_on_the_line_after_its_key_and_an_empty_one(self):
        self.assertEqual(self.found("- name: a\n  image: >-\n    ghcr.io/org/app:1.2@sha256:" + "a" * 64 + "\n"), [])
        self.assertEqual(self.found("- name: a\n  image: >-\n    ghcr.io/org/app\n"),
                         [(2, "Image 'ghcr.io/org/app' can change underneath you.")])
        self.assertEqual(self.found("- image: null\n- image: {}\n- image: ~\n- image: {repository: nginx, tag: '1.29'}\n"), [])

    def test_a_placeholder_for_the_whole_image(self):
        self.assertEqual(self.found("- image: '<DOCKER_IMAGE>'\n- image: ghcr.io/me/<image>\n"), [])
        self.assertEqual(len(self.found("- image: <registry>/app:latest\n- image: <registry>/app\n")), 2)

    def test_a_policy_does_not_cover_the_workload_beside_it(self):
        policy = "apiVersion: kyverno.io/v1\nkind: ClusterPolicy\nspec:\n  rules:\n  - validate:\n      image: nginx\n"
        self.assertEqual(self.found(policy), [])
        pod = "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: a\n    image: nginx\n"
        self.assertEqual([line for line, _ in self.found(policy + "---\n" + pod)], [13])


class ReplicationControllerWorkload(unittest.TestCase):
    def test_its_pod_template_is_read_like_a_replica_sets(self):
        src = ("apiVersion: {0}\nkind: {1}\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n"
               "      - name: web\n        image: web:1.2\n        ports:\n        - hostPort: 80\n")
        want = ids("a.yaml", src.format("apps/v1", "ReplicaSet"), K8S)
        self.assertIn("ACR-K8S-013", want)
        self.assertEqual(ids("a.yaml", src.format("v1", "ReplicationController"), K8S), want)


class FieldNamesInQuotes(unittest.TestCase):
    def test_host_path_and_host_port_written_as_json(self):
        pod = ('apiVersion: v1\nkind: Pod\nspec:\n  "containers":\n  - "name": "a"\n    "ports":\n    - "hostPort": 8080\n'
               '  "volumes":\n  - "name": "sock"\n    "hostPath":\n      "path": "/run/containerd/containerd.sock"\n'
               '  - {"name": "logs", "hostPath": {"path": "/var/log"}}\n')
        found = [(f.rule_id, f.line, f.severity.name) for f in run_rules("pod.yaml", pod, K8S)]
        for want in (("ACR-K8S-013", 7, "MEDIUM"), ("ACR-K8S-003", 10, "CRITICAL"), ("ACR-K8S-003", 12, "HIGH")):
            self.assertIn(want, found)
        kind = 'apiVersion: kind.x-k8s.io/v1alpha4\nkind: Cluster\nnodes:\n- "extraMounts":\n  - "hostPath": "/data"\n'
        self.assertEqual(run_rules("kind.yaml", kind, K8S), [])


class PodLevelResources(unittest.TestCase):
    def test_a_memory_limit_on_the_pod_covers_its_containers(self):
        def found(resources):
            pod = f"apiVersion: v1\nkind: Pod\nspec:\n  resources: {resources}\n  containers:\n  - name: a\n    image: a:1\n  - name: b\n    image: b:1\n"
            return [f.line for f in run_rules("pod.yaml", pod, K8S) if f.rule_id == "ACR-K8S-007"]
        self.assertEqual(found("{limits: {memory: 1Gi}}"), [])
        for resources in ("{limits: {cpu: 1}}", "{requests: {memory: 1Gi}}", "oops"):
            self.assertEqual(found(resources), [6, 8], resources)


class WindowsPods(unittest.TestCase):
    def test_linux_capabilities_are_not_asked_of_a_windows_pod(self):
        pod = "apiVersion: v1\nkind: Pod\nspec:\n  os: {name: %s}\n  containers:\n  - name: a\n    image: a:1\n"
        self.assertNotIn("ACR-K8S-021", ids("pod.yaml", pod % "windows", K8S))
        self.assertIn("ACR-K8S-009", ids("pod.yaml", pod % "windows", K8S))       # runAsNonRoot holds there too
        self.assertIn("ACR-K8S-021", ids("pod.yaml", pod % "linux", K8S))


class ObjectsInsideAList(unittest.TestCase):
    """kubectl apply creates every item of a `kind: List`, the form kubectl get -o yaml writes."""
    HEAD = "apiVersion: v1\nkind: List\nitems:\n"

    def found(self, src):
        return {(f.rule_id, f.line) for f in run_rules("all.yaml", self.HEAD + src, K8S)}

    def test_each_item_is_read_at_its_own_line(self):
        found = self.found("- apiVersion: apps/v1\n  kind: Deployment\n  metadata:\n    name: web\n  spec:\n    template:\n      spec:\n"
                           "        containers:\n        - name: web\n          image: web:1.2\n          ports:\n          - hostPort: 80\n"
                           "- apiVersion: v1\n  kind: Secret\n  metadata:\n    name: db\n  stringData:\n    password: hunter2hunter2\n"
                           "- apiVersion: rbac.authorization.k8s.io/v1\n  kind: ClusterRole\n  metadata:\n    name: all\n  rules:\n"
                           "  - verbs: ['*']\n    resources: ['*']\n    apiGroups: ['*']\n")
        for want in (("ACR-K8S-007", 12), ("ACR-K8S-009", 12), ("ACR-K8S-013", 15), ("ACR-K8S-011", 20), ("ACR-K8S-010", 27)):
            self.assertIn(want, found)

    def test_a_list_named_after_what_it_holds(self):
        role = "  metadata:\n    name: all\n  rules:\n  - verbs: ['*']\n    resources: ['*']\n    apiGroups: ['*']\n"
        head = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleList\nitems:\n"
        for first in ("- kind: ClusterRole\n", "- apiVersion: rbac.authorization.k8s.io/v1\n"):    # an item may leave its kind out
            self.assertEqual([(f.rule_id, f.line) for f in run_rules("roles.yaml", head + first + role, K8S)], [("ACR-K8S-010", 8)], first)
        self.assertEqual(run_rules("x.yaml", "kind: AllowList\nitems:\n- a\n- name: b\n", K8S), [])

    def test_a_list_of_nothing_or_of_harmless_objects_is_quiet(self):
        for items in ("- oops\n-\n", "- apiVersion: v1\n  kind: ConfigMap\n  data:\n    a: b\n"):
            self.assertEqual(self.found(items), set(), items)
        self.assertEqual(run_rules("all.yaml", "apiVersion: v1\nkind: List\nitems: oops\n", K8S), [])


class LongManifests(unittest.TestCase):
    def test_a_manifest_of_two_hundred_thousand_lines(self):
        pod = "kind: Pod\nspec:\n  containers:\n  - image: >-\n\n      nginx\n    name: web\n"
        start = time.perf_counter()
        found = [f.line for f in run_rules("pod.yaml", "#\n" * 200_000 + pod, K8S) if f.rule_id == "ACR-K8S-005"]
        self.assertLess(time.perf_counter() - start, 8)                           # took 18 seconds
        self.assertEqual(found, [200_004])


class IngressFromNobodyInParticular(unittest.TestCase):
    def found(self, *rule):
        src = ("apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: web\nspec:\n  podSelector: {}\n  ingress:\n"
               + "".join(f"  {line}\n" for line in rule))
        return [f.line for f in run_rules("np.yaml", src, K8S) if f.rule_id == "ACR-K8S-019"]

    def test_an_empty_from_is_everyone(self):
        for rule in (("- {}",), ("- from: []",), ("- from:",), ("- from: []", "  ports: []")):
            self.assertEqual(self.found(*rule), [8], rule)

    def test_a_peer_that_leaves_nobody_out(self):
        for peer in (("  - namespaceSelector: {}",), ("  - namespaceSelector:", "      matchLabels: {}"), ("  - ipBlock:", "      cidr: 0.0.0.0/0"),
                     ("  - podSelector: {}", "  - namespaceSelector: {}"), ("  - namespaceSelector: {}", "    podSelector: {}")):
            self.assertEqual(self.found("- from:", *peer), [8], peer)
        for peer in (("  - namespaceSelector: {}", "    podSelector:", "      matchLabels: {app: web}"), ("  - namespaceSelector:", "      matchLabels: {team: a}"),
                     ("  - namespaceSelector:",), ("  - ipBlock:", "      cidr: 10.0.0.0/8"), ("  - ipBlock:", "      cidr: 0.0.0.0/0", "      except: [10.0.0.0/8]"),
                     ("  - namespaceSelector: {}", "  ports:", "  - port: 9090")):
            self.assertEqual(self.found("- from:", *peer), [], peer)

    def test_a_rule_with_a_port_or_a_peer_is_narrower(self):
        for rule in (("- ports:", "  - port: 80"), ("- from: []", "  ports:", "  - port: 80"), ("- from:", "  - podSelector: {}")):
            self.assertEqual(self.found(*rule), [], rule)


class ExposedServiceSourceRanges(unittest.TestCase):
    def test_a_range_that_admits_everyone_restricts_nobody(self):
        def svc(ranges):
            return ("apiVersion: v1\nkind: Service\nmetadata:\n  name: ray\nspec:\n  type: LoadBalancer\n"
                    f"  loadBalancerSourceRanges: {ranges}\n  ports:\n  - port: 8265\n")
        for ranges in ("[0.0.0.0/0]", "[10.0.0.0/8, 0.0.0.0/0]", "['::/0']", "[]"):
            self.assertIn("ACR-K8S-017", ids("svc.yaml", svc(ranges), K8S), ranges)
        self.assertNotIn("ACR-K8S-017", ids("svc.yaml", svc("[10.0.0.0/8, 203.0.113.0/24]"), K8S))
