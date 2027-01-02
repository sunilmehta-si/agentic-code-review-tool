"""Kubernetes manifest rules: pod security, image pinning, resources and GPU scheduling.

Line-level checks need no parser. Structural checks (missing limits, missing runAsNonRoot)
use PyYAML when installed and are skipped quietly when it is not.
"""
from __future__ import annotations

import base64
import functools
import re
from itertools import islice

from ..models import Severity
from .base import LINE_FILTERS, is_fixture, line_matches, make, rule

K8S = ["kubernetes", "helm-template"]
PSS = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
POLICY_DOC = re.compile(r"^apiVersion:\s*(kyverno\.io|templates\.gatekeeper\.sh|constraints\.gatekeeper\.sh)/")
WORKLOADS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job",
             "CronJob"}

CRD_KIND = re.compile(r"^kind:\s*CustomResourceDefinition\s*(?:#.*)?$")
DOC_BREAK = re.compile(r"^---\s*(?:#.*)?$")


def _document_lines(lines: list[str], starts: re.Pattern[str]) -> set[int]:
    """Line numbers of the YAML documents that have a line matching `starts`."""
    out: set[int] = set()
    start, match = 1, False
    for i, line in enumerate(lines + ["---"], start=1):
        if DOC_BREAK.match(line):
            if match:
                out.update(range(start, i))
            start, match = i + 1, False
        elif starts.match(line):
            match = True
    return out


def crd_lines(lines: list[str]) -> set[int]:
    """Line numbers inside CustomResourceDefinition documents. A CRD's schema describes the fields of a pod spec
    (`hostPath:`, `privileged:`, `image:`) without being one: Kubeflow Trainer, Volcano and KubeRay put 38 findings
    there. A file can hold CRDs next to workloads, so this is decided per document, not per file."""
    return _document_lines(lines, CRD_KIND)


# Before a field's name: the start of the line, or the inside of a flow mapping ({runAsUser: 0, ...}). Names and values
# may be quoted as in JSON, which is YAML too, and a boolean is also written True or TRUE.
FIELD = r"(^\s*(-\s+)?|[{,]\s*)['\"]?"
TRUE = r"(true|True|TRUE)\b"

LINE_FILTERS["kubernetes"] = LINE_FILTERS["helm-template"] = crd_lines


@rule("ACR-K8S-001", "Privileged container or privilege escalation allowed", Severity.CRITICAL, "kubernetes", K8S,
      fix="Set privileged: false and allowPrivilegeEscalation: false; add only the specific capability you need.",
      references=[PSS])
def privileged(path, text, lines):
    pat = re.compile(FIELD + r"(privileged|allowPrivilegeEscalation)['\"]?\s*:\s*" + TRUE)
    yield from line_matches(privileged.info, path, lines, pat)


@rule("ACR-K8S-002", "Pod shares the host's network, PID or IPC namespace", Severity.HIGH, "kubernetes", K8S,
      fix="Remove hostNetwork/hostPID/hostIPC; expose the workload through a Service instead.", references=[PSS])
def host_namespaces(path, text, lines):
    pat = re.compile(FIELD + r"(hostNetwork|hostPID|hostIPC)['\"]?\s*:\s*" + TRUE)
    yield from line_matches(host_namespaces.info, path, lines, pat)


@rule("ACR-K8S-003", "hostPath volume mounts the node's filesystem", Severity.HIGH, "kubernetes", K8S,
      fix="Use a PersistentVolumeClaim, emptyDir or a CSI volume instead of hostPath.", references=[PSS])
def host_path(path, text, lines):
    info = host_path.info
    sock = re.compile(r"\b(docker|containerd|crio|cri-dockerd)\.sock\b")
    # hostPath may open the volume's list entry. It is a mapping there; the plain path a kind cluster's extraMounts and
    # kubeadm's extraVolumes take under the same name configures the node itself, not a pod.
    pat = re.compile(r"(^\s*(-\s+)*|[{,]\s*)(?P<key>['\"]?hostPath)['\"]?\s*:\s*($|[#{&*])")
    for f in line_matches(info, path, lines, pat):
        m = pat.search(lines[f.line - 1])
        # Its value: the rest of the line and the lines indented below the key, not the volume after it.
        value = [lines[f.line - 1][m.end("key"):]]
        for line in lines[f.line:]:
            if line.strip() and len(line) - len(line.lstrip()) <= m.start("key"):
                break
            value.append(line)
        # Mounting the container runtime's socket hands the pod the whole node, so it is critical.
        if sock.search("\n".join(value)):
            f.severity = Severity.CRITICAL
            f.detail = "The container runtime socket is mounted: anything in this pod can start privileged containers on the node."
        yield f


# Pod Security baseline: the only capabilities a container may add (the container runtime's defaults).
BASELINE_CAPS = frozenset({"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE",
                           "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"})
# Each of these alone is a well-trodden way out of the container or onto other pods' traffic.
ESCAPE_CAPS = frozenset({"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_RAW", "DAC_READ_SEARCH",
                         "BPF", "SYS_BOOT"})
# What RDMA (InfiniBand, RoCE, GPUDirect) needs to pin memory and drive the NIC. Inference charts add them to every
# multi-node runtime (KServe's LLMInferenceService configs: 274 lines), so they are low: still outside baseline, and
# the namespace still needs Pod Security privileged, but expected on a GPU node with an RDMA NIC.
RDMA_CAPS = frozenset({"IPC_LOCK", "SYS_RAWIO"})


ANCHOR = re.compile(r"^\s*&[^\s,\[\]{}]+(?=\s|$)")


def added_capabilities(lines: list[str], key: str):
    """(line, capabilities outside the baseline) for each line of a list of them under `key`. The list is an item to a line
    or in brackets, which may open below the key and close on a later line, and a YAML anchor (&caps) may name it."""
    def outside(listed: str) -> list[str]:
        names = [ANCHOR.sub("", n).strip().strip("'\"").upper() for n in listed.strip().strip("[]").split(",")]
        names = [n.removeprefix("CAP_") for n in names if n and not n.startswith("#")]
        return [n for n in names if re.fullmatch(r"[A-Z_]+", n) and n not in BASELINE_CAPS]

    in_add = in_flow = False
    start = re.compile(FIELD + key + r"['\"]?\s*:\s*(?P<value>.*)$")
    for i, line in enumerate(lines, start=1):
        code = line.split("#", 1)[0]
        m = start.search(code)
        names: list[str] = []
        # add: [A, B], on one line or over several, also inside {drop: ..., add: ...}
        if m or in_flow or in_add and code.lstrip().startswith("["):
            value = ANCHOR.sub("", m.group("value")).strip() if m else code.strip()
            in_add, in_flow = not value, "]" not in value and (in_flow or value.startswith("["))
            names = outside(value.split("]", 1)[0])
        elif in_add:
            item = re.match(r"^\s*-\s*(.*)$", code)
            if item:
                names = outside(item.group(1))
            elif code.strip():
                in_add = False
        if names:
            yield i, names


@rule("ACR-K8S-004", "Dangerous Linux capability added", Severity.HIGH, "kubernetes", K8S,
      fix="Drop ALL capabilities and add back only what the process needs (rarely more than NET_BIND_SERVICE). The Pod "
          "Security baseline profile allows only the runtime's default set; anything else needs the privileged profile.",
      references=[PSS + "#baseline"])
def capabilities(path, text, lines):
    for i, names in added_capabilities(lines, "add"):
        detail, worst = f"Adds {', '.join(names)}, outside the Pod Security baseline set", Severity.MEDIUM
        if set(names) & ESCAPE_CAPS:
            worst = Severity.HIGH
        elif set(names) <= RDMA_CAPS:
            detail, worst = detail + "; expected only for RDMA (InfiniBand, GPUDirect)", Severity.LOW
        yield make(capabilities.info, path, i, detail + ".", worst)


@rule("ACR-K8S-005", "Container image not pinned (latest or no tag)", Severity.MEDIUM, "kubernetes", K8S,
      fix="Pin images to an immutable digest (image@sha256:...) or at least a specific version tag.")
def image_pin(path, text, lines):
    if is_fixture(path):      # a manifest under testdata/ or fixtures/ is a test's input, never deployed
        return
    info = image_pin.info
    # Kyverno/Gatekeeper policies contain image *patterns* that enforce pinning, not images
    policies = _document_lines(lines, POLICY_DOC)
    for i, line in enumerate(lines, start=1):
        if "{{" in line or i in policies:
            continue
        for ref in _images(re.sub(r"(^|\s)#.*", "", line), lines, i):
            if not _pinned(ref):
                yield make(info, path, i, f"Image '{ref}' can change underneath you.")


# At the start of its line, or inside a flow mapping: - {name: web, image: nginx}. &name is a YAML anchor on the value.
# Not "image" in quotes: that is mostly JSON kept in a ConfigMap, where a chart's values give the tag beside it.
IMAGE = re.compile(r"(^\s*(?:-\s*)?|[{,]\s*)image\s*:\s*(?:&\S+\s+)?")


def _images(line: str, lines: list[str], after: int):
    """The images a line names. A block scalar (image: >-) has its text on the next line that has any."""
    for m in IMAGE.finditer(line):
        value = line[m.end():]
        if re.fullmatch(r"[|>][-+\d]*\s*", value):
            value = next((text.strip() for text in islice(lines, after, None) if text.strip()), "")
        ref = re.match(r"['\"]?([^'\"\s,{}\[\]]+)", value)
        if ref and ref.group(1) not in ("null", "~"):
            yield ref.group(1)


def _pinned(ref: str) -> bool:
    # A ${VAR} or $(VAR) is filled in at deploy time (envsubst, kustomize, Tekton), so the pin is not in this file.
    if "@sha256:" in ref or "*" in ref or ref.startswith("!") or "$" in ref:
        return True
    name = ref.rsplit("/", 1)[-1]
    if re.fullmatch(r"<[^<>]+>", name):       # <DOCKER_IMAGE>: whoever fills it in chooses the tag
        return True
    return ":" in name and not name.endswith(":latest")


@rule("ACR-K8S-006", "Container runs as root (UID 0)", Severity.HIGH, "kubernetes", K8S,
      fix="Set securityContext.runAsNonRoot: true and a non-zero runAsUser.", references=[PSS])
def run_as_root(path, text, lines):
    pat = re.compile(FIELD + r"(runAsUser['\"]?\s*:\s*0\b|runAsNonRoot['\"]?\s*:\s*(false|False|FALSE)\b)")
    yield from line_matches(run_as_root.info, path, lines, pat)


@rule("ACR-K8S-012", "Seccomp or AppArmor confinement turned off", Severity.HIGH, "kubernetes", K8S,
      fix="Use seccompProfile: { type: RuntimeDefault } (and the runtime's default AppArmor profile); write a Localhost "
          "profile if a workload needs an extra syscall instead of disabling filtering.",
      references=[PSS, "https://kubernetes.io/docs/tutorials/security/seccomp/"])
def unconfined(path, text, lines):
    pat = re.compile(FIELD + r"type['\"]?\s*:\s*['\"]?Unconfined\b"
                     r"|(seccomp|apparmor)\.security\.(alpha|beta)\.kubernetes\.io/[^:\s]*['\"]?\s*:\s*['\"]?unconfined\b", re.I)
    yield from line_matches(unconfined.info, path, lines, pat)


@rule("ACR-K8S-013", "Container binds a port directly on the node (hostPort)", Severity.MEDIUM, "kubernetes", K8S,
      fix="Expose the workload through a Service (ClusterIP, or LoadBalancer/Ingress for outside traffic) instead of hostPort.",
      references=[PSS])
def host_port(path, text, lines):
    # hostPort is a pod-spec field; a kind cluster config's extraPortMappings has one too and is not a workload
    if _parsed_without_workloads(text):
        return
    yield from line_matches(host_port.info, path, lines, re.compile(FIELD + r"hostPort['\"]?\s*:\s*['\"]?[1-9]\d*"))


@rule("ACR-K8S-014", "Container sees the host's unmasked /proc (procMount: Unmasked)", Severity.HIGH, "kubernetes", K8S,
      fix="Remove procMount or set it to Default; the masked /proc hides kernel interfaces a container can abuse to escape.",
      references=[PSS])
def unmasked_proc(path, text, lines):
    yield from line_matches(unmasked_proc.info, path, lines, re.compile(r"\bprocMount['\"]?\s*:\s*['\"]?Unmasked\b"))


@rule("ACR-K8S-015", "Ingress injects raw NGINX configuration through a snippet annotation", Severity.MEDIUM, "kubernetes", K8S,
      fix="Use the controller's dedicated annotations or a ConfigMap reviewed by the platform team, and keep "
          "allow-snippet-annotations off: snippets let anyone who can create an Ingress change the shared proxy.",
      references=["https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/annotations/"])
def nginx_snippet(path, text, lines):
    pat = re.compile(r"nginx\.ingress\.kubernetes\.io/(configuration|server|stream|auth)-snippet['\"]?\s*:"
                     r"|allow-snippet-annotations['\"]?\s*:\s*['\"]?true\b")
    yield from line_matches(nginx_snippet.info, path, lines, pat)


@rule("ACR-K8S-016", "Namespace switches Pod Security Admission to privileged", Severity.MEDIUM, "kubernetes", K8S,
      fix="Enforce baseline or restricted on application namespaces; keep privileged for the few system namespaces that need it.",
      references=["https://kubernetes.io/docs/concepts/security/pod-security-admission/"])
def psa_privileged(path, text, lines):
    pat = re.compile(r"pod-security\.kubernetes\.io/enforce['\"]?\s*:\s*['\"]?privileged\b")
    yield from line_matches(psa_privileged.info, path, lines, pat)


class _Mapping(dict):
    """A YAML mapping that remembers the line it starts on and the line of each of its keys."""
    line = 1
    key_lines: dict = {}


class _Sequence(list):
    """A YAML sequence that remembers the line of each of its items."""
    item_lines: list[int] = []


def _construct_mapping(loader, node):
    out = _Mapping()
    out.line = node.start_mark.line + 1
    yield out
    out.update(loader.construct_mapping(node))
    out.key_lines = {loader.construct_object(k): k.start_mark.line + 1 for k, _ in node.value}


def _construct_sequence(loader, node):
    out = _Sequence()
    out.item_lines = [item.start_mark.line + 1 for item in node.value]
    yield out
    out.extend(loader.construct_sequence(node))


def _at(node, key=None) -> int:
    """The line `node` starts on, or that its `key` is written on."""
    if key is None:
        return getattr(node, "line", 1)
    return getattr(node, "key_lines", {}).get(key) or getattr(node, "line", 1)


def _at_item(node, key, value) -> int:
    """The line `value` has in the list under `key`: the key's own line in flow style, the item's in block style."""
    items = node.get(key)
    if isinstance(items, _Sequence) and value in items:
        return items.item_lines[items.index(value)]
    return _at(node, key)


@functools.lru_cache(maxsize=2)      # every structural rule reads the same file in turn
def _load(text: str) -> list[dict] | None:
    """The mappings among a file's YAML documents, or None when it cannot be parsed (a template) or PyYAML is absent. What
    a `kind: List` holds (kubectl get -o yaml writes one) follows it, since kubectl apply creates each of its items."""
    try:
        import yaml  # optional dependency
    except ImportError:
        return None

    class Loader(yaml.SafeLoader):
        pass
    # An impossible date (2026-13-45) and a bare = are strings to Kubernetes, not a reason to give up on the file.
    for tag in ("timestamp", "value"):
        Loader.add_constructor(f"tag:yaml.org,2002:{tag}", yaml.SafeLoader.construct_yaml_str)
    Loader.add_constructor("tag:yaml.org,2002:map", _construct_mapping)
    Loader.add_constructor("tag:yaml.org,2002:seq", _construct_sequence)
    try:
        docs = [d for d in yaml.load_all(text, Loader) if isinstance(d, dict)]  # noqa: S506 (a SafeLoader)  acr:ignore[ACR-APP-004]
        return [d for doc in docs for d in [doc, *_items(doc)]]
    except (yaml.YAMLError, ValueError, RecursionError):
        return None


def _items(doc: dict) -> list[dict]:
    """The objects a `kind: List` holds, or a list named after its kind (ClusterRoleList), whose items may leave it out."""
    kind = str(doc.get("kind"))
    items = [i for i in _seq(doc.get("items")) if _map(i)] if kind.endswith("List") else []
    for item in items if kind != "List" else ():
        item.setdefault("kind", kind.removesuffix("List"))
    return items


def _map(value) -> dict:
    """The value when it is a mapping, else an empty one: `spec: oops` is malformed input, not a rule's crash."""
    return value if isinstance(value, dict) else {}


def _seq(value) -> list:
    return value if isinstance(value, list) else []


def _strings(value) -> set[str]:
    """The strings of a list such as an RBAC rule's verbs; a lone string counts as a list of one."""
    return {v for v in ([value] if isinstance(value, str) else _seq(value)) if isinstance(v, str)}


def _docs(text: str, kinds: set[str]) -> list[dict]:
    return [d for d in _load(text) or [] if isinstance(d.get("kind"), str) and d["kind"] in kinds]


def _workloads(text: str) -> list[dict]:
    return _docs(text, WORKLOADS)


def _containers(spec: dict, init: bool = False) -> list[dict]:
    """The containers (and initContainers) of a pod spec that are mappings. A manifest with `containers:` written as a
    mapping instead of a list, or a template placeholder in its place, is malformed input, not a rule's crash."""
    keys = ("containers", "initContainers") if init else ("containers",)
    return [c for key in keys for c in _seq(spec.get(key)) if isinstance(c, dict)]


def _parsed_without_workloads(text: str) -> bool:
    """True when the text is YAML whose documents all name a kind and none is a workload: a kind cluster config, a
    CRD, a Kustomization. Templates that do not parse, and fragments with no kind, return False so line rules still
    read them."""
    docs = _load(text)
    return bool(docs) and all(d.get("kind") for d in docs) and not _workloads(text)


def _pod_spec(doc: dict) -> dict:
    spec = _map(doc.get("spec"))
    if doc.get("kind") == "Pod":
        return spec
    if doc.get("kind") == "CronJob":
        spec = _map(_map(spec.get("jobTemplate")).get("spec"))
    return _map(_map(spec.get("template")).get("spec"))


@rule("ACR-K8S-007", "Container has no CPU/memory limits", Severity.MEDIUM, "kubernetes", ["kubernetes"],
      fix="Set resources.requests and resources.limits (at least memory) so one pod cannot starve the node.")
def limits(path, text, lines):
    if is_fixture(path):      # a manifest under testdata/ or fixtures/ is a test's input, never deployed
        return
    for doc in _workloads(text):
        spec = _pod_spec(doc)
        # A limit on the pod itself (spec.resources, on by default since Kubernetes 1.34) holds all its containers.
        if _map(_map(spec.get("resources")).get("limits")).get("memory"):
            continue
        for c in _containers(spec):
            res = _map(c.get("resources"))
            if not _map(res.get("limits")).get("memory"):
                yield make(limits.info, path, _at(c),
                           f"Container '{c.get('name')}' has no memory limit.")


@rule("ACR-K8S-008", "GPU requested without a matching limit", Severity.MEDIUM, "kubernetes", ["kubernetes"],
      fix="Kubernetes schedules GPUs from limits: set limits: nvidia.com/gpu (equal to requests), and use taints/tolerations "
          "to keep GPU nodes for GPU work.",
      references=["https://kubernetes.io/docs/tasks/manage-gpus/scheduling-gpus/"])
def gpu(path, text, lines):
    for doc in _workloads(text):
        for c in _containers(_pod_spec(doc)):
            res = _map(c.get("resources"))
            requests = _map(res.get("requests"))
            lim = {k for k in _map(res.get("limits")) if str(k).endswith("/gpu")}
            missing = sorted(k for k in requests if str(k).endswith("/gpu") and k not in lim)
            if missing:
                # The container's own request line, not the first GPU line in the file (another container's limit).
                yield make(gpu.info, path, _at(requests, missing[0]),
                           f"Container '{c.get('name')}' requests {', '.join(missing)} only under requests.")


@rule("ACR-K8S-009", "Pod does not require a non-root user", Severity.LOW, "kubernetes", ["kubernetes"],
      fix="Add securityContext.runAsNonRoot: true at pod or container level.", references=[PSS])
def non_root_missing(path, text, lines):
    if is_fixture(path):      # a manifest under testdata/ or fixtures/ is a test's input, never deployed
        return
    for doc in _workloads(text):
        spec = _pod_spec(doc)
        pod_ok = _map(spec.get("securityContext")).get("runAsNonRoot") is True
        # Init containers run on the same node with the same rights; Pod Security's restricted profile checks them too.
        for c in _containers(spec, init=True):
            if not pod_ok and _map(c.get("securityContext")).get("runAsNonRoot") is not True:
                yield make(non_root_missing.info, path, _at(c),
                           f"Container '{c.get('name')}' may run as root.")


@rule("ACR-K8S-010", "RBAC grants wildcard permissions or cluster-admin", Severity.HIGH, "kubernetes", ["kubernetes"],
      fix="Grant only the verbs and resources the workload uses, in its own namespace (Role, not ClusterRole), and never bind service accounts to cluster-admin.",
      references=["https://kubernetes.io/docs/concepts/security/rbac-good-practices/"])
def rbac_wildcard(path, text, lines):
    if is_fixture(path):      # a ClusterRole under testdata/ is a test's input (Argo CD keeps an admin one), never bound
        return
    info = rbac_wildcard.info
    for doc in _docs(text, {"Role", "ClusterRole"}):
        name = _map(doc.get("metadata")).get("name", "")
        for r in map(_map, _seq(doc.get("rules"))):
            wild = [k for k in ("verbs", "resources", "apiGroups") if "*" in _strings(r.get(k))]
            if wild and wild != ["apiGroups"]:
                yield make(info, path, min(_at_item(r, k, "*") for k in wild if k != "apiGroups"),
                           f"{doc['kind']} '{name}' uses '*' in {', '.join(wild)}.")
    for doc in _docs(text, {"ClusterRoleBinding", "RoleBinding"}):
        if _map(doc.get("roleRef")).get("name") == "cluster-admin":
            yield make(info, path, _at(doc["roleRef"], "name"),
                       f"{doc['kind']} '{_map(doc.get('metadata')).get('name', '')}' hands out cluster-admin.")


# Escalation paths from the Kubernetes RBAC good-practices page: (verbs, resources, cluster roles only, why, severity).
# Operators routinely hold the last two, so they are worth a look in review rather than a failed build.
ESCALATIONS = [
    ({"escalate"}, None, False, "'escalate' lets it grant permissions it does not hold", Severity.HIGH),
    ({"bind"}, None, False, "'bind' lets it bind roles with permissions it does not hold", Severity.HIGH),
    ({"impersonate"}, None, False, "'impersonate' lets it act as other users, groups or service accounts", Severity.HIGH),
    (None, {"nodes/proxy"}, False, "nodes/proxy reaches the kubelet API, which can run commands in any pod on the node",
     Severity.HIGH),
    ({"create"}, {"serviceaccounts/token"}, False, "it can mint tokens for any service account it can name", Severity.HIGH),
    ({"update", "patch"}, {"certificatesigningrequests/approval"}, False, "it can approve its own client certificates",
     Severity.HIGH),
    ({"create", "update", "patch"}, {"mutatingwebhookconfigurations", "validatingwebhookconfigurations"}, False,
     "an admission webhook it controls sees, and can rewrite, every object the API server admits", Severity.MEDIUM),
    ({"get", "list", "watch"}, {"secrets"}, True, "it can read every Secret in the cluster; list and watch return values too",
     Severity.MEDIUM),
]


@rule("ACR-K8S-020", "RBAC grants a privilege-escalation path", Severity.HIGH, "kubernetes", ["kubernetes"],
      fix="Remove the permission, or narrow it with resourceNames to the exact objects the workload needs and bind it "
          "with a namespaced RoleBinding. If a controller truly needs it, run that controller in its own namespace and "
          "suppress the finding there with a reason.",
      references=["https://kubernetes.io/docs/concepts/security/rbac-good-practices/#privilege-escalation-risks"])
def rbac_escalation(path, text, lines):
    if is_fixture(path):      # a ClusterRole under testdata/ is a test's input (Argo CD keeps an admin one), never bound
        return
    """Short of '*', a few permissions let a holder gain more than it was given; the API server documents them."""
    info = rbac_escalation.info
    for doc in _docs(text, {"Role", "ClusterRole"}):
        name = _map(doc.get("metadata")).get("name", "")
        for r in map(_map, _seq(doc.get("rules"))):
            verbs, resources = _strings(r.get("verbs")), _strings(r.get("resources"))
            if "*" in verbs or "*" in resources or r.get("resourceNames"):
                continue                                    # '*' is ACR-K8S-010; resourceNames scope it to named objects
            for want_verbs, want_resources, cluster_only, why, severity in ESCALATIONS:
                if cluster_only and doc["kind"] != "ClusterRole":
                    continue
                if (want_verbs is None or verbs & want_verbs) and (want_resources is None or resources & want_resources):
                    line = _at_item(r, "resources", sorted(resources & want_resources)[0]) if want_resources else \
                        _at_item(r, "verbs", sorted(verbs & want_verbs)[0])
                    yield make(info, path, line,
                               f"{doc['kind']} '{name}': {why}.", severity)


@rule("ACR-K8S-021", "Container keeps its default capabilities or may escalate privileges", Severity.LOW, "kubernetes",
      ["kubernetes"],
      fix="Under every container's securityContext set `allowPrivilegeEscalation: false` and `capabilities: {drop: [ALL]}`, "
          "adding back only the capabilities it needs. Pod Security's restricted profile requires both; without them a "
          "process that gets code execution starts with setuid binaries and a dozen capabilities to work with.",
      references=[PSS])
def restricted_profile_gaps(path, text, lines):
    if is_fixture(path):      # a manifest under testdata/ or fixtures/ is a test's input, never deployed
        return
    info = restricted_profile_gaps.info
    for doc in _workloads(text):
        spec = _pod_spec(doc)
        # Neither field exists on Windows: the API server refuses a pod with os.name windows that sets them, and the
        # restricted profile does not ask for them there.
        if _map(spec.get("os")).get("name") == "windows":
            continue
        for c in _containers(spec, init=True):
            sc = _map(c.get("securityContext"))
            drops = [str(x).upper() for x in _seq(_map(sc.get("capabilities")).get("drop"))]
            missing = []
            if sc.get("allowPrivilegeEscalation") is not False:
                missing.append("allowPrivilegeEscalation: false")
            if "ALL" not in drops:
                missing.append("capabilities.drop: [ALL]")
            if missing:
                yield make(info, path, _at(c),
                           f"Container '{c.get('name')}' lacks {' and '.join(missing)}.")


# Not a committed value: a template field or placeholder, or one SOPS encrypted, which is the fix these rules recommend.
# A placeholder in angle brackets is a word between the two (<password>, <YOUR TOKEN>); a < alone is a character of a
# generated password, and "exchange" is a word of its own.
NOT_LITERAL = re.compile(r"\{\{|\$\{|<[a-z][\w .-]*>|(?<!ex)CHANGE|REPLACE|^ENC\[AES256_GCM,", re.I)
# The same once decoded. Anchored, because the bytes of a real key can hold any of those characters.
ENCODED_PLACEHOLDER = re.compile(rb"\s*(<[^<>\n]+>|\$\{\w+\}|(change|replace)[ _-]?(me|this|with)[\w .-]*)\s*", re.I)


# A value that is nothing but kustomize's $(DB_PASSWORD) or envsubst's $DB_PASSWORD. A password can start with a $ too,
# and one with a small letter in it is taken for that.
WHOLE_VARIABLE = re.compile(r"\s*\$(\(\w+\)|[A-Z_][A-Z0-9_]*)\s*")


def _literal(value) -> bool:
    return value not in (None, "") and not NOT_LITERAL.search(str(value)) and not WHOLE_VARIABLE.fullmatch(str(value))


def _encoded_placeholder(value) -> bool:
    try:
        return bool(ENCODED_PLACEHOLDER.fullmatch(base64.b64decode(str(value), validate=False)))
    except ValueError:
        return False


@rule("ACR-K8S-011", "Kubernetes Secret with real values committed to git", Severity.HIGH, "secrets", ["kubernetes"],
      fix="Secrets are only base64-encoded. Commit a SealedSecret, SOPS-encrypted file or ExternalSecret reference instead, and rotate this value.",
      references=["https://kubernetes.io/docs/concepts/security/secrets-good-practices/"])
def committed_secret(path, text, lines):
    info = committed_secret.info
    for doc in _docs(text, {"Secret"}):
        real = [k for k, v in _map(doc.get("data")).items() if _literal(v) and not _encoded_placeholder(v)]
        real += [k for k, v in _map(doc.get("stringData")).items() if _literal(v) and k not in real]
        if real:
            yield make(info, path, _at(doc, "data" if real[0] in _map(doc.get("data")) else "stringData"),
                       f"Secret '{_map(doc.get('metadata')).get('name', '')}' holds {len(real)} literal value(s) (not shown).")


# Services that ship without authentication by default; reachable from outside, anyone can use them.
UNAUTHENTICATED_PORTS = {11434: "Ollama API", 8265: "Ray dashboard/jobs API", 10001: "Ray client", 8888: "Jupyter",
                         6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB", 2375: "Docker API"}


@rule("ACR-K8S-017", "Unauthenticated service exposed outside the cluster", Severity.HIGH, "kubernetes", ["kubernetes"],
      fix="Keep it a ClusterIP Service and reach it through an authenticating proxy or VPN; if it must be public, restrict "
          "loadBalancerSourceRanges and turn on the service's own authentication.",
      references=["https://kubernetes.io/docs/concepts/services-networking/service/#publishing-services-service-types"])
def exposed_service(path, text, lines):
    info = exposed_service.info
    for doc in _docs(text, {"Service"}):
        spec = _map(doc.get("spec"))
        if spec.get("type") not in ("LoadBalancer", "NodePort"):
            continue
        # Source ranges restrict who gets in, unless one of them is everyone.
        ranges = {r.strip() for r in _strings(spec.get("loadBalancerSourceRanges"))}
        if ranges and not ranges & {"0.0.0.0/0", "::/0"}:
            continue
        for port in map(_map, _seq(spec.get("ports"))):
            nums = {p for p in (port.get("port"), port.get("targetPort")) if isinstance(p, int)}
            hit = sorted(nums & set(UNAUTHENTICATED_PORTS))
            if hit:
                name = _map(doc.get("metadata")).get("name", "")
                yield make(info, path, _at(port, "port" if port.get("port") == hit[0] else "targetPort"),
                           f"{spec['type']} Service '{name}' exposes {UNAUTHENTICATED_PORTS[hit[0]]} (port {hit[0]}).")


CREDENTIAL_KEY = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)$")
# scheme://user:password@host. The user may be empty, as Redis writes it: redis://:password@host.
CREDENTIAL_URL = re.compile(r"://[^/\s:@]*:([^/\s@]{3,})@")
# A script's $PASSWORD, or kustomize's and Kubernetes' $(PASSWORD): the value is somewhere else.
VARIABLE = re.compile(r"\$(\(\w+\)|[A-Za-z_]\w*)")


def _url_credential(value: str) -> bool:
    """A URL in `value` carries a password of its own. Each URL is judged alone: a config file or a script kept in a
    ConfigMap can hold a ${VARIABLE}, or the word "change", far from the URL that has the password."""
    return any(_literal(m.group(0)) and not VARIABLE.fullmatch(m.group(1)) for m in CREDENTIAL_URL.finditer(value))


# Where a credential is, not what it is: GOOGLE_APPLICATION_CREDENTIALS: /var/secrets/google/key.json, or a token endpoint.
# A generated key can start with a slash too, and has capitals and no file extension.
LOCATION = re.compile(r"(file://)?~?/[a-z0-9._@-]+(/[a-z0-9._@-]+)*/?|(file://)?~?/[\w.@-]+(/[\w.@-]+)*\.[A-Za-z]{2,5}|https?://\S+")


@rule("ACR-K8S-018", "Credential stored in a ConfigMap", Severity.HIGH, "secrets", ["kubernetes"],
      fix="Move it to a Secret (ideally an ExternalSecret or SealedSecret) and reference it with secretKeyRef. ConfigMaps "
          "are readable by anyone with get on configmaps and are never encrypted at rest.",
      references=["https://kubernetes.io/docs/concepts/configuration/configmap/"])
def configmap_credentials(path, text, lines):
    info = configmap_credentials.info
    for doc in _docs(text, {"ConfigMap"}):
        for key, value in _map(doc.get("data")).items():
            v = str(value or "")
            named = CREDENTIAL_KEY.search(str(key)) and len(v) >= 8 and _literal(v) and not LOCATION.fullmatch(v.strip())
            if named or _url_credential(v):
                yield make(info, path, _at(doc["data"], key),
                           f"ConfigMap '{_map(doc.get('metadata')).get('name', '')}' key '{key}' holds a credential (not shown).")


def _everyone(peer) -> bool:
    """Whether a from: entry leaves nobody out: every namespace and no label asked of the pod, or every address."""
    peer = _map(peer)
    if "namespaceSelector" in peer:
        pods = peer.get("podSelector", {})
        return all(isinstance(s, dict) and not any(s.values()) for s in (peer["namespaceSelector"], pods))
    block = _map(peer.get("ipBlock"))
    return block.get("cidr") in ("0.0.0.0/0", "::/0") and not block.get("except")


@rule("ACR-K8S-019", "NetworkPolicy allows all ingress traffic", Severity.MEDIUM, "kubernetes", ["kubernetes"],
      fix="Replace the empty ingress rule ({}) with from: selectors (podSelector / namespaceSelector) and ports for the "
          "callers that actually need access.",
      references=["https://kubernetes.io/docs/concepts/services-networking/network-policies/"])
def allow_all_ingress(path, text, lines):
    info = allow_all_ingress.info
    for doc in _docs(text, {"NetworkPolicy"}):
        spec = _map(doc.get("spec"))
        # An empty from: is no from: at all, which is everyone; a rule that lists ports is about those ports.
        empty = [r for r in _seq(spec.get("ingress")) if r is None or isinstance(r, dict) and not r.get("ports")
                 and (not r.get("from") or any(_everyone(peer) for peer in _seq(r.get("from"))))]
        if empty:
            yield make(info, path, _at_item(spec, "ingress", empty[0]),
                       f"NetworkPolicy '{_map(doc.get('metadata')).get('name', '')}' admits traffic from every pod and namespace.")


# The Pod Security baseline's "safe" sysctls: namespaced per pod and isolated from other pods on the node. Copied from
# the Pod Security Standards page (Kubernetes 1.37); a newer one shows up as a finding the reviewer can dismiss.
SAFE_SYSCTLS = frozenset({
    "kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range", "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes", "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem", "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_notsent_lowat",
})


@rule("ACR-K8S-022", "Pod sets a sysctl outside the safe set", Severity.MEDIUM, "kubernetes", ["kubernetes"],
      fix="Keep pod sysctls to the Pod Security baseline's safe set. A kernel setting that is not namespaced changes the "
          "node for every pod on it; set it on the node pool (kubelet --allowed-unsafe-sysctls or a node tuning "
          "operator) for the nodes that need it.",
      references=[PSS + "#baseline", "https://kubernetes.io/docs/tasks/administer-cluster/sysctl-cluster/"])
def unsafe_sysctls(path, text, lines):
    if is_fixture(path):
        return
    info = unsafe_sysctls.info
    for doc in _workloads(text):
        sysctls = _map(_pod_spec(doc).get("securityContext")).get("sysctls")
        for s in sysctls if isinstance(sysctls, list) else []:
            name = str((s or {}).get("name", "")) if isinstance(s, dict) else ""
            # The kubelet accepts either separator: kernel/shm_rmid_forced is kernel.shm_rmid_forced.
            if name and name.replace("/", ".") not in SAFE_SYSCTLS:
                yield make(info, path, _at(s, "name"),
                           f"{doc['kind']} '{_map(doc.get('metadata')).get('name', '')}' sets {name}.")


def _security_contexts(doc: dict):
    """(where, securityContext) for the pod and each of its containers, init and ephemeral ones included."""
    spec = _pod_spec(doc)
    if isinstance(spec.get("securityContext"), dict):
        yield "the pod", spec["securityContext"]
    for key in ("containers", "initContainers", "ephemeralContainers"):
        for c in spec.get(key) if isinstance(spec.get(key), list) else []:
            if isinstance(c, dict) and isinstance(c.get("securityContext"), dict):
                yield f"container '{c.get('name')}'", c["securityContext"]


SELINUX_TYPES = frozenset({"container_t", "container_init_t", "container_kvm_t", "container_engine_t"})


@rule("ACR-K8S-023", "SELinux label lets the container out of its confinement", Severity.HIGH, "kubernetes",
      ["kubernetes"],
      fix="Leave seLinuxOptions.type unset (or container_t); never set seLinuxOptions.user or role. A type such as "
          "spc_t (super-privileged container) or unconfined_t runs the process without SELinux confinement.",
      references=[PSS + "#baseline"])
def selinux_override(path, text, lines):
    if is_fixture(path):
        return
    info = selinux_override.info
    for doc in _workloads(text):
        for where, sc in _security_contexts(doc):
            opts = sc.get("seLinuxOptions")
            if not isinstance(opts, dict):
                continue
            bad = [f"type {opts['type']}"] if opts.get("type") not in (None, "", *SELINUX_TYPES) else []
            bad += [f"{k} {opts[k]}" for k in ("user", "role") if opts.get(k) not in (None, "")]
            if bad:
                key = "type" if bad[0].startswith("type") else bad[0].split()[0]
                yield make(info, path, _at(opts, key),
                           f"{doc['kind']} '{_map(doc.get('metadata')).get('name', '')}' sets SELinux "
                           f"{', '.join(bad)} for {where}.")


@rule("ACR-K8S-024", "Windows HostProcess container runs on the host", Severity.CRITICAL, "kubernetes", K8S,
      fix="Run the workload as an ordinary Windows container. A HostProcess container runs as a process on the node, with "
          "the node's network and file system; keep it to node agents in a namespace that enforces Pod Security "
          "privileged, and review it as you would a DaemonSet with hostPath /.",
      references=[PSS + "#baseline", "https://kubernetes.io/docs/tasks/configure-pod-container/create-hostprocess-pod/"])
def host_process(path, text, lines):
    yield from line_matches(host_process.info, path, lines, re.compile(FIELD + r"hostProcess['\"]?\s*:\s*['\"]?" + TRUE))


# Pod Security baseline (Kubernetes 1.34+): a probe or lifecycle hook may not name a host. The kubelet makes the request,
# from the node, so a host there turns the pod spec into a way to reach anything the node can reach.
PROBES = ("livenessProbe", "readinessProbe", "startupProbe")


@rule("ACR-K8S-025", "Probe or lifecycle hook sends the kubelet to another host", Severity.MEDIUM, "kubernetes",
      ["kubernetes"],
      fix="Drop `host:` from httpGet and tcpSocket handlers so the kubelet checks the pod's own IP. To check a "
          "dependency, do it inside the container with an exec probe, or in the application's own health endpoint.",
      references=[PSS + "#baseline"])
def probe_host(path, text, lines):
    if is_fixture(path):
        return
    info = probe_host.info
    for doc in _workloads(text):
        spec = _pod_spec(doc)
        for key in ("containers", "initContainers", "ephemeralContainers"):
            for c in spec.get(key) if isinstance(spec.get(key), list) else []:
                if not isinstance(c, dict):
                    continue
                handlers = [(p, c.get(p)) for p in PROBES]
                handlers += [(f"lifecycle.{h}", (c.get("lifecycle") or {}).get(h)) for h in ("postStart", "preStop")
                             if isinstance(c.get("lifecycle"), dict)]
                for where, h in handlers:
                    for kind in ("httpGet", "tcpSocket"):
                        host = (h or {}).get(kind, {}).get("host") if isinstance(h, dict) and isinstance(
                            h.get(kind), dict) else None
                        if host not in (None, ""):
                            yield make(info, path, _at(h[kind], "host"),
                                       f"Container '{c.get('name')}' {where} {kind} targets {host}.")


# Groups every request falls into. A binding to system:unauthenticated (or the user system:anonymous) answers anyone who
# can reach the API server; system:authenticated is every identity the cluster accepts, which on a managed cluster can
# be any account of the cloud provider. Kubernetes binds them only to these discovery roles itself.
PUBLIC_SUBJECTS = {("Group", "system:unauthenticated"): Severity.CRITICAL, ("User", "system:anonymous"): Severity.CRITICAL,
                   ("Group", "system:authenticated"): Severity.HIGH}
DISCOVERY_ROLES = {"system:discovery", "system:basic-user", "system:public-info-viewer"}


@rule("ACR-K8S-026", "RBAC binding grants a role to anonymous or every authenticated user", Severity.CRITICAL,
      "kubernetes", ["kubernetes"],
      fix="Bind the role to the service accounts, users or groups that need it. Kubernetes binds the public groups only to "
          "its discovery roles; anything more is open to anyone who reaches the API server, or to any identity it "
          "accepts.",
      references=["https://kubernetes.io/docs/reference/access-authn-authz/rbac/#user-facing-roles",
                  "https://kubernetes.io/docs/concepts/security/rbac-good-practices/"])
def public_binding(path, text, lines):
    if is_fixture(path):
        return
    info = public_binding.info
    for doc in _docs(text, {"RoleBinding", "ClusterRoleBinding"}):
        role = str(_map(doc.get("roleRef")).get("name", ""))
        if role in DISCOVERY_ROLES:
            continue
        for s in map(_map, _seq(doc.get("subjects"))):
            key = (str(s.get("kind")), str(s.get("name")))
            if key in PUBLIC_SUBJECTS:
                name = _map(doc.get("metadata")).get("name", "")
                yield make(info, path, _at(s, "name"),
                           f"{doc['kind']} '{name}' grants {_map(doc.get('roleRef')).get('kind', 'role')} '{role}' to "
                           f"{key[1]}.", PUBLIC_SUBJECTS[key])


@rule("ACR-K8S-027", "Service claims external IPs (CVE-2020-8554 traffic interception)", Severity.MEDIUM, "kubernetes",
      ["kubernetes"],
      fix="Use a LoadBalancer Service, or an Ingress or Gateway, for outside traffic. Any Service can claim any address in "
          "externalIPs and the nodes route that address's traffic to it; turn on the DenyServiceExternalIPs admission "
          "plugin, or a policy, so no Service can.",
      references=["https://github.com/kubernetes/kubernetes/issues/97076",
                  "https://kubernetes.io/docs/concepts/services-networking/service/#external-ips"])
def external_ips(path, text, lines):
    if is_fixture(path):
        return
    info = external_ips.info
    for doc in _docs(text, {"Service"}):
        ips = _map(doc.get("spec")).get("externalIPs")
        if isinstance(ips, list) and ips:
            yield make(info, path, _at(doc["spec"], "externalIPs"),
                       f"Service '{_map(doc.get('metadata')).get('name', '')}' claims {', '.join(map(str, ips[:3]))}"
                       f"{' and more' if len(ips) > 3 else ''}.")


@rule("ACR-K8S-028", "Long-lived service account token stored in a Secret", Severity.MEDIUM, "kubernetes", ["kubernetes"],
      fix="Let pods use the short-lived projected token the kubelet mounts, and give anything outside the cluster a token "
          "from `kubectl create token` (or the TokenRequest API) with an expiry. A kubernetes.io/service-account-token "
          "Secret never expires and is valid until the Secret is deleted.",
      references=["https://kubernetes.io/docs/concepts/security/service-accounts/#authenticating-credentials",
                  "https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/#legacy-serviceaccount-token-cleaner"])
def legacy_token_secret(path, text, lines):
    if is_fixture(path):
        return
    info = legacy_token_secret.info
    for doc in _docs(text, {"Secret"}):
        if doc.get("type") == "kubernetes.io/service-account-token":
            sa = _map(_map(doc.get("metadata")).get("annotations")).get("kubernetes.io/service-account.name", "?")
            yield make(info, path, _at(doc, "type"),
                       f"Secret '{_map(doc.get('metadata')).get('name', '')}' asks for a non-expiring token for "
                       f"service account '{sa}'.")


@rule("ACR-K8S-029", "Kubelet or API server accepts anonymous or unauthorised requests", Severity.CRITICAL, "kubernetes",
      K8S + ["shell", "dockerfile", "terraform"],
      fix="Turn anonymous access off on the kubelet (authentication.anonymous.enabled: false, --anonymous-auth=false) and "
          "use Webhook authorisation (Node,RBAC on the API server). With AlwaysAllow or anonymous kubelet access, anyone "
          "who reaches port 10250 can list pods and run commands in them.",
      references=["https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/",
                  "https://kubernetes.io/docs/reference/access-authn-authz/authorization/#authorization-modules"])
def component_open_access(path, text, lines):
    """Flags and kubeadm extraArgs (anonymous-auth true, authorization-mode AlwaysAllow), and the same settings in a
    KubeletConfiguration document."""
    info = component_open_access.info
    flags = re.compile(r"""--anonymous-auth[=\s]+['"]?true\b|--authorization-mode[=\s]+['"]?([\w,]*,)?AlwaysAllow\b"""
                       r"""|^\s*-?\s*['"]?(anonymous-auth)['"]?\s*:\s*['"]?true\b"""
                       r"""|^\s*-?\s*['"]?authorization-mode['"]?\s*:\s*['"]?([\w,]*,)?AlwaysAllow\b""")
    for f in line_matches(info, path, lines, flags):
        if not lines[f.line - 1].lstrip().startswith("#"):
            yield f
    # kubeadm v1beta4 writes extraArgs as name/value pairs, the value on the next line
    for i, line in enumerate(lines[:-1], start=1):
        name = re.match(r"""^\s*-?\s*name\s*:\s*['"]?(anonymous-auth|authorization-mode)['"]?\s*$""", line)
        value = re.match(r"""^\s*value\s*:\s*['"]?([\w,]+)""", lines[i])
        if name and value and (value.group(1) == "true" if name.group(1) == "anonymous-auth"
                               else "AlwaysAllow" in value.group(1).split(",")):
            yield make(info, path, i + 1)
    for doc in _docs(text, {"KubeletConfiguration"}):
        authn = _map(doc.get("authentication"))
        authz = _map(doc.get("authorization"))
        if isinstance(authn.get("anonymous"), dict) and authn["anonymous"].get("enabled") is True:
            yield make(info, path, _at(authn["anonymous"], "enabled"),
                       "KubeletConfiguration enables anonymous requests.")
        if authz.get("mode") == "AlwaysAllow":
            yield make(info, path, _at(authz, "mode"),
                       "KubeletConfiguration authorises every request (AlwaysAllow).")
