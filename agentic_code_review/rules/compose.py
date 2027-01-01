"""Docker Compose rules: the same container risks as Kubernetes, in the files teams run on laptops and single hosts."""
from __future__ import annotations

import re

from ..models import Severity
from .base import line_matches, make, rule
from .kubernetes import BASELINE_CAPS, ESCAPE_CAPS, RDMA_CAPS, UNAUTHENTICATED_PORTS

COMPOSE = ["compose"]
COMPOSE_REF = "https://docs.docker.com/reference/compose-file/services/"


@rule("ACR-COMPOSE-001", "Compose service runs privileged or shares a host namespace", Severity.CRITICAL, "container",
      COMPOSE,
      fix="Remove privileged: true and network_mode/pid/ipc: host; add only the specific capability the service needs with cap_add.",
      references=[COMPOSE_REF])
def compose_privileged(path, text, lines):
    # Compose reads True, TRUE and a quoted "true" as true as well.
    pat = re.compile(r"^\s*privileged\s*:\s*['\"]?(true|True|TRUE)\b|^\s*(network_mode|pid|ipc)\s*:\s*['\"]?host\b")
    yield from line_matches(compose_privileged.info, path, lines, pat)


@rule("ACR-COMPOSE-002", "Compose service mounts the Docker socket or a sensitive host path", Severity.HIGH, "container",
      COMPOSE,
      fix="Don't mount /var/run/docker.sock (it is root on the host) or host system directories; use named volumes, "
          "and a socket proxy with an allow-list if a tool truly needs the Docker API.",
      references=["https://docs.docker.com/engine/security/#docker-daemon-attack-surface"])
def compose_host_mount(path, text, lines):
    # The directory the socket is in brings the socket with it.
    host = r"(/|(/var/run/docker\.sock|/run/docker\.sock|(/var)?/run|/run/containerd/containerd\.sock|/etc|/root|/home|/proc|/sys)/?)"
    # The source may be a variable's default: ${DOCKER_SOCK:-/var/run/docker.sock}:/var/run/docker.sock.
    host = rf"""['"]?(\$\{{\w+:?-{host}\}}|{host})"""
    # source:target. A path alone is a place in the container (an anonymous volume, a tmpfs), not on the host.
    # The short form is an item of a block list or of a list on one line: volumes: [./data:/data, /:/host].
    pat = re.compile(rf"""^\s*-\s*{host}:|^\s*volumes\s*:\s*\[\s*([^\]#]*,\s*)?{host}:"""
                     rf"""|^\s*(-\s+)?source\s*:\s*{host}['"]?\s*(#.*)?$|^\s*-\s*\{{([^#]*,)?\s*source\s*:\s*{host}['"]?\s*[,}}]""")
    yield from line_matches(compose_host_mount.info, path, lines, pat)


def _has_sibling(lines: list[str], line: int, key: str) -> bool:
    """True if the mapping that the 1-based `line` belongs to also has `key`."""
    depth = len(lines[line - 1]) - len(lines[line - 1].lstrip())
    for step in (-1, 1):
        i = line - 1 + step
        while 0 <= i < len(lines):
            stripped = lines[i].lstrip()
            here = len(lines[i]) - len(stripped)
            if stripped and not stripped.startswith("#"):
                if here < depth:
                    break
                if here == depth and re.match(rf"{key}\s*:", stripped):
                    return True
            i += step
    return False


DEFAULT = re.compile(r"\$\{\w+:?-([^{}]*)\}")


def _with_defaults(value: str) -> str:
    """The value as it is when nothing sets its variables: nginx:${TAG:-latest} is nginx:latest. A default may hold
    another variable with one of its own."""
    for _ in range(3):
        value = DEFAULT.sub(r"\1", value)
    return value


@rule("ACR-COMPOSE-003", "Compose image not pinned (latest or no tag)", Severity.MEDIUM, "container", COMPOSE,
      fix="Pin each image to a version tag, ideally with its digest (image: postgres:16.4@sha256:...).",
      references=[COMPOSE_REF])
def compose_image_pin(path, text, lines):
    info = compose_image_pin.info
    pat = re.compile(r"""^\s*image\s*:\s*(?:&\S+\s+)?['"]?([^'"\s#]+)""")          # &name: a YAML anchor on the value
    for f in line_matches(info, path, lines, pat):
        ref = pat.match(lines[f.line - 1]).group(1)
        image = _with_defaults(ref)
        name = image.rsplit("/", 1)[-1]
        if "@sha256:" in ref or ref.startswith("*") or not name.endswith(":latest") and (":" in name or "$" in image):
            continue
        if _has_sibling(lines, f.line, "build"):       # the name this service's own build is tagged with
            continue
        f.detail = f"Image '{ref}' can change between pulls."
        yield f


# Databases have passwords, but exposing them to every network is still how most get breached.
EXPOSED_PORTS = {**UNAUTHENTICATED_PORTS, 5432: "PostgreSQL", 3306: "MySQL", 1433: "SQL Server", 5672: "RabbitMQ",
                 9092: "Kafka", 2379: "etcd"}


@rule("ACR-COMPOSE-004", "Compose publishes a database or unauthenticated port on all interfaces", Severity.HIGH,
      "container", COMPOSE,
      fix="Bind to loopback (\"127.0.0.1:6379:6379\"), or drop ports: and let other services reach it over the Compose network. "
          "Docker publishes ports through its own firewall rules, so host firewalls such as ufw do not block them.",
      references=["https://docs.docker.com/engine/network/packet-filtering-firewalls/"])
def compose_exposed_port(path, text, lines):
    info = compose_exposed_port.info
    for i, line in enumerate(lines, start=1):
        code = re.sub(r"(^|\s)#.*$", "", line)
        flow = re.match(r"^\s*ports\s*:\s*\[(.*)\]\s*$", code)
        item = re.match(r"^\s*-\s*(\S+)\s*$", code)
        for ip, targets in map(_published, flow.group(1).split(",") if flow else [item.group(1)] if item else _long_port(lines, i)):
            hit = [t for t in targets if t in EXPOSED_PORTS]
            if hit and ip in ("", "0.0.0.0", "[::]", "::"):
                yield make(info, path, i, f"{EXPOSED_PORTS[hit[0]]} (port {hit[0]}) is published on every interface of the host.")


PORT = re.compile(r"(?:(?P<ip>\[?[0-9a-fA-F.:]*\]?|\$\{?\w+\}?):)?(\d+(-\d+)?|\$\{?\w+\}?):(?P<first>\d+)(-(?P<last>\d+))?(/\w+)?")


def _published(item: str) -> tuple[str, range]:
    """The address and the container ports of a short-syntax entry; ("", no ports) for anything else."""
    item = re.sub(r"\$\{\w+:?-([^}]*)\}", r"\1", item.strip().strip("'\""))      # "${REDIS_PORT:-6379}:6379": the default
    m = PORT.fullmatch(item)
    if not m:
        return "", range(0)
    first = int(m.group("first"))
    return m.group("ip") or "", range(first, min(int(m.group("last") or first), 65535) + 1)


def _long_port(lines: list[str], i: int) -> list[str]:
    """The long syntax (target:, published:, host_ip: on lines of their own) at its target: line, as a short entry."""
    if flow := re.match(r"^\s*-\s*\{(.*)\}\s*(#.*)?$", lines[i - 1]):                    # or {target: 6379, published: 6379}
        return _short(dict(re.findall(r"(?:^|,)\s*(target|published|host_ip)\s*:\s*['\"]?([^\s'\",]+)", flow.group(1))))
    if not re.match(r"^\s*(-\s+)?target\s*:\s*['\"]?\d+['\"]?\s*(#.*)?$", lines[i - 1]):
        return []
    indent = [len(l) - len(l.lstrip(" -")) if l.strip() and not l.lstrip().startswith("#") else None for l in lines]
    start = end = i - 1
    while start > 0 and not lines[start].lstrip().startswith("-") and indent[start - 1] in (None, indent[i - 1]):
        start -= 1
    while end + 1 < len(lines) and indent[end + 1] in (None, indent[i - 1]) and not lines[end + 1].lstrip().startswith("-"):
        end += 1
    entry = dict(re.findall(r"^[\s-]*(target|published|host_ip)\s*:\s*['\"]?([^\s'\"#]+)", "\n".join(lines[start:end + 1]), re.M))
    return _short(entry)


def _short(entry: dict[str, str]) -> list[str]:
    return [f"{entry.get('host_ip', '0.0.0.0')}:{entry['published']}:{entry['target']}"] if {"published", "target"} <= entry.keys() else []


@rule("ACR-COMPOSE-005", "Compose service adds a dangerous Linux capability", Severity.HIGH, "container", COMPOSE,
      fix="Remove it from cap_add; add `cap_drop: [ALL]` and back only what the process needs (rarely more than "
          "NET_BIND_SERVICE). SYS_ADMIN, NET_ADMIN, SYS_PTRACE and the like are each a known way out of the container.",
      references=[COMPOSE_REF + "#cap_add", "https://man7.org/linux/man-pages/man7/capabilities.7.html"])
def compose_capabilities(path, text, lines):
    info = compose_capabilities.info

    def check(i: int, item: str):
        names = [n.strip().strip("'\"").upper().removeprefix("CAP_") for n in item.strip().strip("[]").split(",")]
        names = [n for n in names if re.fullmatch(r"[A-Z_]+", n) and n not in BASELINE_CAPS]
        if names:
            sev = Severity.HIGH if set(names) & ESCAPE_CAPS else Severity.LOW if set(names) <= RDMA_CAPS else Severity.MEDIUM
            return make(info, path, i, f"Adds {', '.join(names)}.", sev)

    in_add = False
    for i, line in enumerate(lines, start=1):
        code = line.split("#", 1)[0]
        head = re.match(r"^\s*cap_add\s*:(.*)$", code)
        if head:
            in_add = True
            if (f := check(i, head.group(1))):
                yield f
            continue
        if in_add:
            item = re.match(r"^\s*-\s*(.*)$", code)
            if item:
                if (f := check(i, item.group(1))):
                    yield f
            elif code.strip():
                in_add = False


@rule("ACR-COMPOSE-006", "Compose service turns off seccomp, AppArmor, SELinux or the /proc masks", Severity.HIGH,
      "container", COMPOSE,
      fix="Remove the security_opt entry. Docker's default seccomp and AppArmor profiles block the syscalls most escapes "
          "use; if one call is missing, write a profile that allows it (seccomp=./profile.json) rather than unconfined.",
      references=[COMPOSE_REF + "#security_opt", "https://docs.docker.com/engine/security/seccomp/"])
def compose_unconfined(path, text, lines):
    pat = re.compile(r"""^\s*(-\s*|security_opt\s*:\s*\[.*)['"]?(seccomp|apparmor|systempaths)[:=]unconfined\b"""
                     r"""|^\s*(-\s*|security_opt\s*:\s*\[.*)['"]?label[:=]disable\b""")
    yield from line_matches(compose_unconfined.info, path, lines, pat)
