import time
import unittest

from agentic_code_review.rules.base import run_rules
from tests.helpers import ids

C = {"compose"}


def service(body: str) -> str:
    return "services:\n  app:\n    image: nginx:1.29\n" + body


class ComposePrivileged(unittest.TestCase):
    def found(self, body):
        return "ACR-COMPOSE-001" in ids("compose.yaml", service(body), C)

    def test_true_in_the_other_spellings_compose_accepts(self):
        for value in ("True", "TRUE", '"true"', "'true'", "true  # for the GPU"):
            self.assertTrue(self.found(f"    privileged: {value}\n"), value)
        for value in ("false", "False", '"false"', "${PRIVILEGED:-false}", "truely"):
            self.assertFalse(self.found(f"    privileged: {value}\n"), value)


class ComposeCapabilities(unittest.TestCase):
    def found(self, src):
        return [(f.line, f.severity.name, f.detail) for f in run_rules("compose.yaml", src, C)
                if f.rule_id == "ACR-COMPOSE-005"]

    def test_escape_capabilities_are_high_in_either_list_form(self):
        self.assertEqual(self.found(service("    cap_add: [SYS_ADMIN, CHOWN]\n")), [(4, "HIGH", "Adds SYS_ADMIN.")])
        self.assertEqual(self.found(service("    cap_add:\n      - CAP_SYS_PTRACE\n      - SYS_TIME\n      - IPC_LOCK\n")),
                         [(5, "HIGH", "Adds SYS_PTRACE."), (6, "MEDIUM", "Adds SYS_TIME."), (7, "LOW", "Adds IPC_LOCK.")])

    def test_an_anchored_list_and_one_over_several_lines(self):
        for body, line in (("    cap_add: &caps [SYS_ADMIN, CHOWN]\n", 4), ("    cap_add: &caps\n      - SYS_ADMIN\n", 5), ("    cap_add: [\n      CHOWN,\n      SYS_ADMIN,\n    ]\n", 6),
                           ("    cap_add:\n      [SYS_ADMIN]\n", 5), ("    cap_add:\n      - &admin SYS_ADMIN\n", 5)):
            self.assertEqual(self.found(service(body)), [(line, "HIGH", "Adds SYS_ADMIN.")], body)
        self.assertEqual(self.found(service("    cap_add: &caps [\n      CHOWN,\n    ]\n    cap_drop: [\n      SYS_ADMIN,\n    ]\n    labels:\n      - SYS_ADMIN\n")), [])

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


class ComposePublishedPorts(unittest.TestCase):
    def found(self, body):
        return [(f.line, f.detail.split(" is ")[0]) for f in run_rules("compose.yaml", service(body), C) if f.rule_id == "ACR-COMPOSE-004"]

    def test_flow_lists_defaults_and_ranges(self):
        redis = "Redis (port 6379)"
        self.assertEqual(self.found('    ports: ["8080:80", "6379:6379"]\n'), [(4, redis)])
        for item in ('"${REDIS_PORT:-6379}:6379"', "$REDIS_PORT:6379", "6379-6380:6379-6380", "${BIND:-0.0.0.0}:6379:6379/tcp"):
            self.assertEqual(self.found(f"    ports:\n      - {item}  # cache\n"), [(5, redis)], item)

    def test_the_long_syntax(self):
        self.assertEqual(self.found("    ports:\n      - target: 80\n        published: 8080\n      - name: db\n        target: 5432\n"
                                    "        published: \"5432\"\n        protocol: tcp\n"), [(8, "PostgreSQL (port 5432)")])

    def test_the_long_syntax_on_one_line(self):
        for item in ("{target: 6379, published: 6379}", "{ published: '16379', target: 6379, protocol: tcp }", "{target: 6379, published: 1, host_ip: 0.0.0.0}"):
            self.assertEqual(self.found(f"    ports:\n      - {item}\n"), [(5, "Redis (port 6379)")], item)
        for item in ("{target: 6379}", "{target: 6379, published: 6379, host_ip: 127.0.0.1}", "{target: 8080, published: 6379}"):
            self.assertEqual(self.found(f"    ports:\n      - {item}\n"), [], item)

    def test_loopback_unpublished_and_other_ports_are_quiet(self):
        for body in ('    ports: ["127.0.0.1:6379:6379"]\n', "    ports:\n      - ${BIND:-127.0.0.1}:6379:6379\n",
                     "    ports:\n      - ${BIND}:6379:6379\n", "    ports:\n      - 6379\n", "    expose: ['6379']\n",
                     "    ports:\n      - target: 6379\n        published: 6379\n        host_ip: 127.0.0.1\n      - target: 80\n"
                     "        published: 80\n", "    ports:\n      - target: 6379\n",
                     "    volumes:\n      - type: volume\n        source: x\n        target: /data\n"):
            self.assertEqual(self.found(body), [], body)


class ComposeImagePin(unittest.TestCase):
    def found(self, src):
        return [(f.line, f.detail) for f in run_rules("compose.yaml", src, C) if f.rule_id == "ACR-COMPOSE-003"]

    def test_the_name_given_to_a_service_s_own_build_is_not_pulled(self):
        src = ("services:\n  app:\n    build:\n      context: .\n    image: myapp\n  web:\n    image: web:latest\n\n"
               "    # the front end\n    build: ./web\n  db:\n    image: postgres\n")
        self.assertEqual(self.found(src), [(12, "Image 'postgres' can change between pulls.")])

    def test_an_anchored_image_is_read_after_the_anchor(self):
        src = ("services:\n  a:\n    image: &app apache/airflow:3.1.0\n  b:\n    image: *app\n  c:\n    image: &db postgres\n")
        self.assertEqual(self.found(src), [(7, "Image 'postgres' can change between pulls.")])

    def test_a_variable_s_default_is_the_image_when_nothing_sets_it(self):
        for image in ("nginx:${TAG:-latest}", "nginx:${TAG-latest}", "${IMAGE:-nginx}", "'${IMAGE:-xprobe/xinference:latest}'",
                      "${REGISTRY:-docker.io}/team/nginx:${TAG:-latest}", "${IMAGE:-nginx:${TAG:-latest}}", "${REGISTRY}/nginx:latest"):
            src = f"services:\n  a:\n    image: {image}\n"
            self.assertEqual(self.found(src), [(3, f"Image '{image.strip(chr(39))}' can change between pulls.")], image)
        for image in ("nginx:${TAG:-1.29}", "nginx:${TAG}", "${IMAGE}", "${IMAGE:-nginx:1.29}", "${IMAGE:?set it}", "${REGISTRY:-docker.io}/nginx:1.29",
                      "nginx:${TAG:-latest}@sha256:" + "a" * 64):
            self.assertEqual(self.found(f"services:\n  a:\n    image: {image}\n"), [], image)


class LongFiles(unittest.TestCase):
    def test_thousands_of_lines_at_one_indentation(self):
        for line in ("    image: nginx:1.29\n", "    image: nginx\n", "    target: 6379\n"):
            start = time.perf_counter()
            run_rules("compose.yaml", "services:\n  a:\n" + line * 15_000, C)
            self.assertLess(time.perf_counter() - start, 10, line)                 # took a minute


class ComposeHostMount(unittest.TestCase):
    def found(self, body):
        return "ACR-COMPOSE-002" in ids("compose.yaml", service(body), C)

    def test_a_path_alone_is_in_the_container_not_on_the_host(self):
        for body in ("    volumes:\n      - /home\n", "    tmpfs:\n      - /root\n", "    command:\n      - ls\n      - /\n",
                     "    volumes:\n      - /etc/localtime:/etc/localtime:ro\n      - ${DATA:-./data}:/data\n"):
            self.assertFalse(self.found(body), body)

    def test_the_socket_or_a_host_directory_in_any_spelling(self):
        for body in ("    volumes:\n      - ${DOCKER_SOCK:-/var/run/docker.sock}:/var/run/docker.sock\n",
                     "    volumes:\n      - \"/etc/:/host/etc:ro\"\n", "    volumes:\n      - /:/host\n",
                     "    volumes:\n      - source: /  # the whole node\n        target: /host\n        type: bind\n"):
            self.assertTrue(self.found(body), body)

    def test_the_whole_run_directory_holds_the_socket(self):
        for source in ("/var/run", "/run", "/var/run/"):
            self.assertTrue(self.found(f"    volumes:\n      - {source}:/var/run:ro\n"), source)
        for source in ("/var/run/app", "/run/postgresql", "./run"):
            self.assertFalse(self.found(f"    volumes:\n      - {source}:/var/run\n"), source)

    def test_the_long_syntax_on_one_line(self):
        for item in ("{type: bind, source: /, target: /host}", "{ source: '/var/run/docker.sock', type: bind, target: /s }", "{type: bind, target: /h, source: /etc}"):
            self.assertTrue(self.found(f"    volumes:\n      - {item}\n"), item)
        for item in ("{type: bind, source: ./etc, target: /etc}", "{type: volume, source: data, target: /root}", "{type: bind, source: /etc/app, target: /etc/app}"):
            self.assertFalse(self.found(f"    volumes:\n      - {item}\n"), item)

    def test_volumes_written_as_a_list_on_one_line(self):
        for body in ("    volumes: [/var/run/docker.sock:/var/run/docker.sock]\n",
                     "    volumes: ['./data:/data', \"/var/run/docker.sock:/var/run/docker.sock:ro\"]  # for the agent\n",
                     "    volumes: [ /:/host:ro ]\n", "    volumes: [pgdata:/var/lib/postgresql/data, /etc:/host/etc]\n"):
            self.assertTrue(self.found(body), body)
        for body in ("    volumes: [./data:/data, pgdata:/var/lib/postgresql/data]\n", "    volumes: [/etc/localtime:/etc/localtime:ro]\n",
                     "    volumes: [data:/root, /home]\n", "    command: [ls, /]\n", "    volumes: []  # was [/:/host]\n"):
            self.assertFalse(self.found(body), body)
