import json
import unittest

from agentic_code_review.rules.base import run_rules

MCP = {"mcp-config"}


def details(args):
    cfg = json.dumps({"mcpServers": {"gh": {"command": "docker", "args": args}}}, indent=2)
    return [f.detail for f in run_rules(".mcp.json", cfg, MCP) if f.rule_id == "ACR-MCP-003"]


class McpHostAccess(unittest.TestCase):
    IMAGE = "ghcr.io/github/github-mcp-server@sha256:" + "a" * 64

    def test_docker_socket_and_host_namespaces(self):
        self.assertEqual(details(["run", "-i", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock", self.IMAGE]),
                         ["Server 'gh' is given the host's Docker socket access."])
        self.assertEqual(details(["run", "--mount", "type=bind,source=/run/docker.sock,target=/s", self.IMAGE]),
                         ["Server 'gh' is given the host's Docker socket access."])
        self.assertEqual(details(["run", "--network=host", self.IMAGE]), ["Server 'gh' is given --network=host access."])
        self.assertEqual(details(["run", "--pid", "host", self.IMAGE]), ["Server 'gh' is given --pid host access."])

    def test_a_contained_server_is_quiet(self):
        self.assertEqual(details(["run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "-v", "./repo:/work",
                                  "--network", "bridge", self.IMAGE]), [])
