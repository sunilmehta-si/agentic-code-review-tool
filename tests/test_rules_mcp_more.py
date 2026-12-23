import json
import unittest

from agentic_code_review.rules.base import run_rules

MCP = {"mcp-config"}


def details(args):
    cfg = json.dumps({"mcpServers": {"gh": {"command": "docker", "args": args}}}, indent=2)
    return [f.detail for f in run_rules(".mcp.json", cfg, MCP) if f.rule_id == "ACR-MCP-003"]


def rule_ids(path, text, kinds):
    return {f.rule_id for f in run_rules(path, text, kinds)}


class ConfigShapes(unittest.TestCase):
    def test_comments_and_trailing_commas_do_not_hide_the_servers(self):
        cfg = ('{\n  // shared by the team\n  "servers": {\n    "docs": {  /* https://mcp.corp */\n      "command": "npx",\n'
               '      "args": ["-y", "docs-mcp", "--base", "https://docs.corp//x"],\n    },\n  },\n}\n')
        self.assertEqual([(f.rule_id, f.line) for f in run_rules(".vscode/mcp.json", cfg, MCP)], [("ACR-MCP-001", 4)])

    def test_a_file_of_another_shape_is_read_without_failing(self):
        for cfg in ({"mcp": ["a"]}, {"mcpServers": ["a"]}, {"servers": {"a": "npx", "b": None}},
                    {"mcpServers": {"a": {"command": "x", "args": 5, "env": ["TOKEN=x"], "headers": "none"}}}):
            self.assertEqual(rule_ids("mcp-results.json", json.dumps(cfg), MCP), set(), cfg)
        for permissions in (["Read"], {"allow": True}, {"allow": ["Bash(:x)"], "additionalDirectories": 1}, "all"):
            self.assertEqual(rule_ids(".claude/settings.json", json.dumps({"permissions": permissions}), {"agent-settings"}),
                             set(), permissions)


class McpHostAccess(unittest.TestCase):
    IMAGE = "ghcr.io/github/github-mcp-server@sha256:" + "a" * 64

    def test_docker_socket_and_host_namespaces(self):
        self.assertEqual(details(["run", "-i", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock", self.IMAGE]),
                         ["Server 'gh' is given the host's Docker socket access."])
        self.assertEqual(details(["run", "--mount", "type=bind,source=/run/docker.sock,target=/s", self.IMAGE]),
                         ["Server 'gh' is given the host's Docker socket access."])
        self.assertEqual(details(["run", "--network=host", self.IMAGE]), ["Server 'gh' is given --network=host access."])
        self.assertEqual(details(["run", "--pid", "host", self.IMAGE]), ["Server 'gh' is given --pid host access."])

    def test_a_key_in_a_plain_http_url_is_not_repeated_in_the_finding(self):
        key = "Zx81kQ" + "0pLm77"
        cfg = json.dumps({"mcpServers": {"r": {"url": f"http://ops:{key}@mcp.corp/sse?api_key={key}"}}}, indent=2)
        found = [f for f in run_rules(".mcp.json", cfg, MCP) if f.rule_id == "ACR-MCP-003"]
        self.assertEqual([(f.line, f.detail) for f in found], [(4, "Server 'r' talks to http://mcp.corp/sse without TLS.")])

    def test_a_contained_server_is_quiet(self):
        self.assertEqual(details(["run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "-v", "./repo:/work",
                                  "--network", "bridge", self.IMAGE]), [])
