"""Direct positive and negative tests for rules that were previously only exercised through the demo project."""
import time
import unittest

from agentic_code_review.agent.redact import redact
from tests.helpers import ids

PY = {"app", "lang:python"}
JS = {"app", "lang:javascript"}
K8S = {"kubernetes"}
DF = {"dockerfile"}
GHA = {"github-actions"}
TF = {"terraform"}


class SecretCoreRules(unittest.TestCase):
    def test_a_long_dotted_or_hyphenated_line_is_read_in_linear_time(self):
        # path data, version lists and encoded blobs run to the engine's 20,000-character limit
        for unit in ("a.", "9-", "token."):
            start = time.monotonic()
            ids("data.txt", unit * (20_000 // len(unit)) + "\n", set())
            self.assertLess(time.monotonic() - start, 2, unit)


    # Built from parts so the repository's own pre-commit secret scan doesn't flag the fixtures.
    VALUE = "Tr0ub4dor" + "&3xyz"

    def test_a_password_under_a_quoted_key_an_annotation_or_a_go_assignment(self):
        for path, line in (("config.json", '  "pass' + 'word": "%s",'), ("a.py", 'os.environ["API_' + 'KEY"] = "%s"'),
                           ("a.go", 'api' + 'Token := "%s"'), ("a.py", 'pass' + 'word: str = "%s"'),
                           ("a.ts", 'const api' + 'Key: string | undefined = "%s"'), ("a.rb", ':pass' + 'word => "%s"')):
            self.assertEqual(ids(path, line % self.VALUE + "\n", set()), ["ACR-SEC-002"], line)

    def test_a_setting_first_on_the_line_does_not_hide_the_password_after_it(self):
        line = 'connect(token_name="ci-deploy", pass' + f'word="{self.VALUE}")\n'
        self.assertEqual(ids("a.py", line, PY), ["ACR-SEC-002"])

    def test_quoted_keys_that_hold_settings_masks_or_text_are_not_secrets(self):
        for line in ('"tokenizer_class": "LlamaTokenizerFast"', '"token": "token_id:9707"', '"next_page_token": "67890fghij"',
                     '"api_key": "sk-...xyz123"', '"@aws-sdk/token-providers": "3.1150.0"', '"tokensPerSecond": "Tokens/sec"',
                     '"tokenExpired": "\u4ee4\u724c\u5df2\u8fc7\u671f\u8bf7\u91cd\u65b0"', "ok ? 'token.saved' : 'token.updateFailed'",
                     "'image_pull_secrets': 'list[V1LocalObjectReference]'"):
            self.assertEqual(ids("a.json", line + "\n", set()), [], line)


    def test_a_secret_key_with_a_keys_value_is_reported(self):
        value = "k39fJ2mQ8z" + "Lp0vTx7#w"
        for line in (f'SECRET_KEY = "{value}"', f'app.secret_key = "{value}"', f"  secretKey: '{value}',",
                     f'"AWS_SECRET_KEY": "{value}"'):
            self.assertEqual(ids("settings.py", line + "\n", set()), ["ACR-SEC-002"], line)
        # the name of a key in a Secret, a reference to one, or a variable
        for quiet in ("tls.crt", "postgresPassword", "db-password-2024", "DJANGO_SECRET_KEY_V2", "changeme-in-production-2024",
                      "arn:aws:secretsmanager:eu-west-1:123456789012:secret:App-Q2w3"):
            self.assertEqual(ids("settings.py", f'secretKey: "{quiet}"\n', set()), [], quiet)
        self.assertEqual(ids("settings.py", f'tokenKey = "{value}"\n', set()), [])

    HEADER = "-----BEGIN RSA PRIVATE " + "KEY-----"
    BODY = "MIIEpAIBAAKCAQEAx7Kq2mN9pL4rT8vW1yZ3" * 2

    def test_a_private_key_is_reported_with_its_body_wherever_it_is(self):
        for src in (f"{self.HEADER}\n{self.BODY}\n", f'{{"private_key": "{self.HEADER}\\n{self.BODY}"}}\n',
                    f'key := "{self.HEADER}\\n" +\n\t"{self.BODY}\\n"\n',
                    f"{self.HEADER}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n{self.BODY}\n"):
            self.assertIn("ACR-SEC-001", ids("k", src, set()), src)

    def test_a_key_header_alone_and_the_aws_documentation_key_are_not_credentials(self):
        for src in (f'placeholder="{self.HEADER}"\n', f"pem.replace(/{self.HEADER}/, '')\n",
                    f'"private_key": "{self.HEADER}\\nREDACTED\\n"\n', f"{self.HEADER}\n...\n",
                    'id: AKIAIOSFODNN7' + 'EXAMPLE\n'):
            self.assertEqual(ids("a.ts", src, set()), [], src)

    def test_a_token_spelled_in_words_is_not_one(self):
        for src in ("SLACK_BOT_TOKEN=xox" + "b-your-bot-token", "token: xox" + "b-YOUR-TOKEN-HERE", "KEY=sk-ant-" + "your-api-key-goes-right-here",
                    "KEY=sk-ant-api03-" + "your-key-here-0123456789", '<a href="/s' + 'k-podmienky-pouzivania-sluzby-a-ochrana-udajov">',
                    ".s" + "k-estimator-doc-link-container-label {"):
            self.assertNotIn("ACR-SEC-001", ids("README.md", src + "\n", set()), src)
        for src in ("xoxb-" + "123456789012-" + "abcDEFghiJKL", "sk-" + "proj-" + "aB3dE5gH7j" * 4, "sk-" + "or-v1-" + "0a1b2c3d" * 8,
                    "sk-ant-" + "api03-" + "k9Qz_-w2Xy" * 4, "xox" + "b-your-bot-token or " + "xoxp-" + "123456789012-" + "abcDEFghiJKL"):
            self.assertIn("ACR-SEC-001", ids("README.md", f"token {src}\n", set()), src)


class TokenBoundaries(unittest.TestCase):
    AWS = "AK" + "IA" + "Q3EGR7ZN2KLM4XYT"
    TOKENS = (AWS, "gh" + "p_" + "Ab1" * 12, "xo" + "xb-" + "1234567890" + "-AbCd", "AI" + "za" + "Sy4x" * 8 + "Q9x", "h" + "f_" + "Ab1" * 11,
              "sk-" + "ant-" + "Ab1" * 8, "np" + "m_" + "Ab1" * 12, "gl" + "pat-" + "Ab1" * 7, "s" + "k_live_" + "Ab1" * 6)

    def test_a_token_after_an_escape_or_beside_an_underscore(self):
        for token in self.TOKENS:
            for before, after in (("\\n", '"'), ("\\t", "\\n"), ("\\u003d", '"'), ("?k%3D", "&"), ("_", ".")):
                line = f'"text{before}{token}{after}'
                self.assertEqual(ids("log.json", line + "\n", set()), ["ACR-SEC-001"], (token[:4], before))
                self.assertNotIn(token, redact(line), (token[:4], before))       # and no model provider is sent it

    def test_a_hash_or_a_name_that_holds_the_prefix_is_not_a_token(self):
        for text in ("x" + self.AWS, self.AWS + "7", "7" + self.TOKENS[1], "\\x" + self.AWS, "task-" + "3-management-and-scheduling-overview-page",
                     "asset_task-" + "9f2-container-id-layout-wrapper-inner", "AK" + "IAIOSFODNN7" + "EXAMPLE_KEY", "load_hf_checkpoint_into_vllm_engine_v2"):
            self.assertEqual(ids("a.txt", text + "\n", set()), [], text[:8])


class AppCoreRules(unittest.TestCase):
    def test_tls_verification_off(self):
        self.assertIn("ACR-APP-005", ids("a.py", "requests.get(url, verify=False)\n", PY))
        self.assertIn("ACR-APP-005", ids("a.js", "new https.Agent({ rejectUnauthorized: false });\n", JS))
        self.assertNotIn("ACR-APP-005", ids("a.py", "requests.get(url, verify='/etc/ssl/ca.pem')\n", PY))

    def test_debug_mode(self):
        self.assertIn("ACR-APP-006", ids("app.py", "app.run(host='0.0.0.0', debug=True)\n", PY))
        self.assertIn("ACR-APP-006", ids("settings.py", "DEBUG = True\n", PY))
        self.assertNotIn("ACR-APP-006", ids("settings.py", "DEBUG = env.bool('DEBUG', default=False)\n", PY))


class AiCoreRules(unittest.TestCase):
    def test_provider_key_in_browser(self):
        js_ai = JS | {"ai-code"}
        self.assertIn("ACR-AI-006", ids("c.js", "const client = new OpenAI({ dangerouslyAllowBrowser: true });\n", js_ai))
        self.assertIn("ACR-AI-006", ids("c.ts", "const key = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\n",
                                        {"app", "lang:typescript"}))
        self.assertNotIn("ACR-AI-006", ids("c.js", "const key = process.env.OPENAI_API_KEY;\n", JS))


class McpCoreRules(unittest.TestCase):
    def test_plain_http_and_broad_access(self):
        mcp = {"mcp-config"}
        self.assertIn("ACR-MCP-003", ids(".mcp.json", '{"mcpServers": {"r": {"url": "http://mcp.example.com/sse"}}}', mcp))
        self.assertIn("ACR-MCP-003", ids(".mcp.json", '{"mcpServers": {"fs": {"command": "mcp-fs", "args": ["/"]}}}', mcp))
        local = '{"mcpServers": {"r": {"url": "http://localhost:8080/sse"}, "fs": {"command": "mcp-fs", "args": ["./docs"]}}}'
        self.assertNotIn("ACR-MCP-003", ids(".mcp.json", local, mcp))


class KubernetesCoreRules(unittest.TestCase):
    def test_dangerous_capabilities(self):
        self.assertIn("ACR-K8S-004", ids("p.yaml", "capabilities:\n  add: [\"SYS_ADMIN\"]\n", K8S))
        self.assertIn("ACR-K8S-004", ids("p.yaml", "capabilities:\n  add:\n    - NET_ADMIN\n", K8S))
        self.assertNotIn("ACR-K8S-004", ids("p.yaml", "capabilities:\n  drop: [\"ALL\"]\n  add: [\"NET_BIND_SERVICE\"]\n", K8S))

    def test_runs_as_root(self):
        self.assertIn("ACR-K8S-006", ids("p.yaml", "securityContext:\n  runAsUser: 0\n", K8S))
        self.assertIn("ACR-K8S-006", ids("p.yaml", "securityContext:\n  runAsNonRoot: false\n", K8S))
        self.assertNotIn("ACR-K8S-006", ids("p.yaml", "securityContext:\n  runAsUser: 10001\n", K8S))


class DockerfileCoreRules(unittest.TestCase):
    def _df(self, line):
        return ids("Dockerfile", f"FROM python:3.12-slim\n{line}\nUSER 10001\n", DF)

    def test_add_remote_url(self):
        self.assertIn("ACR-DOCKER-004", self._df("ADD https://example.com/tool.tgz /opt/"))
        self.assertNotIn("ACR-DOCKER-004", self._df("ADD vendor.tgz /opt/"))

    def test_secret_in_env_or_arg(self):
        self.assertIn("ACR-DOCKER-005", self._df("ENV API_TOKEN=abc123"))
        self.assertIn("ACR-DOCKER-005", self._df("ARG NPM_TOKEN=xyz"))
        self.assertNotIn("ACR-DOCKER-005", self._df("ENV PORT=8080"))

    def test_package_cache_and_sudo(self):
        self.assertIn("ACR-DOCKER-006", self._df("RUN apt-get update && apt-get install -y curl"))
        self.assertIn("ACR-DOCKER-006", self._df("RUN apk add sudo && rm -rf /var/lib/apt/lists/*"))
        self.assertNotIn("ACR-DOCKER-006", self._df("RUN apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*"))


class WorkflowCoreRules(unittest.TestCase):
    def _wf(self, run):
        return ids(".github/workflows/x.yml", f"permissions: {{}}\njobs:\n  a:\n    steps:\n      - run: {run}\n", GHA)

    def test_secret_printed(self):
        self.assertIn("ACR-GHA-005", self._wf("echo ${{ secrets.DEPLOY_KEY }}"))
        self.assertNotIn("ACR-GHA-005", self._wf("echo deploying"))

    def test_deprecated_commands(self):
        self.assertIn("ACR-GHA-006", self._wf('echo "::set-output name=v::1"'))
        self.assertNotIn("ACR-GHA-006", self._wf('echo "v=1" >> "$GITHUB_OUTPUT"'))


class TerraformCoreRules(unittest.TestCase):
    def test_public_data(self):
        self.assertIn("ACR-TF-002", ids("s.tf", 'resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read"\n}\n', TF))
        self.assertIn("ACR-TF-002", ids("d.tf", 'resource "aws_db_instance" "d" {\n  publicly_accessible = true\n}\n', TF))
        self.assertNotIn("ACR-TF-002", ids("s.tf", 'resource "aws_s3_bucket_acl" "a" {\n  acl = "private"\n}\n', TF))

    def test_weak_encryption(self):
        self.assertIn("ACR-TF-003", ids("d.tf", 'resource "aws_db_instance" "d" {\n  storage_encrypted = false\n}\n', TF))
        self.assertIn("ACR-TF-003", ids("s.tf", 'resource "azurerm_storage_account" "s" {\n  min_tls_version = "TLS1_0"\n}\n', TF))
        self.assertNotIn("ACR-TF-003", ids("s.tf", 'resource "azurerm_storage_account" "s" {\n  min_tls_version = "TLS1_2"\n}\n', TF))

    def test_wildcard_iam(self):
        self.assertIn("ACR-TF-004", ids("i.tf", 'resource "google_project_iam_member" "m" {\n  role = "roles/owner"\n}\n', TF))
        self.assertIn("ACR-TF-004", ids("i.tf", 'data "aws_iam_policy_document" "d" {\n  statement {\n    actions = ["*"]\n  }\n}\n', TF))
        self.assertNotIn("ACR-TF-004", ids("i.tf", 'resource "google_project_iam_member" "m" {\n  role = "roles/viewer"\n}\n', TF))

    def test_public_control_plane(self):
        self.assertIn("ACR-TF-005", ids("e.tf", 'resource "aws_eks_cluster" "c" {\n  vpc_config {\n    endpoint_public_access = true\n  }\n}\n', TF))
        self.assertNotIn("ACR-TF-005", ids("e.tf", 'resource "aws_eks_cluster" "c" {\n  vpc_config {\n    endpoint_public_access = false\n  }\n}\n', TF))

    def test_unpinned_modules(self):
        self.assertIn("ACR-TF-006", ids("m.tf", 'module "vpc" {\n  source = "git::https://github.com/org/vpc.git"\n}\n', TF))
        self.assertIn("ACR-TF-006", ids("m.tf", 'module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n', TF))
        pinned = ('module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = "5.8.1"\n}\n'
                  'module "net" {\n  source = "git::https://github.com/org/net.git?ref=v1.2.0"\n}\n'
                  'module "local" {\n  source = "./modules/x"\n}\n')
        self.assertNotIn("ACR-TF-006", ids("m.tf", pinned, TF))
