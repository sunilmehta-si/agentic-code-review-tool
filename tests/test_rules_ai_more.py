import unittest

from agentic_code_review.rules.base import run_rules
from tests.helpers import ids


class OllamaAnyOrigin(unittest.TestCase):
    def test_a_wildcard_origin_in_each_place_it_is_set(self):
        cases = [("Dockerfile", "FROM ollama/ollama:0.12.3\nENV OLLAMA_ORIGINS=*\n", {"dockerfile"}),
                 ("compose.yaml", "services:\n  ollama:\n    environment:\n      OLLAMA_ORIGINS: '*'\n", {"compose"}),
                 ("compose.yaml", "services:\n  ollama:\n    environment:\n      - OLLAMA_ORIGINS=app://x,*\n", {"compose"}),
                 ("start.sh", "export OLLAMA_HOST=0.0.0.0 OLLAMA_ORIGINS=\"*\"\nollama serve\n", {"shell"})]
        for path, src, kinds in cases:
            self.assertIn("ACR-AI-018", ids(path, src, kinds), src)
        dep = ("kind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: ollama\n"
               "          env:\n            - name: OLLAMA_ORIGINS\n              value: \"*\"\n")
        self.assertEqual([f.line for f in run_rules("d.yaml", dep, {"kubernetes"}) if f.rule_id == "ACR-AI-018"], [9])

    def test_listed_origins_and_docs_are_quiet(self):
        for src in ("ENV OLLAMA_ORIGINS=https://chat.example.com,app://*\n", "ENV OLLAMA_ORIGINS=chrome-extension://*\n",
                    "# OLLAMA_ORIGINS=* would allow every site\n"):
            self.assertNotIn("ACR-AI-018", ids("Dockerfile", "FROM x:1\n" + src, {"dockerfile"}), src)
        self.assertNotIn("ACR-AI-018", ids("README.md", "Set OLLAMA_ORIGINS=* to allow all\n", {"docs"}))


class JupyterNoAuth(unittest.TestCase):
    def test_empty_token_or_password_in_each_place(self):
        cases = [("Dockerfile", "FROM jupyter/base-notebook:2026-11-30\n"
                                "CMD [\"start-notebook.py\", \"--ServerApp.token=''\", \"--ServerApp.password=''\"]\n",
                  {"dockerfile"}),
                 ("run.sh", "jupyter lab --ip=0.0.0.0 --NotebookApp.token='' --no-browser\n", {"shell"}),
                 ("run.sh", 'jupyter lab --ip 0.0.0.0 --IdentityProvider.token="" &\n', {"shell"}),
                 ("jupyter_server_config.py", "c.ServerApp.token = ''\nc.ServerApp.password = ''\n", {"app", "lang:python"}),
                 ("d.yaml", "kind: Pod\nspec:\n  containers:\n    - name: nb\n      args: [\"--ServerApp.token=\"]\n",
                  {"kubernetes"})]
        for path, src, kinds in cases:
            self.assertIn("ACR-AI-019", ids(path, src, kinds), src)

    def test_set_tokens_hashed_passwords_and_comments_are_quiet(self):
        for src in ("jupyter lab --ServerApp.token=\"$JUPYTER_TOKEN\"\n",
                    "jupyter lab --ServerApp." + "password='argon2:" + "$argon2id$v=19$m=10240,t=10,p=8$abc'\n",
                    "# --ServerApp.token='' turns auth off; never do that\n"):
            self.assertNotIn("ACR-AI-019", ids("run.sh", src, {"shell"}), src)


class RayAuthDisabled(unittest.TestCase):
    def test_each_way_of_turning_it_off(self):
        cases = [("Dockerfile", "FROM rayproject/ray:2.62.0\nENV RAY_AUTH_MODE=disabled\n", {"dockerfile"}),
                 ("start.sh", "RAY_AUTH_MODE=disabled ray start --head --dashboard-host=0.0.0.0\n", {"shell"}),
                 ("job.py", "import os\nos.environ[\"RAY_AUTH_MODE\"] = \"disabled\"\n", {"app", "lang:python"}),
                 ("compose.yaml", "services:\n  head:\n    environment:\n      RAY_AUTH_MODE: disabled\n", {"compose"})]
        for path, src, kinds in cases:
            self.assertIn("ACR-AI-020", ids(path, src, kinds), src)
        rc = ("kind: RayCluster\nspec:\n  headGroupSpec:\n    template:\n      spec:\n        containers:\n"
              "          - name: ray-head\n            env:\n              - name: RAY_AUTH_MODE\n"
              "                value: disabled\n")
        self.assertEqual([f.line for f in run_rules("rc.yaml", rc, {"kubernetes"}) if f.rule_id == "ACR-AI-020"], [10])

    def test_token_mode_and_comments_are_quiet(self):
        for src in ("ENV RAY_AUTH_MODE=token\n", "# RAY_AUTH_MODE=disabled only on a laptop\n"):
            self.assertNotIn("ACR-AI-020", ids("Dockerfile", "FROM x:1\n" + src, {"dockerfile"}), src)
