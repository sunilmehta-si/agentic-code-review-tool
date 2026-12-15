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
