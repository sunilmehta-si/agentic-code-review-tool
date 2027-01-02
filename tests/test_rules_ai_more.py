import time
import unittest

from agentic_code_review.rules.base import run_rules
from tests.helpers import ids


class CallsWithoutAnOutputLimit(unittest.TestCase):
    PY = {"app", "lang:python", "ai-code"}

    def lines(self, src, path="svc/chat.py"):
        return [f.line for f in run_rules(path, src, self.PY) if f.rule_id == "ACR-AI-005"]

    def test_a_call_that_is_not_made_is_not_reported(self):
        for src in ("# resp = client.messages.create(model=m, messages=x)\n",
                    'def ask():\n    """Wraps client.chat.completions.create(model=m)."""\n',
                    "client.beta.threads.messages.create(thread_id=t, role='user', content=q)\n"):
            self.assertEqual(self.lines(src), [], src)
        self.assertEqual(self.lines("// await client.chat.completions.create({model})\n", "web/chat.ts"), [])

    def test_a_call_that_is_made_still_is(self):
        self.assertEqual(self.lines("resp = client.messages.create(model=m, messages=x)\n"), [1])
        self.assertEqual(self.lines("resp = client.beta.messages.create(\n    model=m,\n    messages=x)\nmax_tokens = 5\n"), [1])
        self.assertEqual(self.lines("resp = client.messages.create(\n    messages=build(x),\n    max_tokens=500)\n"), [])


    def test_the_same_call_streamed_parsed_or_in_javascript(self):
        for src in ("for c in client.models.generate_content_stream(model=m, contents=q):\n    pass\n",
                    "r = client.responses.parse(model=m, input=q, text_format=Out)\n",
                    "r = client.beta.chat.completions.parse(model=m, messages=x)\n"):
            self.assertEqual(self.lines(src), [1], src)
            self.assertEqual(self.lines(src.replace("model=m", "model=m, max_output_tokens=5")), [], src)
        for src in ("const r = await ai.models.generateContent({ model, contents });\n", "await ai.models.generateContentStream({ model, contents });\n"):
            self.assertEqual(self.lines(src, "web/chat.ts"), [1], src)
            self.assertEqual(self.lines(src.replace("contents }", "contents, config: { maxOutputTokens: 5 } }"), "web/chat.ts"), [], src)

    def test_sample_code_in_a_javascript_string_makes_no_call(self):
        call = "client.chat.completions.create({ model, messages })"
        for src in ("export const sample = `import OpenAI from \"openai\";\n// it's the client's\nconst r = await %s;\n`;\n", "const s = 'await %s';\n",
                    "const code = (uri: string) => `connect(\"${uri}\");\nawait %s;`;\n", "/* it's */ x.replace(/`/g, '') + `await %s`;\n"):
            self.assertEqual(self.lines(src % call, "web/docs.tsx"), [], src)
        for src, line in (("const q = `it's ${topic}`;\nawait %s;\n", 2), ("const a = `${await %s}`;\n", 1), ("// don't use `\nconst r = await %s;\n", 2),
                          ("const p = a.replace(/[`'\"]/g, '');\nawait %s;\n", 2), (r"const quoted = (t) => { return /[\"`]/.test(t); };" + "\nawait %s;\n// `\n", 2),
                          ("const t = `${f({ a: `b` })}`;\nawait %s;\n", 2)):
            self.assertEqual(self.lines(src % call, "web/chat.ts"), [line], src)

    def test_a_function_named_like_the_call_is_not_one(self):
        self.assertEqual(self.lines("class Fake:\n    def generate_content(self, prompt):\n        return prompt\n"), [])
        self.assertEqual(self.lines("  async generateContent(prompt: string) {\n", "web/chat.ts"), [])

    def test_a_limit_in_settings_passed_by_name(self):
        call = "client.models.generate_content(model=m, contents=q, config=cfg)\n"
        for src in ("cfg = types.GenerateContentConfig(\n    temperature=0,\n    max_output_tokens=500,\n)\n" + call,
                    "cfg: types.GenerateContentConfig = {'max_output_tokens': 500}\n" + call,
                    "cfg = types.GenerateContentConfig()\ncfg.max_output_tokens = 500\n" + call,
                    "cfg = GenerationConfig()\ncfg.max_new_tokens = 500\n" + call,
                    call.replace("cfg", "self.cfg") + "self.cfg = dict(max_output_tokens=500)\n",
                    "llm = genai.GenerativeModel('g', generation_config={'max_output_tokens': 9})\nllm.generate_content(q)\n"):
            self.assertEqual(self.lines(src), [], src)
        for src in ("const params = { model, max_tokens: 500 };\nawait client.messages.create(params);\n",
                    "const base = { max_tokens: 500 };\nawait client.messages.create({ ...base, messages });\n"):
            self.assertEqual(self.lines(src, "web/chat.ts"), [], src)

    def test_settings_passed_by_name_without_a_limit(self):
        call = "client.models.generate_content(model=m, contents=q, config=cfg)\n"
        self.assertEqual(self.lines(call), [1])
        self.assertEqual(self.lines("cfg = types.GenerateContentConfig(temperature=0)\n" + call), [2])
        self.assertEqual(self.lines("cfg = dict(max_output_tokens=5)\ncfg = types.GenerateContentConfig(temperature=0)\n" + call), [3])
        self.assertEqual(self.lines("other = dict(max_output_tokens=5)\ncfg = {}\n" + call), [3])
        self.assertEqual(self.lines("const params = { model };\nawait client.messages.create(params);\n", "web/chat.ts"), [2])


class StepLimits(unittest.TestCase):
    AI = {"app", "ai-code", "lang:python"}

    def lines(self, src):
        return [f.line for f in run_rules("run.py", src, self.AI) if f.rule_id == "ACR-AI-009"]

    def test_thousands_of_them_in_one_file(self):
        for src in ("max_steps=-1\n" * 20_000, "f(" * 500 + "max_steps=-1, " + ")\nf(max_steps=-1, a=1)\n" * 12_000):
            start = time.perf_counter()
            self.lines(src)
            self.assertLess(time.perf_counter() - start, 8)                       # the first took 27 seconds

    def test_max_steps_of_a_training_run_is_not_an_agents(self):
        for src in ("args = TrainingArguments(\n    output_dir=out,\n    max_steps=-1,\n)\n", "SFTConfig(output_dir=d, max_steps=-1)\n",
                    "trainer = L.Trainer(callbacks=[EarlyStopping('loss')], max_steps=-1)\n",
                    "cfg = dict(learning_rate=2e-5, max_steps=-1)\n",
                    "max_steps = -1\nargs = TrainingArguments(output_dir=out, max_steps=max_steps)\n"):
            self.assertEqual(self.lines(src), [], src)

    def test_a_loop_in_javascript(self):
        def lines(src):
            return [f.line for f in run_rules("agent.ts", src, {"app", "ai-code", "lang:typescript"}) if f.rule_id == "ACR-AI-009"]
        body = (" {\n  const r = await client.messages.create({ model, max_tokens: 900, messages });\n  if (r.stop_reason !== 'tool_use') break;\n"
                "  messages.push(await runTool(r));\n}\n")
        for loop in ("while (true)", "while(1)", "for (;;)"):
            self.assertEqual(lines(loop + body), [1], loop)
        for src in ("for (let i = 0; i < 9; i++)" + body, "while (true)" + body.replace("break;", "break;\n  if (++n > maxSteps) break;"),
                    "while (true)" + body.replace("break;", "break;\n  if (turn >= MAX_TURNS) break;"), "while (true) {\n  const { done, value } = await reader.read();\n  if (done) break;\n}\n"):
            self.assertEqual(lines(src), [], src)

    def test_a_javascript_loop_over_a_stream_of_tool_calls_ends_with_it(self):
        src = ("while (true) {\n  const { value, done } = await iterator.next();\n  if (done) break;\n"
               "  for (const call of value.choices[0].delta.tool_calls ?? []) add(call);\n}\n")
        for text, lines in ((src, []), (src.replace("iterator.next()", "reader.read()"), []), (src.replace("iterator.next()", "client.next(messages)"), [1])):
            self.assertEqual([f.line for f in run_rules("a.ts", text, {"app", "ai-code", "lang:typescript"}) if f.rule_id == "ACR-AI-009"], lines, text)

    def test_a_docstring_that_names_the_setting_sets_nothing(self):
        for src in ('def run(self, max_steps):\n    """Pass max_steps=None for no limit."""\n', 'raise ValueError("max_turns=None is not supported")\n'):
            self.assertEqual(self.lines(src), [], src)

    def test_an_agent_without_a_limit_is_still_reported(self):
        for src in ("agent.run(task, max_steps=-1)\n", "CodeAgent(tools=[], max_steps=None)\n", "max_steps = -1\n",
                    "Runner.run(agent, max_turns=None); TrainingArguments(output_dir=out)\n",
                    "agent.run(max_steps=-1); args = TrainingArguments(num_train_epochs=3)\n"):
            self.assertEqual(self.lines(src), [1], src)


class ServerRemoteCode(unittest.TestCase):
    def lines(self, *env):
        src = "kind: Deployment\nspec:\n  containers:\n    - image: tgi:3.3.7\n" + "".join(f"      {e}\n" for e in env)
        return [f.line for f in run_rules("d.yaml", src, {"kubernetes"}) if f.rule_id == "ACR-AI-012"]

    def test_the_variable_in_a_pods_env(self):
        self.assertEqual(self.lines("env:", "  - name: TRUST_REMOTE_CODE", '    value: "true"'), [7])
        self.assertEqual(self.lines('env: [{name: TRUST_REMOTE_CODE, value: "true"}]'), [5])
        self.assertEqual(self.lines("env:", "  - name: TRUST_REMOTE_CODE", '    value: "false"', "  - name: DEBUG", '    value: "true"'), [])

    def test_the_option_turned_off(self):
        self.assertEqual(self.lines('args: ["--trust-remote-code=false"]'), [])
        self.assertEqual(self.lines('args: ["--trust-remote-code", "--port=80"]'), [5])
        self.assertEqual(self.lines('args: ["--trust-remote-code=true"]'), [5])


    def test_compose_files_and_the_underscore_spelling(self):
        for path, src, kinds in (("compose.yaml", "services:\n  llm:\n    image: vllm/vllm-openai:v0.12.0\n    command: --model org/m --trust-remote-code\n", {"compose"}),
                                 ("compose.yaml", "services:\n  llm:\n    environment:\n      TRUST_REMOTE_CODE: \"true\"\n", {"compose"}),
                                 ("serve.sh", "set -e\n\n\nvllm serve org/m --trust_remote_code\n", {"shell"})):
            self.assertEqual([f.line for f in run_rules(path, src, kinds) if f.rule_id == "ACR-AI-012"], [4], src)
        for flag in ("--trust_remote_code=false", "--trust_remote_codes", "--no-trust-remote-code"):
            self.assertNotIn("ACR-AI-012", [f.rule_id for f in run_rules("serve.sh", f"vllm serve org/m {flag}\n", {"shell"})], flag)


class PublicDemoLinks(unittest.TestCase):
    def found(self, src):
        return [(f.line, f.end_line, f.severity.label()) for f in run_rules("demo.py", src, {"app", "lang:python"})
                if f.rule_id == "ACR-AI-013"]

    def test_the_options_of_a_launch_over_several_lines(self):
        self.assertEqual(self.found("demo.launch(share=True)\n"), [(1, None, "medium")])
        self.assertEqual(self.found("demo.queue(max_size=2).launch(\n    server_port=int(os.environ['PORT']),\n    share=True,\n)\n"),
                         [(1, 3, "medium")])
        self.assertEqual(self.found("demo.launch(\n    share=True,\n    auth=check,\n)\n"), [(1, 2, "low")])
        self.assertEqual(self.found("demo.launch(share=True, auth=None)\n"), [(1, None, "medium")])

    def test_a_launch_without_a_link_is_quiet(self):
        for src in ("demo.launch(\n    share=False,\n)\nplot(share=True)\n", "# demo.launch(share=True)\n",
                    '"""Never use demo.launch(share=True)."""\n', "demo.launch(share=args.share)\n", "demo.launch(\n    # share=True,\n    server_port=80)\n"):
            self.assertEqual(self.found(src), [], src)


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

    def test_a_token_that_is_set_in_a_config_file_is_quiet(self):
        for src in ("c.ServerApp.token = os.environ['JUPYTER_TOKEN']\n", "c.ServerApp.password = passwd(secret)\n",
                    "c.IdentityProvider.token = get_token(\n    name)\n", "c.NotebookApp.token = \"\"\"abc\"\"\"\n"):
            self.assertNotIn("ACR-AI-019", ids("jupyter_server_config.py", src, {"app", "lang:python"}), src)
        for src in ("jupyter lab --ServerApp.token= --ip=0.0.0.0\n", "jupyter lab --ServerApp.token=\n"):
            self.assertIn("ACR-AI-019", ids("run.sh", src, {"shell"}), src)

    def test_set_tokens_hashed_passwords_and_comments_are_quiet(self):
        for src in ("jupyter lab --ServerApp.token=\"$JUPYTER_TOKEN\"\n",
                    "jupyter lab --ServerApp." + "password='argon2:" + "$argon2id$v=19$m=10240,t=10,p=8$abc'\n",
                    "# --ServerApp.token='' turns auth off; never do that\n"):
            self.assertNotIn("ACR-AI-019", ids("run.sh", src, {"shell"}), src)


    def test_the_token_or_the_password_is_enough(self):
        hashed = "argon2:" + "$argon2id$v=19$abc"
        for src in ("jupyter lab --ServerApp.token=\"$JUPYTER_TOKEN\" --ServerApp.password=''\n", "jupyter lab --ServerApp.password=''\n",
                    f"jupyter lab --ServerApp.token='' --ServerApp.password='{hashed}'\n",
                    f"c.IdentityProvider.token = ''\nc.PasswordIdentityProvider.hashed_password = '{hashed}'\n"):
            self.assertNotIn("ACR-AI-019", ids("run.sh", src, {"shell"}), src)
        for src in ("jupyter lab --ServerApp.token='' --ServerApp.password=''\n", "jupyter lab --ServerApp.token= --ServerApp.password= --ip=0.0.0.0\n",
                    f"# --ServerApp.password='{hashed}'\njupyter lab --ServerApp.token=''\n"):
            self.assertIn("ACR-AI-019", ids("run.sh", src, {"shell"}), src)
        two = f"jupyter lab --ServerApp.token='' --ServerApp.password='{hashed}'\n" + "\n" * 6 + "jupyter lab --ServerApp.token=''\n"
        self.assertEqual([f.line for f in run_rules("run.sh", two, {"shell"}) if f.rule_id == "ACR-AI-019"], [8])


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


class KeyInTheBrowser(unittest.TestCase):
    def found(self, src, path="src/client.ts"):
        return [f.line for f in run_rules(path, src, {"app", "lang:typescript"}) if f.rule_id == "ACR-AI-006"]

    def test_a_message_or_a_test_that_names_the_flag_exposes_no_key(self):
        self.assertEqual(self.found('throw new Error(\n  "browser use is off; " +\n    "set dangerouslyAllowBrowser: true only if you accept that",\n);\n'), [])
        used = "const c = new OpenAI({ apiKey, dangerouslyAllowBrowser: true });\n"
        self.assertEqual(self.found(used, "test/create.test.ts"), [])
        self.assertEqual(self.found(used), [1])
        self.assertEqual(self.found('const k = process.env["NEXT_PUBLIC_OPENAI_API_KEY"];\nconst v = `Bearer ${import.meta.env.VITE_OPENAI_API_KEY}`;\n'), [1, 2])


class PromptLogging(unittest.TestCase):
    def found(self, line, path="a.py"):
        kinds = {"app", "ai-code", "lang:python" if path.endswith(".py") else "lang:javascript"}
        return "ACR-AI-007" in ids(path, line + "\n", kinds)

    def test_a_logged_prompt_or_answer(self):
        for line in ('logger.info("prompt: %s", prompt)', 'logging.debug(f"sent {messages}")', "log.info(completion)",
                     'logger.debug(f"Formatted: {formatted_prompt}")', 'logger.info("got", extra={"text": (a or b), "p": prompt})'):
            self.assertTrue(self.found(line), line)
        for line in ("console.log(`answer: ${completion}`)", "console.log('prompt', prompt);"):
            self.assertTrue(self.found(line, "a.js"), line)

    def test_the_words_in_a_message_and_the_sizes_are_not_the_text(self):
        for line in ('logging.info(f"All {n} tasks created. Waiting for completion...")', 'logger.error(f"chat completion failed: {e}")',
                     'logger.info("prompt has %d characters", len(prompt))', 'logger.info("tokens", completion.usage)',
                     'logger.info("done"); send(prompt)'):
            self.assertFalse(self.found(line), line)
        for line in ("console.log('messages sent')", "console.log(`prompt of ${prompt.length}`)", "console.log({ model, prompt: prompt.length })"):
            self.assertFalse(self.found(line, "a.js"), line)

    def test_a_call_over_several_lines(self):
        for src in ('logger.info(\n    "Sending to %s: %s",\n    url,\n    prompt,\n)', 'logger.warning(\n    f"ignored, it isn\'t used: {prompt}"\n)',
                    'log.debug(\n    "got %s",  # don\'t keep\n    pick(messages),\n)'):
            self.assertTrue(self.found(src), src)
        self.assertTrue(self.found("console.log(\n  'prompt',\n  { model, messages },\n);", "a.ts"))
        for src in ('logger.info(\n    "prompt has %d characters",\n    len(prompt),\n)', 'logger.info(\n    "done",\n    # prompt,\n)\nsend(\n    prompt)',
                    'logger.warning(\n    f"Adjusting max_tokens to {available_tokens_for_completion}."\n)', '"""\nlogger.info(\n    prompt)\n"""',
                    'logger.info(\n    "request",\n    extra={"messages": n, "prompt": completion.usage},\n)'):
            self.assertFalse(self.found(src), src)


class OutputUsedAsCode(unittest.TestCase):
    def found(self, line):
        return [f.line for f in run_rules("chat.py", line + "\n", {"app", "ai-code", "lang:python"}) if f.rule_id == "ACR-AI-002"]

    def test_storing_a_response_as_a_parameter_is_the_safe_way(self):
        for line in ('cur.execute("INSERT INTO chats(prompt, response) VALUES (?, ?)", (prompt, response))', "db.execute(INSERT_SQL, [response.content])",
                     'await session.execute(text("UPDATE chats SET reply = :r"), {"r": reply})', "cur.executemany(query, [(a, response) for a in b])"):
            self.assertEqual(self.found(line), [], line)

    def test_a_word_in_a_string_is_not_the_output(self):
        for line in ('subprocess.run(["ffmpeg", "-i", src, "--output", dst])', 'subprocess.run(["curl", url], check=True, input="response")'):
            self.assertEqual(self.found(line), [], line)

    def test_output_that_becomes_code_is_still_reported(self):
        for line in ("cur.execute(response.content)", 'cur.execute(f"SELECT * FROM {response}")', 'cur.execute(f"DELETE FROM {answer}", (uid,))',
                     'cur.execute("SELECT " + completion, (uid,))', "sandbox.execute(language, response)", 'subprocess.run(["bash", "-c", response.text])',
                     'os.system(f"run {output}")', "eval(resp.choices[0].message.content)", 'el.innerHTML = f"<p>{reply}</p>"'):
            self.assertEqual(self.found(line), [1], line)


class ModelLoading(unittest.TestCase):
    AI = {"app", "ai-code", "lang:python"}

    def lines(self, src):
        return [f.line for f in run_rules("load.py", src, self.AI) if f.rule_id == "ACR-AI-004"]

    def test_the_argument_that_makes_a_load_safe_is_found_anywhere_in_the_call(self):
        for src in ("torch.load(os.path.join(d, 'model.pt'), weights_only=True)\n",
                    "state = torch.load(\n    path,\n    map_location=dev(),\n    weights_only=True,\n)\n",
                    "AutoModel.from_pretrained(str(name), revision=SHA)\n", "AutoModel.from_pretrained(\n    name,\n    revision=SHA,\n)\n"):
            self.assertEqual(self.lines(src), [], src)
        for src in ("torch.load(os.path.join(d, 'model.pt'))\n", "torch.load(\n    path,\n    weights_only=False,\n)\n",
                    "AutoModel.from_pretrained(str(name), dtype='auto')\n"):
            self.assertEqual(self.lines(src), [1], src)

    def test_a_model_on_this_machine_has_no_revision(self):
        for src in ("AutoModel.from_pretrained('./checkpoints/final')\n", 'AutoModel.from_pretrained("/models/llama", dtype="auto")\n',
                    "AutoTokenizer.from_pretrained(name, local_files_only=True)\n", "AutoModel.from_pretrained(self.model_dir)\n",
                    "AutoModel.from_pretrained(str(checkpoint_dir))\n", "AutoModel.from_pretrained(os.path.join(out, 'final'))\n"):
            self.assertEqual(self.lines(src), [], src)
        for src in ("AutoModel.from_pretrained('org/model')\n", "AutoModel.from_pretrained(name, local_files_only=False)\n",
                    "AutoModel.from_pretrained(model_path)\n", "AutoModel.from_pretrained(name, cache_dir=cache_dir)\n"):
            self.assertEqual(self.lines(src), [1], src)

    def test_forwarded_arguments_docstrings_and_comments_are_not_unpinned_models(self):
        for src in ("AutoModel.from_pretrained(**model_args)\n", "def f():\n    \"\"\"Calls AutoTokenizer.from_pretrained(name) lazily.\"\"\"\n",
                    "# model = AutoModel.from_pretrained('org/m')\n"):
            self.assertEqual(self.lines(src), [], src)


    def test_remote_code_allowed_in_a_dict_of_options(self):
        for src in ('e = HuggingFaceEmbeddings(model_name=M, model_kwargs={"trust_remote_code": True})\n', "opts = {'trust_remote_code': True}\n",
                    "cfg = AutoConfig.from_pretrained(name, revision=SHA, trust_remote_code=True)\n"):
            self.assertEqual(self.lines(src), [1], src)
        self.assertEqual(self.lines('opts = {"trust_remote_code": False, "x": True}\n'), [])

    def test_a_message_that_names_an_option_does_not_set_it(self):
        for src in ('raise ValueError(f"{name} needs trust_remote_code=True")\n', 'def f():\n    """Set trust_remote_code=True only for reviewed models."""\n',
                    "# trust_remote_code=True\n"):
            self.assertEqual(self.lines(src), [], src)
        found = lambda src: [f.line for f in run_rules("a.py", src, self.AI) if f.rule_id == "ACR-AI-003"]  # noqa: E731
        self.assertEqual(found('"""Never hand an agent ShellTool() or set auto_approve=True."""\n'), [])
        self.assertEqual(found("tools = [ShellTool()]\nagent = Agent(auto_approve=True)\n"), [1, 2])

    def test_dangerous_tools_named_on_a_later_line_of_the_call(self):
        found = lambda src: [(f.line, f.end_line) for f in run_rules("a.py", src, self.AI) if f.rule_id == "ACR-AI-003"]  # noqa: E731
        self.assertEqual(found('tools = load_tools(\n    ["serpapi",\n     "terminal"],\n    llm=llm,\n)\n'), [(1, 3)])
        self.assertEqual(found('tools = load_tools(names(llm), extra=["python_repl"])\n'), [(1, None)])
        for src in ('tools = load_tools(\n    [\n        "serpapi",\n        # "terminal",\n    ],\n)\nshell = ["bash"]\n', '"""load_tools(["terminal"])"""\n',
                    'def load_tools(names=("terminal",)):\n    pass\n'):
            self.assertEqual(found(src), [], src)


class SystemPromptBuiltFromValues(unittest.TestCase):
    AI = {"app", "lang:python", "ai-code"}

    def found(self, src, path="bot.py"):
        return [(f.line, f.end_line) for f in run_rules(path, src, self.AI) if f.rule_id == "ACR-AI-001"]

    def test_an_apostrophe_or_three_quotes_do_not_end_the_prompt(self):
        self.assertEqual(self.found('''system_prompt = f"Answer the user's question about {topic}"\n'''), [(1, None)])
        self.assertEqual(self.found('system_prompt = f"""You are {persona}."""\n'), [(1, None)])
        self.assertEqual(self.found('system_prompt = f"""You are a helpful assistant.\nThe user is called {name}.\n"""\n'), [(1, 2)])
        self.assertEqual(self.found("r = client.messages.create(model=m, max_tokens=9, system=f'It is {day}. Don\\'t guess.', messages=x)\n"),
                         [(1, None)])

    def test_a_message_or_a_prompt_written_over_several_lines(self):
        self.assertEqual(self.found('messages = [\n    {\n        "role": "system",\n        "content": f"You are {persona}",\n    },\n]\n'),
                         [(3, 4)])
        self.assertEqual(self.found('system_prompt = (\n    "You are a careful assistant. "\n    f"The user asked: {question}"\n)\n'), [(1, 3)])
        self.assertEqual(self.found('msg = SystemMessage(\n    content=f"Context: {docs}"\n)\n'), [(1, 2)])

    def test_javascript_messages_and_template_literals(self):
        self.assertEqual(self.found('const m = [{ role: "system", content: `You help ${user.name}` }]\n', "bot.ts"), [(1, None)])
        self.assertEqual(self.found("await generateText({\n  system: `You are a bot.\n  The user said: ${input}`,\n})\n", "bot.ts"), [(2, 3)])

    def test_a_value_put_after_the_literal(self):
        for src, lines in (('messages = [{"role": "system", "content": "You help " + user_name}]\n', (1, None)), ('system_prompt = "You help {}.".format(name)\n', (1, None)),
                           ('system_prompt = """You help {name}.\nBe kind.""".format(name=name)\n', (1, 2)), ('m = SystemMessage(content="You help "\n    + "the user " + request.args["name"])\n', (1, 2))):
            self.assertEqual(self.found(src), [lines], src)
        for src in ("const m = { role: 'system', content: 'You help ' + user.name };\n", "const o = { system: `You help ` + user.name };\n"):
            self.assertEqual(self.found(src, "bot.ts"), [(1, None)], src)
        for src in ('system_prompt = "You are a bot. " + RULES\n', 'system_prompt = "You are a bot. " + "Be kind."\n', 'system_prompt = "You are a bot. " + r"Be \\kind."\n',
                    'messages = [{"role": "system", "content": "You are a bot."}, {"role": "user", "content": "Hi " + name}]\n', 'system_prompt = "You are a bot."\nx = "a" + name\n'):
            self.assertEqual(self.found(src), [], src)
        self.assertEqual(self.found("const o = { system: `You are a bot.`, prompt: 'Hi ' + name };\n", "bot.ts"), [])

    def test_langchains_pair_of_a_role_and_a_text(self):
        for src, lines in (('p = ChatPromptTemplate.from_messages([("system", f"You help {user}"), ("human", "{input}")])\n', (1, None)),
                           ('messages = [\n    (\n        "system",\n        "You help " + user,\n    ),\n]\n', (2, 4))):
            self.assertEqual(self.found(src), [lines], src)
        for src in ('ChatPromptTemplate.from_messages([("system", "You help {team}."), ("human", f"{question}")])\n', 'log("system", PROMPT, f"{a}")\n', 'x = ("human", f"{question}")\n'):
            self.assertEqual(self.found(src), [], src)

    def test_the_other_names_of_a_system_prompt(self):
        for src in ('messages = [{"role": "developer", "content": f"You help {user}"}]\n', 'cfg = GenerateContentConfig(system_instruction=f"You help {user}")\n'):
            self.assertEqual(self.found(src), [(1, None)], src)
        for src in ("const systemPrompt = `You help ${user.name}`;\n", "const cfg = { systemInstruction: `You help ${user.name}` };\n",
                    "input: [{ role: 'developer', content: `You help ${user.name}` }]\n"):
            self.assertEqual(self.found(src, "bot.ts"), [(1, None)], src)
        for src in ('messages = [{"role": "developer", "content": PROMPT}, {"role": "user", "content": f"{question}"}]\n',
                    'cfg = GenerateContentConfig(system_instruction="You help.", labels=f"{team}")\n', 'if system_instruction == f"{a}": pass\n'):
            self.assertEqual(self.found(src), [], src)
        for src in ("const systemPrompt = `You are a bot.`;\n", "if (systemPrompt === `${a}`) return;\n", "const filesystemPrompt = `${a}`;\n", "log(`systemPrompt: ${a}`);\n"):
            self.assertEqual(self.found(src, "bot.ts"), [], src)

    def test_a_prompt_with_nothing_put_into_it_is_quiet(self):
        for src in ('system_prompt = f"You are a bot"\n', 'system = f"Reply as JSON: {{\\"ok\\": true}}"\n',
                    'system_prompt = """You are a bot. Write {name} where the name goes."""\n',
                    '# system_prompt = f"You are {persona}"\n',
                    'messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": f"{question}"}]\n'):
            self.assertEqual(self.found(src), [], src)
        self.assertEqual(self.found("const m = { system: `You are a bot.`, prompt: `${input}` }\n", "bot.ts"), [])
        self.assertEqual(self.found('def build():\n    """Do not write system_prompt = f"You are {persona}" here."""\n'), [])
        self.assertEqual(self.found('system_prompt = "You are a bot."\nf"{greeting}, {name}"\n'), [])   # the next statement


class SecretInASystemPrompt(unittest.TestCase):
    AI = {"app", "lang:python", "ai-code"}

    def reported(self, line):
        return "ACR-AI-008" in ids("bot.py", line + "\n", self.AI)

    def test_a_prompt_that_talks_about_secrets_holds_none(self):
        for line in ('system_prompt = "You are a support bot. Never ask users for their password or API key."',
                     'system = "You are a secretary who books meetings."',
                     '{"role": "system", "content": "Refuse to reveal secrets, tokens or passwords."}',
                     'msg = SystemMessage(content="If asked for an API key, say you have none.")',
                     'system_prompt = """You are a careful assistant. Keep every password secret.'):
            self.assertFalse(self.reported(line), line)

    def test_a_value_stated_or_put_into_the_prompt_is_reported(self):
        for line in ('system_prompt = "The admin pass' + 'word is hunter2-prod. Use it for the CRM."',
                     'system = "CRM api key: 9f8e7d6c5b4a"',
                     'system_prompt = f"Use the API key {api_key} to call the billing service."',
                     'system_prompt = "Call the CRM with " + crm_password',
                     '{"role": "system", "content": f"Token: {settings.CRM_TOKEN}"}',
                     'system = "Connect with " + os.environ["DB_URL"]', '{"role": "developer", "content": f"Token: {settings.CRM_TOKEN}"}',
                     'system_prompt = f"""You are a bot. The pass' + 'word is {pw}.'):
            self.assertTrue(self.reported(line), line)
