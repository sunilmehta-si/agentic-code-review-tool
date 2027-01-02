import time
import unittest

from agentic_code_review.classify import kinds
from agentic_code_review.rules.base import run_rules
from tests.helpers import ids


class BrokenCipher(unittest.TestCase):
    CASES = [
        ("crypto.py", "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_ECB)\n"),
        ("crypto.py", "from Crypto.Cipher import DES3\nc = DES3.new(key, DES3.MODE_CBC, iv)\n"),
        ("crypto.py", "c = Cipher(algorithms.AES(key), modes.ECB())\n"),
        ("crypto.py", "c = Cipher(algorithms.TripleDES(key), modes.CBC(iv))\n"),
        ("enc.js", "const c = crypto.createCipheriv('aes-256-ecb', key, null)\n"),
        ("enc.ts", "const c = createDecipheriv(\"des-ede3-cbc\", key, iv)\n"),
        ("enc.js", "const c = crypto.createCipher('aes192', password)\n"),
        ("enc.go", "package x\nimport \"crypto/des\"\nfunc f(k []byte) { b, _ := des.NewTripleDESCipher(k); _ = b }\n"),
        ("enc.go", "package x\nimport \"crypto/rc4\"\nfunc f(k []byte) { c, _ := rc4.NewCipher(k); _ = c }\n"),
    ]

    def test_each_broken_cipher_or_ecb_use_is_reported(self):
        for path, src in self.CASES:
            self.assertIn("ACR-APP-027", ids(path, src, {"app", f"lang:{ {'py': 'python', 'js': 'javascript', 'ts': 'typescript', 'go': 'go'}[path.rsplit('.', 1)[1]] }"}), src)

    def test_authenticated_ciphers_go_tests_and_reviewed_lines_are_quiet(self):
        safe = [("crypto.py", "aes = AESGCM(key)\nc = Cipher(algorithms.AES(key), modes.GCM(iv))\n", "python"),
                ("enc.js", "const c = crypto.createCipheriv('aes-256-gcm', key, iv)\n", "javascript"),
                ("enc_test.go", "package x\nimport \"crypto/des\"\nfunc T() { des.NewCipher(nil) }\n", "go"),
                ("enc.go", "package x\nfunc f() { des.NewCipher(k) } // #nosec G405 -- legacy protocol\n", "go"),
                ("crypto.py", "c = DES.new(key, DES.MODE_CBC)  # nosec B304\n", "python")]
        for path, src, lang in safe:
            self.assertNotIn("ACR-APP-027", ids(path, src, {"app", f"lang:{lang}"}), src)


class JavaScriptExec(unittest.TestCase):
    JS = {"app", "lang:javascript"}

    def test_a_shell_command_built_from_a_string_is_that_and_nothing_else(self):
        for line in ("exec(`git log ${ref}`)", "execSync('rm -rf ' + dir)", "child_process.exec(`tar xf ${f}`)", "cp.execSync('ls ' + d)",
                     "require('child_process').exec('ls ' + d)"):
            self.assertEqual(ids("a.js", line + "\n", self.JS), ["ACR-APP-002"], line)

    def test_a_regular_expressions_exec_and_a_fixed_command_are_quiet(self):
        for line in ("const m = pattern.exec(line + '\\n')", "/^v(.*)/.exec(a + b)", "exec('git status', done)", "db.exec('a' + b)"):
            self.assertEqual(ids("a.js", line + "\n", self.JS), [], line)

    def test_eval_is_still_dynamic_code(self):
        self.assertEqual(ids("a.js", "eval(body)\n", self.JS), ["ACR-APP-003"])

    def test_pythons_exec_is_not_a_shell(self):
        self.assertEqual(ids("a.py", "exec('x = ' + src)\n", {"app", "lang:python"}), ["ACR-APP-003"])


class GoContextArguments(unittest.TestCase):
    def found(self, body):
        src = f"package a\n\nfunc f() {{\n{body}\n}}\n"
        return [(f.rule_id, f.line) for f in run_rules("svc/a.go", src, {"app", "lang:go"}) if f.rule_id in ("ACR-APP-001", "ACR-APP-002")]

    def test_a_statement_after_any_context(self):
        for ctx in ("ctx", "context.Background()", "r.Context()", "c.Request.Context()", "s.ctx"):
            for body in (f'db.QueryContext({ctx}, "SELECT * FROM t WHERE id = "+id)', f'conn.Exec({ctx}, fmt.Sprintf("DROP TABLE %s", t))',
                         f'tx.QueryRow({ctx},\n\tfmt.Sprintf("SELECT %s FROM t", c))'):
                self.assertEqual(self.found(body), [("ACR-APP-001", 4)], body)
            self.assertEqual(self.found(f'db.QueryContext({ctx}, "SELECT * FROM t WHERE id = $1", a+b)'), [])

    def test_a_statement_written_as_several_literals(self):
        for body in ('db.Exec("CREATE TABLE t (" +\n\t"id int)")', 'db.QueryRow("SELECT a " + "FROM t WHERE id = $1", id)',
                     "db.Query(`SELECT a ` +\n\t`FROM t`)", 'db.Query("SELECT a FROM t WHERE id = $1", a+b)'):
            self.assertEqual(self.found(body), [], body)
        for body in ('db.Exec("DROP TABLE " + name)', 'db.Query("SELECT a " +\n\t"FROM t WHERE id = " + id)', "db.Query(`SELECT a FROM t WHERE id = ` + id)"):
            self.assertEqual(self.found(body), [("ACR-APP-001", 4)], body)

    def test_a_query_of_the_address_or_a_command_is_not_sql(self):
        for body in ('v := c.Query("page" + suffix)', 'v := c.Query(fmt.Sprintf("filter[%s]", name))', 'v := c.Query(\n\t"sort_" +\n\t\tfield)',
                     'out, err := pod.Exec(ctx, fmt.Sprintf("cat /proc/%d/status", pid))'):
            self.assertEqual(self.found(body), [], body)

    def test_a_statement_of_any_kind_or_a_piece_of_one(self):
        for body in ('db.Exec(fmt.Sprintf("VACUUM %s", t))', 'db.Query(fmt.Sprintf("%s %s", base, where))', 'db.Query("\\n  WITH a AS (" + q + ") TABLE a")',
                     'db.Where("name = \'" + name + "\'")', 'db.Raw(fmt.Sprintf("lower(%s)", column))', "db.Exec(`\n\tDROP TABLE ` + name)"):
            self.assertEqual(self.found(body), [("ACR-APP-001", 4)], body)

    def test_a_shell_after_any_context(self):
        for ctx in ("ctx", "context.Background()", "r.Context()", "s.ctx"):
            self.assertEqual(self.found(f'exec.CommandContext({ctx}, "bash", "-c", script)'), [("ACR-APP-002", 4)], ctx)
            self.assertEqual(self.found(f'exec.CommandContext({ctx}, "bash", "-c", "ls /tmp")'), [], ctx)
            self.assertEqual(self.found(f'exec.CommandContext({ctx}, name, "-c", script)'), [], ctx)
        for shell in ('"bash", "-lc"', '"/usr/bin/bash", "-c"', '"/bin/sh", "-euc"'):
            self.assertEqual(self.found(f"exec.Command({shell}, script)"), [("ACR-APP-002", 4)], shell)
        self.assertEqual(self.found('exec.Command("bash", "-l", script)'), [])
        self.assertEqual(self.found('exec.Command(\n\t"sh", "-c",\n\tfmt.Sprintf("rm -rf %s", dir))'), [("ACR-APP-002", 4)])


class BlockComments(unittest.TestCase):
    def found(self, path, src):
        return [f.line for f in run_rules(path, src, kinds(path, src)) if f.rule_id != "ACR-INTERNAL"]

    def test_code_shown_in_a_comment_runs_nothing(self):
        self.assertEqual(self.found("a.js", "/**\n * Never call eval(body) here.\n * @example\n * exec(`ls ${dir}`)\n */\nexport const a = 1\n"), [])
        self.assertEqual(self.found("a.go", 'package a\n\n/*\nUse tls.Config{InsecureSkipVerify: true} in tests:\n  db.Query("SELECT " + x)\n*/\nvar a = 1\n'), [])
        wrapped = ("import OpenAI from 'openai';\n\n/**\n * const r = await client.chat.completions.create({\n *   model: 'gpt-4o',\n * });\n */\n"
                   "export function wrap(client: OpenAI) {}\n")
        self.assertEqual(self.found("wrap.ts", wrapped), [])

    def test_code_after_or_between_comments_is_read(self):
        self.assertEqual(self.found("a.js", "/* eslint-disable */\neval(body)\n/* a\n b */\neval(body)\n"), [2, 5])
        self.assertEqual(self.found("a.js", "/* now */ eval(body)\n/* a\n */ eval(body)\n"), [1, 3])
        self.assertEqual(self.found("a.js", "/* never closed\neval(body)\n"), [2])


class JavaScriptExecOverLines(unittest.TestCase):
    def found(self, src):
        return [(f.line, f.end_line) for f in run_rules("build.js", src, {"app", "lang:javascript"}) if f.rule_id == "ACR-APP-002"]

    def test_the_command_on_a_line_below_the_call(self):
        self.assertEqual(self.found("execSync(\n  `git clone ${url} ${dir}`,\n  { stdio: 'inherit' },\n);\n"), [(1, 2)])
        self.assertEqual(self.found("child_process.exec(\n  'git clone ' + url,\n  done,\n);\n"), [(1, 2)])
        self.assertEqual(self.found("exec(`\n  cd ${dir}\n  make\n`);\n"), [(1, 2)])
        self.assertEqual(self.found("exec(`ls ${dir}`);\n"), [(1, None)])

    def test_the_promise_form_of_exec(self):
        for made in ("const execAsync = promisify(exec);\n", "const execAsync = util.promisify(child_process.exec);\n", "export const execAsync =\n  promisify(exec);\n"):
            at = made.count("\n") + 1
            self.assertEqual(self.found(made + "await execAsync(`git log ${ref}`);\n"), [(at, None)], made)
            self.assertEqual(self.found(made + "const { stdout } = await execAsync(\n  'git log ' + ref);\n"), [(at, at + 1)], made)
            self.assertEqual(self.found(made + "await execAsync('git log');\nawait repo.execAsync(`git log ${ref}`);\n"), [], made)
        for made in ("const execAsync = promisify(execFile);\n", "const execAsync = promisify(pipeline);\n", ""):
            self.assertEqual(self.found(made + "await execAsync(`git log ${ref}`);\n"), [], made)

    def test_a_command_with_no_value_in_it(self):
        for src in ("execSync(\n  `git status`,\n  { cwd: `${root}/x` },\n);\n", "execSync(\n  'make',\n  { env: a + b },\n);\n",
                    "// execSync(\n//  `ls ${dir}`)\n", "pattern.exec(\n  `${a}`)\n"):
            self.assertEqual(self.found(src), [], src)


class Deserialisation(unittest.TestCase):
    def lines(self, src):
        return [f.line for f in run_rules("a.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-004"]

    def test_the_argument_that_decides_is_read_past_a_nested_call_or_a_line_break(self):
        for src in ("yaml.load(open(p), Loader=yaml.SafeLoader)\n", "yaml.load(f.read(), yaml.CSafeLoader)\n",
                    "cfg = yaml.load(\n    f,\n    Loader=yaml.SafeLoader,\n)\n", "yaml.load(s, Loader=yaml.BaseLoader)\n",
                    "np.load(os.path.join(d, 'x.npy'), allow_pickle=False)\n"):
            self.assertEqual(self.lines(src), [], src)
        for src in ("yaml.load(open(p))\n", "yaml.load(open(p), Loader=yaml.Loader)\n", "np.load(os.path.join(d, n), allow_pickle=True)\n",
                    "np.load(\n    path,\n    allow_pickle=True,\n)\n"):
            self.assertEqual(self.lines(src), [1], src)

    def test_ruamels_own_loader_is_safe_unless_told_otherwise(self):
        head = "from ruamel.yaml import YAML\n"
        self.assertEqual(self.lines(head + "yaml = YAML()\ndata = yaml.load(f)\n"), [])
        self.assertEqual(self.lines(head + "yaml = YAML(typ='safe')\ndata = yaml.load(f)\n"), [])
        self.assertEqual(self.lines(head + "yaml = YAML(typ='unsafe')\ndata = yaml.load(f)\n"), [3])


class RebindingEval(unittest.TestCase):
    def reported(self, src):
        return "ACR-APP-003" in ids("a.py", src, {"app", "lang:python"})

    def test_a_method_a_module_or_a_comment_of_that_name_leaves_the_builtin(self):
        for head in ("class Model:\n    def eval(self):\n        pass\n", "class Pod:\n    n = 1\n\n    async def eval(\n        self, cmd):\n        pass\n",
                     "from metrics.eval import run\n", "import os  # for eval below\n", "from tools import eval as score\n"):
            self.assertTrue(self.reported(head + "eval(request.args['q'])\n"), head)

    def test_a_name_of_the_files_own_is_not_the_builtin(self):
        for head in ("from tools import (\n    a,  # the runner\n    eval,\n)\n", "from tools import a, \\\n    eval\n", "import eval\n",
                     "from tools import score as eval\n", "def eval(params):\n    pass\n"):
            self.assertFalse(self.reported(head + "eval(task)\n"), head)


class AssertedAuthorisation(unittest.TestCase):
    def reported(self, line):
        return "ACR-APP-026" in ids("a.py", line + "\n", {"app", "lang:python"})

    def test_checks_on_who_is_asking(self):
        for line in ('assert session["role"] == "admin", "no"', "assert user.role == 'admin'", "assert request.user.is_staff",
                     "assert 'write' in token.scopes", "assert claims.get('role') in ALLOWED", "assert role in ('user', 'admin')",
                     "assert user.role != 'developer'"):
            self.assertTrue(self.reported(line), line)

    def test_chat_roles_tokenizers_and_messages_are_not_checks(self):
        for line in ("assert role in ['user', 'assistant']", "assert role in ('developer', 'user',)", "assert msg['role'] == 'user', 'first turn'", "assert token.shape[0] == 1",
                     "assert token is not None", "assert pool in ('', 'avg', 'token', 'map')", "assert padding == 0, 'padding is not allowed'",
                     'assert content, f"Invalid message for role `{role}`: {msg}"'):
            self.assertFalse(self.reported(line), line)


class SqlInAStringWithQuotes(unittest.TestCase):
    PY = {"app", "lang:python"}

    def found(self, path, src):
        return [(f.line, f.end_line) for f in run_rules(path, src, {"app", "lang:javascript"} if path.endswith(".js") else self.PY)
                if f.rule_id == "ACR-APP-001"]

    def test_promql_is_not_sql(self):
        for name, src in (("a.py", 'prom.query(f"sum by (pod) (rate({metric}[5m]))")\n'),
                          ("a.py", 'prom.query(f"increase({metric}[{window}])")\n'),
                          ("a.py", 'prom.query("up{job=\\"%s\\", verb=\\"update\\"}" % job)\n'),
                          ("a.py", 'prom.query(\n    f"max by (from) (up{{select=\'{x}\'}})"\n)\n'),
                          ("a.js", "await prom.query(`histogram_quantile(0.9, ${m})`)\n"),
                          ("a.go", "package a\n\nfunc f() { q.Query(ctx, fmt.Sprintf(`group by (__name__) (%s)`, m), end) }\n"),
                          ("a.go", 'package a\n\nfunc f() { q.Query(ctx, fmt.Sprintf("rate(%s[%s])", m, w), end) }\n')):
            self.assertNotIn("ACR-APP-001", ids(name, src, kinds(name, src)), src)

    def test_promqls_offset_and_influxs_flux_are_not_sql(self):
        for name, src in (("a.py", 'prom.query(f"{metric} offset 5m")\n'), ("a.py", 'prom.query(f"up offset {window}")\n'),
                          ("a.py", 'prom.query(f"node_memory_free_bytes{{{labels}}} offset {n}h")\n'), ("a.js", "prom.query(`${metric} offset 1d`)\n"),
                          ("a.go", 'package a\n\nfunc f() { q.Query(ctx, fmt.Sprintf("%s offset 5m", m), end) }\n'),
                          ("a.py", "api.query(f'from(bucket:\"{b}\") |> range(start: -1h)', org=org)\n"),
                          ("a.py", 'api.query(f"""\nimport "strings"\nfrom(bucket: "{b}")\n  |> range(start: {start})\n""")\n'),
                          ("a.js", "for await (const row of api.query(`from(bucket: \"${b}\") |> last()`)) {}\n")):
            self.assertNotIn("ACR-APP-001", ids(name, src, kinds(name, src)), src)

    def test_sqls_own_offset_is_reported(self):
        for src in ('db.query(f"{base} limit {n} offset {m}")\n', 'db.query(f"{base} OFFSET {m}")\n', 'db.query(f"SELECT a FROM t OFFSET {m}")\n',
                    'db.query(f"{base} offset 20 rows fetch next {n} rows only")\n', 'db.query(f"SELECT a FROM (bucket) WHERE b = {b}")\n'):
            self.assertIn("ACR-APP-001", ids("a.py", src, kinds("a.py", src)), src)

    def test_sql_that_looks_a_little_like_promql_is_reported(self):
        for name, src in (("a.py", 'db.query(f"SELECT sum(x) FROM t WHERE id={x}")\n'),
                          ("a.py", 'db.query(f"{base} group by ({col})")\n'),
                          ("a.py", 'db.query(f"{statement}")\n'),
                          ("a.py", 'db.execute(f"sum({x})")\n'),
                          ("a.js", "db.query(`select max(a) from t where id=${id}`)\n"),
                          ("a.go", 'package a\n\nfunc f() { db.Query(fmt.Sprintf("SELECT count(*) FROM %s", t)) }\n')):
            self.assertIn("ACR-APP-001", ids(name, src, kinds(name, src)), src)

    def test_a_row_of_question_marks_is_the_parameterised_form(self):
        safe = ("db.execute(f'SELECT * FROM t WHERE id IN ({placeholders})', ids)\n", 'db.execute(\n    "SELECT a "\n    f"FROM t WHERE id IN ({id_placeholders})",\n    ids)\n',
                "db.execute(f\"DELETE FROM t WHERE id IN ({','.join('?' * len(ids))})\", ids)\n", "db.execute(f\"DELETE FROM t WHERE id IN ({', '.join(['%s'] * n)})\", ids)\n",
                "db.execute(f\"DELETE FROM t WHERE id IN ({','.join('?' for _ in ids)})\", ids)\n")
        built = ("db.execute(f'SELECT * FROM {table} WHERE id IN ({placeholders})', ids)\n", "db.execute(f\"DELETE FROM t WHERE id IN ({','.join(ids)})\")\n",
                 "db.execute(f'SELECT * FROM t WHERE id IN ({placeholders})' + order, ids)\n", "db.execute(f'SELECT * FROM t WHERE {placeholders_or_all}')\n")
        for src in safe:
            self.assertEqual(self.found("store.py", src), [], src)
        for src in built:
            self.assertEqual(len(self.found("store.py", src)), 1, src)
        go = "package a\n\nfunc f() {{ db.Query({}, args...) }}\n"
        for call, want in (("`SELECT a FROM t WHERE id IN (`+placeholders+`)`", 0), ('fmt.Sprintf("SELECT a FROM t WHERE id IN (%s)", placeholders)', 0),
                           ("`SELECT a FROM `+table+` WHERE id IN (`+placeholders+`)`", 1), ('fmt.Sprintf("SELECT a FROM %s WHERE id IN (%s)", t, placeholders)', 1)):
            self.assertEqual(ids("a.go", go.format(call), {"app", "lang:go"}).count("ACR-APP-001"), want, call)

    def test_a_data_frame_or_a_command_line_is_not_sql(self):
        for name, src in (("a.py", 'df.query(f"price > {low} and region == \'{region}\'")\n'),
                          ("a.py", 'frame.query(f"{column} in @names")\n'),
                          ("a.py", 'df.query("score >= %s" % cutoff)\n'),
                          ("a.py", 'result = cmd.execute(\n    f"kubectl get pods -n {ns} "\n    f"--limit={n} -o json"\n)\n'),
                          ("a.py", 'cmd.execute(f"{runtime} --version", check=False)\n'), ("a.py", 'cmd.execute(f"{kubectl} create ns {ns}")\n'),
                          ("a.js", "request.get(url).query(`appNamespace=${ns}`)\n")):
            self.assertNotIn("ACR-APP-001", ids(name, src, kinds(name, src)), src)

    def test_a_statement_of_any_kind_is_still_sql(self):
        for name, src in (("a.py", 'cur.execute(f"PRAGMA table_info({t})")\n'), ("a.py", 'cur.execute(f"-- totals\\n  show columns from {t}")\n'),
                          ("a.py", 'cur.execute(f"{cte} SELECT 1")\n'), ("a.py", 'cur.execute(f"{base} {condition}")\n'),
                          ("a.py", 'cur.execute(f"""\n    ALTER TABLE {t} ADD c int\n""")\n'), ("a.py", 'client.query(f"{q} limit {n}")\n'),
                          ("a.py", 'duck.query(f"(select * from {t})")\n'), ("a.js", 'knex.raw("lower(" + column + ")")\n')):
            self.assertIn("ACR-APP-001", ids(name, src, kinds(name, src)), src)

    def test_a_value_joined_to_sql_that_holds_a_quote_is_reported(self):
        # the textbook case: the statement's own ' closed the string for the rule, and nothing after it looked like a join
        for src in ("""cur.execute("SELECT * FROM users WHERE name = '" + name + "'")\n""",
                    """cur.execute('SELECT * FROM "users" WHERE id = ' + uid)\n""",
                    """cur.execute("SELECT * FROM users WHERE name = '{}'".format(name))\n""",
                    """cur.execute("UPDATE t SET note = 'it''s' WHERE id = %d" % row_id)\n""",
                    """cur.execute(rf"SELECT * FROM t WHERE name ~ '\\d+{suffix}'")\n"""):
            self.assertEqual(self.found("store.py", src), [(1, None)], src)
        self.assertEqual(self.found("store.js", """db.query("SELECT * FROM users WHERE name = '" + req.body.name + "'")\n"""), [(1, None)])

    def test_a_statement_written_over_several_lines(self):
        self.assertEqual(self.found("store.py", 'cur.execute(\n    f"SELECT * FROM users WHERE id = {uid}"\n)\n'), [(1, 2)])
        self.assertEqual(self.found("store.py", 'cur.execute("""\n    SELECT * FROM users\n    WHERE id = %s\n""" % uid)\n'), [(1, 4)])
        self.assertEqual(self.found("store.py", 'cur.execute(\n    "SELECT * FROM users "\n    "WHERE id = " + uid\n)\n'), [(1, 3)])

    def test_a_template_literal_however_it_is_written(self):
        for src, at in (("db.query(`SELECT * FROM users WHERE id = ${id}`)\n", (1, None)),
                        ("await db.query(\n  `SELECT * FROM users WHERE id = ${id}`,\n)\n", (1, 2)),
                        ("await db.query(`\n  SELECT *\n  FROM users\n  WHERE name = '${name}'\n`)\n", (1, 4)),
                        ("const rows = await pool.query<User[]>(`SELECT * FROM users WHERE id = ${id}`)\n", (1, None)),
                        ("await conn.execute(`DELETE FROM users WHERE id = ${id}`)\n", (1, None))):
            self.assertEqual(self.found("store.js", src), [at], src)
        for src in ("await db.query(`\n  SELECT *\n  FROM users\n  WHERE id = $1\n`, [id])\nconst s = `${id}`\n",
                    "await db.query(\n  // `SELECT ${x}`\n  sql, [id])\n", "client.query(`\n  up{job=\"${job}\"}\n`)\n"):
            self.assertEqual(self.found("store.js", src), [], src)

    def test_prismas_unsafe_calls(self):
        for src, at in (("await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${id}`)\n", (1, None)),
                        ("await tx.$executeRawUnsafe('DELETE FROM users WHERE id = ' + id)\n", (1, None)),
                        ("await prisma.$queryRawUnsafe<User[]>(\n  `SELECT * FROM users WHERE id = ${id}`)\n", (1, 2))):
            self.assertEqual(self.found("store.js", src), [at], src)
        for src in ("await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`\n", "await prisma.$queryRawUnsafe('SELECT * FROM users WHERE id = $1', id)\n"):
            self.assertEqual(self.found("store.js", src), [], src)

    def test_a_percent_or_a_quote_inside_the_statement_is_not_formatting(self):
        for src in ("""cur.execute("SELECT * FROM users WHERE name LIKE '%admin%'")\n""",
                    """cur.execute("SELECT * FROM t WHERE created > '2026-01-01' AND name = %s", (name,))\n""",
                    """cur.execute("SELECT * FROM users " + "WHERE id = %s", (uid,))\n""",
                    """cur.execute(\n    "SELECT * FROM users "\n    "WHERE id = %s",\n    (uid,),\n)\n""",
                    '''"""Run it with cur.execute("SELECT " + column) and see."""\n''',
                    """# cur.execute("SELECT * FROM t WHERE id = " + uid)\n"""):
            self.assertEqual(self.found("store.py", src), [], src)


class ShellCallHoweverItIsWritten(unittest.TestCase):
    def found(self, src):
        return [(f.line, f.end_line) for f in run_rules("job.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-002"]

    def test_shell_true_on_a_later_line_of_the_call(self):
        self.assertEqual(self.found('import subprocess\nsubprocess.run(\n    f"tar xf {name}",\n    shell=True,\n)\n'), [(2, 4)])
        self.assertEqual(self.found("subprocess.Popen(cmd, stdout=PIPE,\n                 shell = True)\n"), [(1, 2)])

    def test_the_module_or_its_functions_under_another_name(self):
        self.assertEqual(self.found("import subprocess as sp\nsp.check_output(cmd, shell=True)\n"), [(2, None)])
        self.assertEqual(self.found("import os, subprocess as sp\nsp.run(cmd, shell=True)\n"), [(2, None)])
        self.assertEqual(self.found("from subprocess import Popen, run as launch\nPopen(cmd, shell=True)\nlaunch(cmd, shell=True)\n"),
                         [(2, None), (3, None)])
        self.assertEqual(self.found('from os import system\nsystem("rm -rf " + path)\n'), [(2, None)])

    def test_the_calls_that_always_start_a_shell(self):
        for src in ('import subprocess as sp\nout = sp.getoutput(f"git log {ref}")\n', 'from subprocess import getstatusoutput\ncode, out = getstatusoutput("git log " + ref)\n',
                    'import asyncio\np = await asyncio.create_subprocess_shell(f"git log {ref}", stdout=PIPE)\n',
                    'from asyncio import create_subprocess_shell\np = await create_subprocess_shell(cmd)\n'):
            self.assertEqual(self.found(src), [(2, None)], src)
        for src in ('import asyncio\np = await asyncio.create_subprocess_exec("git", "log", ref)\n', "out = device.getoutput(port)\n"):
            self.assertEqual(self.found(src), [], src)

    def test_other_calls_and_mentions_are_quiet(self):
        for src in ('import subprocess\nsubprocess.run(\n    ["ls", "-l"],\n    check=True,\n)\n',
                    "import subprocess\nsubprocess.run(cmd, shell=False)\nrender(page, shell=True)\n",
                    "from invoke import run\nrun(cmd, shell=True)\n",                       # another library's run
                    'def clean():\n    """Never call os.system(cmd) here."""\n',
                    'log.info("subprocess.run(x, shell=True) is banned")\n',
                    "# subprocess.run(cmd, shell=True)\n"):
            self.assertEqual(self.found(src), [], src)


class HashDeclaredNotForSecurity(unittest.TestCase):
    """The rule is "Weak hash used for security". usedforsecurity=False is how Python code says a digest is a cache key
    or a checksum, and what FIPS builds require of such calls."""

    def found(self, src):
        return [f.line for f in run_rules("cache.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-007"]

    def test_a_digest_declared_not_for_security_is_quiet(self):
        for src in ("key = hashlib.md5(data, usedforsecurity=False).hexdigest()\n",
                    "etag = hashlib.sha1(body, usedforsecurity = False)\n",
                    "h = hashlib.md5(\n    b''.join(parts),\n    usedforsecurity=False,\n)\n"):
            self.assertEqual(self.found(src), [], src)

    def test_the_others_are_still_reported(self):
        self.assertEqual(self.found("sig = hashlib.md5(pw).hexdigest()\n"), [1])
        self.assertEqual(self.found("sig = hashlib.md5(pw, usedforsecurity=True).hexdigest()\n"), [1])
        self.assertEqual(self.found("a = hashlib.sha1(x)\nb = hashlib.md5(y, usedforsecurity=False)\n"), [1])
        self.assertEqual(self.found("a = hashlib.md5(x); b = other(y, usedforsecurity=False)\n"), [1])

    def test_a_hash_by_its_name_in_a_string_or_by_an_imported_name(self):
        for src in ('import hashlib\nsig = hashlib.new("md5", pw)\n', "import hashlib\nsig = hashlib.new(name='SHA1')\n", "from hashlib import md5\nsig = md5(pw)\n",
                    "from hashlib import sha256, sha1 as digest\nsig = digest(pw)\n", "import hashlib as h\nsig = h.md5(pw)\n", 'from hashlib import new\nsig = new("md5")\n'):
            self.assertEqual(self.found(src), [2], src)
        for src in ('import hashlib\nsig = hashlib.new("sha256", pw)\n', 'import hashlib\nsig = hashlib.new("md5", pw, usedforsecurity=False)\n', "import hashlib\nsig = hashlib.new(algorithm)\n",
                    "from hashlib import sha256\nsig = sha256(pw)\n", "def md5(path):\n    return read(path)\nsum_ = md5(p)\n", "from hashlib import md5\n\nDOC = 'md5(x)'\n",
                    "from hashlib import md5\nkey = md5(x, usedforsecurity=False)\n"):
            self.assertEqual(self.found(src), [], src)


class NodeHash(unittest.TestCase):
    def test_the_name_in_any_case(self):
        for name, weak in (("'md5'", True), ('"MD5"', True), ("'SHA1'", True), ("`sha1`", True), ("'sha256'", False), ("'SHA1-256'", False), ("algorithm", False)):
            self.assertEqual("ACR-APP-007" in ids("sum.js", f"const sum = crypto.createHash({name}).update(body);\n", {"app", "lang:javascript"}), weak, name)


class GoMinimumVersion(unittest.TestCase):
    def test_a_version_set_on_a_config_that_exists(self):
        for line, old in (("cfg.MinVersion = tls.VersionTLS10", True), ("srv.TLSConfig.MinVersion=tls.VersionTLS11", True), ("cfg.MinVersion = tls.VersionTLS12", False),
                          ("if cfg.MinVersion == tls.VersionTLS10 {", False), ("cfg.MaxVersion = tls.VersionTLS10", False)):
            self.assertEqual("ACR-APP-014" in ids("srv.go", f"package x\n\nfunc f() {{\n\t{line}\n}}\n", {"app", "lang:go"}), old, line)


class BracketsInsideStrings(unittest.TestCase):
    def found(self, src, rule_id, path="job.py", kind="lang:python"):
        return [f.line for f in run_rules(path, src, {"app", kind}) if f.rule_id == rule_id]

    def test_a_bracket_in_an_argument_does_not_end_the_call(self):
        self.assertEqual(self.found("import subprocess\nsubprocess.run(\"grep -c ')' \" + name, shell=True)\n", "ACR-APP-002"), [2])
        self.assertEqual(self.found("arr = np.load('a)b.npy', allow_pickle=True)\n", "ACR-APP-004"), [1])
        self.assertEqual(self.found("requests.get('https://example.com/a)b', timeout=5)\n", "ACR-APP-021"), [])
        self.assertEqual(self.found('c := http.Client{Transport: t, Name: "}", Timeout: time.Second}\n', "ACR-APP-020", "c.go", "lang:go"), [])

    def test_a_bracket_in_an_argument_does_not_take_in_the_next_call(self):
        src = "a = requests.get('https://example.com/(a')\nb = requests.get(url, timeout=5)\n"
        self.assertEqual(self.found(src, "ACR-APP-021"), [1])
        # an apostrophe in a comment opens no string
        self.assertEqual(self.found("requests.get(\n    url,  # don't wait\n    timeout=5,\n)\nx = 'a'\n", "ACR-APP-021"), [])


class DebugMode(unittest.TestCase):
    def found(self, src):
        return [(f.line, f.end_line) for f in run_rules("app.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-006"]

    def test_debug_after_a_nested_call_or_on_a_later_line(self):
        self.assertEqual(self.found('app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)\n'), [(1, None)])
        self.assertEqual(self.found("app.run(\n    port=5000,\n    debug=True,\n)\n"), [(1, 4)])

    def test_debug_set_on_the_application(self):
        for line in ("app.debug = True", 'app.config["DEBUG"] = True', "    self.app.config['DEBUG'] = True", "application.debug = True"):
            self.assertEqual(self.found(line + "\n"), [(1, None)], line)
            self.assertEqual(ids("tests/test_views.py", line + "\n", {"app", "lang:python"}), [], line)
        for line in ("app.debug = settings.debug", "app.debug == True", 'app.config["DEBUG"] = False', "app.config['DEBUG_TB'] = True", "log.debug = True"):
            self.assertEqual(self.found(line + "\n"), [], line)

    def test_other_calls_and_mentions_are_quiet(self):
        for src in ("app.run(\n    port=5000,\n    # debug=True,\n)\n", "app.run(port=port(debug=True))\n",
                    "asyncio.run(main(), debug=True)\n", 'app.run(title="debug=True")\n',
                    'def serve():\n    """Never app.run(debug=True) in production."""\n', "app.run(debug=False)\n"):
            self.assertEqual(self.found(src), [], src)


class JavaScriptTests(unittest.TestCase):
    """A test beside the code it tests, the usual place in a JavaScript project, is known by its name."""
    SRC = ('import OpenAI from "openai";\nconst agent = new https.Agent({ rejectUnauthorized: false });\n'
           "await db.query(`INSERT INTO users VALUES ('${name}')`);\nconst ai = new OpenAI({ dangerouslyAllowBrowser: true });\n"
           'await ai.responses.create({ model, input: "hi" });\n')
    FOUND = ["ACR-AI-005", "ACR-AI-006", "ACR-APP-001", "ACR-APP-005"]

    def test_a_test_by_its_name_or_its_directory(self):
        for path in ("src/db.test.ts", "src/db.spec.ts", "app/Login.test.tsx", "lib/db.spec.mjs", "src/__tests__/db.ts"):
            self.assertEqual(ids(path, self.SRC, kinds(path, self.SRC)), [], path)

    def test_a_file_that_only_sounds_like_one(self):
        for path in ("src/db.ts", "src/latest.ts", "src/test.config.ts", "src/spec.ts", "src/contest.test/db.ts"):
            self.assertEqual(ids(path, self.SRC, kinds(path, self.SRC)), self.FOUND, path)


class FlaskSettings(unittest.TestCase):
    """Flask's own way to set one is app.config["NAME"] = value; a class or a dict of settings is the other."""

    def test_a_check_turned_off_in_app_config(self):
        for name, rule_id in (("WTF_CSRF_ENABLED", "ACR-APP-018"), ("WTF_CSRF_CHECK_DEFAULT", "ACR-APP-018"),
                              ("SESSION_COOKIE_SECURE", "ACR-APP-015"), ("SESSION_COOKIE_HTTPONLY", "ACR-APP-015")):
            for line in (f'app.config["{name}"] = False', f"app.config['{name}'] = False", f'SETTINGS = {{"{name}": False}}', f"app.config.update({name}=False)", f"    {name} = False"):
                self.assertEqual(ids("app.py", line + "\n", {"app", "lang:python"}), [rule_id], line)
                self.assertEqual(ids("app.py", line.replace("False", "True") + "\n", {"app", "lang:python"}), [], line)
            self.assertEqual(ids("app.py", f'if app.config["{name}"] == False:\n    warn()\n', {"app", "lang:python"}), [], name)

    def test_a_test_client_posts_without_a_token(self):
        for path in ("tests/conftest.py", "app/test_forms.py"):
            self.assertEqual(ids(path, 'app.config["WTF_CSRF_ENABLED"] = False\n', {"app", "lang:python"}), [], path)


class CookieFlags(unittest.TestCase):
    def found(self, src):
        return [(f.line, f.end_line) for f in run_rules("app.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-015"]

    def test_a_flag_after_a_nested_call_or_on_a_later_line(self):
        self.assertEqual(self.found('resp.set_cookie("session", sign(uid), httponly=False)\n'), [(1, None)])
        self.assertEqual(self.found('resp.set_cookie(\n    "session",\n    token,\n    secure=False,\n)\n'), [(1, 5)])
        self.assertEqual(self.found('resp.set_cookie(\n    "session",\n    token,\n    secure=True,\n    httponly=True,\n)\n'), [])
        self.assertEqual(self.found('resp.set_cookie("session", sign(uid, secure=False), httponly=True)\n'), [])


class JwtDecode(unittest.TestCase):
    def found(self, src):
        return [(f.line, f.end_line) for f in run_rules("auth.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-008"]

    def test_verify_false_after_a_nested_call_or_on_a_later_line(self):
        self.assertEqual(self.found("claims = jwt.decode(bearer(request), verify=False)\n"), [(1, None)])
        self.assertEqual(self.found("claims = jwt.decode(\n    token,\n    verify=False,\n)\n"), [(1, 4)])
        self.assertEqual(self.found("claims = jwt.decode(\n    token,\n    key,\n    algorithms=['HS256'],\n)\n"), [])

    def test_none_anywhere_among_the_algorithms(self):
        self.assertEqual(self.found('jwt.decode(token, key, algorithms=["HS256", "none"])\n'), [(1, None)])
        self.assertEqual(self.found('jwt.decode(token, key, algorithms=["HS256"], options=["none"])\n'), [])


class TlsVerification(unittest.TestCase):
    def found(self, src):
        return [f.line for f in run_rules("client.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-005"]

    def test_a_negated_name_set_to_false_leaves_verification_on(self):
        for src in ("Config(insecure_skip_tls_verify=False)\n", "skip_verify = False\n", "no_verify = False\n",
                    "jwt.decode(token(), verify=False)\n", "jwt.decode(\n    token,\n    verify=False,\n)\n"):
            self.assertEqual(self.found(src), [], src)
        for src in ("requests.get(url, verify=False)\n", "session.verify = False\n", "tls_verify = False\n",
                    "c(skip_verify=False, verify=False)\n", "a = jwt.decode(t, k); requests.get(url, verify=False)\n"):
            self.assertEqual(self.found(src), [1], src)

    def test_the_kubernetes_and_elasticsearch_clients(self):
        for src in ("configuration.verify_ssl = False\n", 'Elasticsearch(url, verify_certs=False)\n', "connect(verify_tls=False)\n"):
            self.assertEqual(self.found(src), [1], src)
        for src in ("configuration.verify_ssl = True\n", "no_verify_ssl = False\n", "verify_signature = False\n"):
            self.assertEqual(self.found(src), [], src)

    def test_aiohttps_connector(self):
        for src in ("conn = aiohttp.TCPConnector(ssl=False)\n", "s = ClientSession(connector=TCPConnector(limit=10, ssl = False))\n"):
            self.assertEqual(self.found(src), [1], src)
        for src in ("conn = aiohttp.TCPConnector(ssl=ctx)\n", "pool = asyncpg.create_pool(dsn, ssl=False)\n", "a = TCPConnector(limit=5); connect(ssl=False)\n"):
            self.assertEqual(self.found(src), [], src)

    def test_nodes_switch_however_it_is_set(self):
        for line, off in (("process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';", True), ('process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0";', True),
                          ("spawn(cmd, { env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } });", True), ('process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "1";', False),
                          ("if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') warn();", False)):
            self.assertEqual("ACR-APP-005" in ids("client.ts", line + "\n", {"app", "lang:typescript"}), off, line)

    def test_the_standard_librarys_way_to_check_no_certificate(self):
        for src in ("ctx.verify_mode = ssl.CERT_NONE\n", 'urllib3.PoolManager(cert_reqs="CERT_NONE")\n', "ssl.wrap_socket(s, cert_reqs=ssl.CERT_NONE)\n",
                    "ctx.verify_mode = CERT_NONE\n"):
            self.assertEqual(self.found(src), [1], src)
        self.assertEqual(self.found("pool = urllib3.PoolManager(\n    cert_reqs=ssl.CERT_NONE,\n)\nconn.cert_reqs = 'CERT_NONE'\n"), [2, 4])
        # a client that OpenAPI generates picks the value by its own setting, which is on unless somebody turns it off
        for src in ("if cfg.verify_ssl:\n    cert_reqs = ssl.CERT_REQUIRED\nelse:\n    cert_reqs = ssl.CERT_NONE\n", "ctx.verify_mode = ssl.CERT_REQUIRED\n", "if ctx.verify_mode == ssl.CERT_NONE:\n    raise ValueError\n", '"""verify_mode = ssl.CERT_NONE"""\n'):
            self.assertEqual(self.found(src), [], src)


class CorsWildcard(unittest.TestCase):
    def test_a_quoted_star_in_javascript(self):
        for origin, loose in (("'*'", True), ('"*"', True), ("true", True), ("'https://app.example.com'", False), ("trueOrigin", False)):
            for src in (f"app.use(cors({{ origin: {origin}, credentials: true }}));\n", f"cors({{\n  credentials: true,\n  origin: {origin}\n}})\n"):
                self.assertEqual("ACR-APP-009" in ids("server.js", src, {"app", "lang:javascript"}), loose, src)
        self.assertNotIn("ACR-APP-009", ids("server.js", "app.use(cors({ origin: '*' }));\n", {"app", "lang:javascript"}))


    def test_the_two_headers_in_each_language_and_form(self):
        call = "res.setHeader('Access-Control-Allow-Origin', '{}');\nres.setHeader('Access-Control-Allow-Credentials', {});\n"
        entry = 'headers: {{\n  "Access-Control-Allow-Origin": "{}",\n  "Access-Control-Allow-Credentials": {},\n}}\n'
        item = 'r.headers["Access-Control-Allow-Origin"] = "{}"\nr.headers["Access-Control-Allow-Credentials"] = {}\n'
        for name, lang, src in (("a.js", "javascript", call), ("a.ts", "typescript", entry), ("a.py", "python", item)):
            for origin, allowed, loose in (("*", '"true"', True), ("*", '"false"', False), ("https://app.example.com", '"true"', False)):
                self.assertEqual("ACR-APP-009" in ids(name, src.format(origin, allowed), {"app", f"lang:{lang}"}), loose, src)
        self.assertIn("ACR-APP-009", ids("a.ts", entry.format("*", "true"), {"app", "lang:typescript"}))

    def test_flask_cors_lets_every_origin_in_by_default(self):
        found = lambda src: [(f.line, f.end_line) for f in run_rules("app.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-009"]  # noqa: E731
        self.assertEqual(found("CORS(app, supports_credentials=True)\n"), [(1, None)])
        self.assertEqual(found("CORS(\n    app,\n    supports_credentials=True,\n)\n"), [(1, 4)])
        for src in ("CORS(app)\n", 'CORS(app, origins=["https://app.example.com"], supports_credentials=True)\n', "CORS(app, origins=ORIGINS, supports_credentials=True)\n",
                    'CORS(app, resources={r"/api/*": {"origins": ORIGINS}}, supports_credentials=True)\n', "CORS(app, supports_credentials=True, **options)\n",
                    'app.config["CORS_ORIGINS"] = ORIGINS\nCORS(app, supports_credentials=True)\n'):
            self.assertEqual(found(src), [], src)

    def test_a_server_that_a_test_starts(self):
        for name, lang, src in (("proxy_test.go", "go", 'w.Header().Set("Access-Control-Allow-Origin", "*")\nw.Header().Set("Access-Control-Allow-Credentials", "true")\n'),
                                ("test/proxy.test.ts", "typescript", "await upstream({ 'Access-Control-Allow-Credentials': 'true', 'Access-Control-Allow-Origin': '*' });\n")):
            self.assertNotIn("ACR-APP-009", ids(name, src, {"app", f"lang:{lang}"}), name)
            self.assertIn("ACR-APP-009", ids("proxy" + name[name.rindex("."):], src, {"app", f"lang:{lang}"}), name)

    def test_a_list_of_origins_with_a_name(self):
        # as FastAPI's own documentation writes it
        use = "\napp.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True)\n"
        for listed, lines in (('origins = ["*"]', [1]), ('ALLOWED_ORIGINS: list[str] = ["*"]', [1]), ('origins = ["https://app.example.com"]', []), ('methods = ["*"]', [])):
            found = [f.line for f in run_rules("main.py", listed + use, {"app", "lang:python"}) if f.rule_id == "ACR-APP-009"]
            self.assertEqual(found, lines, listed)
        self.assertNotIn("ACR-APP-009", ids("main.py", 'origins = ["*"]' + use.replace("True", "False"), {"app", "lang:python"}))


class NamesTheRequestGoesBy(unittest.TestCase):
    """A Django class-based view has the request as self.request, and Express's query is often read with brackets."""

    def test_the_request_of_a_class_based_view(self):
        for line, rule_id in (('return redirect(self.request.GET.get("next"))', "ACR-APP-012"), ('return FileResponse(open(self.request.GET["file"], "rb"))', "ACR-APP-013"),
                              ('open(f"/srv/{self.request.GET[\'name\']}")', "ACR-APP-013"), ('re.compile(self.request.GET["q"])', "ACR-APP-016")):
            self.assertEqual(ids("views.py", line + "\n", {"app", "lang:python"}), [rule_id], line)
        for line in ('redirect(self.request.build_absolute_uri("/"))', 'redirect(self.get_success_url())', 'redirect(other.request.GET["next"])'):
            self.assertEqual(ids("views.py", line + "\n", {"app", "lang:python"}), [], line)

    def test_a_field_in_brackets(self):
        for line, rule_id in (('res.redirect(req.query["next"]);', "ACR-APP-012"), ("res.redirect(302, req.body['url']);", "ACR-APP-012"),
                              ('res.sendFile(path.join(root, req.params["file"]));', "ACR-APP-013"), ("new RegExp(req.query['q'], 'i');", "ACR-APP-016")):
            self.assertEqual(ids("r.ts", line + "\n", {"app", "lang:typescript"}), [rule_id], line)
        for line in ('res.redirect(ROUTES[req.query["next"]]);', "res.sendFile(names[req.params['file']]);"):
            self.assertEqual(ids("r.ts", line + "\n", {"app", "lang:typescript"}), [], line)


class PathsJoinedFromTheRequest(unittest.TestCase):
    def found(self, src, path="v.py", lang="python"):
        return "ACR-APP-013" in ids(path, src + "\n", {"app", f"lang:{lang}"})

    def test_a_name_joined_to_a_directory_is_still_the_requests(self):
        for src in ('open(os.path.join(UPLOADS, request.args["name"]))', 'return send_file(os.path.join(app.root_path, "files", request.args.get("name")))',
                    'os.remove(os.path.join(UPLOADS, request.form["name"]))'):
            self.assertTrue(self.found(src), src)
        for src in ("fs.readFile(path.join(dir, req.params.name), cb);", "res.sendFile(path.resolve(root, req.query.file));",
                    "res.download(path.join(__dirname, 'files', req.params.name));"):
            self.assertTrue(self.found(src, "r.js", "javascript"), src)

    def test_a_file_read_by_a_promise_or_written(self):
        for src in ("await fs.promises.readFile(path.join(dir, req.params.name));", "await fsPromises.readFile(`./up/${req.params.name}`);",
                    "fs.writeFileSync(path.join(dir, req.body.name), data);", "stream.pipe(fs.createWriteStream(req.query.file));", "fs.readFileSync(req.query.file)"):
            self.assertTrue(self.found(src, "r.js", "javascript"), src)
        for src in ("await fs.promises.writeFile(out, req.body.text);", "fs.writeFileSync(path.join(dir, 'log.txt'), req.body.text);", "await store.readFile(req.params.name);"):
            self.assertFalse(self.found(src, "r.js", "javascript"), src)

    def test_the_path_of_the_request_itself_in_go(self):
        for src in ("f, err := os.Open(filepath.Join(root, r.URL.Path))", "b, err := os.ReadFile(root + r.URL.Path)", 'p := filepath.Join(dir, strings.TrimPrefix(req.URL.Path, "/files/"))'):
            self.assertTrue(self.found("package web\n\n" + src, "f.go", "go"), src)
        for src in ("f, err := os.Open(filepath.Join(root, filepath.Clean(r.URL.Path)))", "u.Path = path.Join(u.Path, r.URL.Path)", "if r.URL.Path == \"/\" {", "os.Stat(index) // r.URL.Pathname"):
            self.assertFalse(self.found("package web\n\n" + src, "f.go", "go"), src)

    def test_a_name_that_is_cleaned_or_is_not_the_requests(self):
        for src in ('open(os.path.join(UPLOADS, secure_filename(request.args["name"])))', 'open(os.path.join(UPLOADS, name)).read(request.args["n"])',
                    'send_file(os.path.join(UPLOADS, name), download_name=request.args["as"])'):
            self.assertFalse(self.found(src), src)
        self.assertFalse(self.found("fs.readFile(path.join(dir, path.basename(req.params.name)), cb);", "r.js", "javascript"))
        self.assertFalse(self.found("res.sendFile(path.join(dir, 'index.html'), req.query.o);", "r.js", "javascript"))


class PredictableSecrets(unittest.TestCase):
    def found(self, src, path="a.py", kind="lang:python"):
        return [f.line for f in run_rules(path, src, {"app", kind}) if f.rule_id == "ACR-APP-010"]

    def test_counts_and_ids_of_a_models_tokens_are_not_secrets(self):
        for src in ("num_tokens = random.randint(1, 512)\n", "max_tokens=random.choice([64, 128]),\n", "tokens = random.choices(vocab, k=8)\n",
                    "token_ids = [random.randint(0, 100) for _ in range(8)]\n", "footprint = random.random()\n",
                    '{"prompt_tokens": random.randint(1, 9)}\n'):
            self.assertEqual(self.found(src), [], src)

    def test_the_random_value_has_to_be_the_secrets_own(self):
        for src in ("client(api_key=key, seed=random.randint(0, 9))\n", '{"token": token, "jitter": random.random()}\n',
                    "if token == expected and random.random() < 0.1:\n"):
            self.assertEqual(self.found(src), [], src)

    def test_secrets_are_still_reported(self):
        for src in ('token = "".join(random.choice(chars) for _ in range(32))\n', "reset_token = str(random.randint(0, 999999))\n",
                    "otp = random.randint(100000, 999999)\n", "user_otp: str = str(random.randrange(10**6))\n",
                    '{"id": 1, "password": random.choice(words)}\n', "invite_tokens = [random.random() for _ in users]\n",
                    "admin_token = random.random()\n", "loginToken = random.random()\n", "userOtp = random.random()\n",
                    "save(token=random.getrandbits(64), user=user)\n"):
            self.assertEqual(self.found(src), [1], src)
        self.assertEqual(self.found("const sessionId = Math.random().toString(36)\n", "a.js", "lang:javascript"), [1])
        self.assertEqual(self.found("const resetToken: string = pick(a, Math.random())\n", "a.ts", "lang:typescript"), [1])
        go = 'import "math/rand"\nfunc f() {\n\ttoken := rand.Intn(9)\n\tnumTokens := rand.Intn(9)\n}\n'
        self.assertEqual(self.found(go, "a.go", "lang:go"), [3])

    def test_characters_joined_over_several_lines(self):
        src = 'token = "".join(\n    random.choice(string.ascii_letters + string.digits) for _ in range(32)\n)\n'
        self.assertEqual(self.found(src), [1])
        for other in (src.replace("random.choice", "secrets.choice"), src.replace("token", "label"), "# " + src,
                      'token = "".join(\n    parts\n)\nx = random.choice(y)\n'):
            self.assertEqual(self.found(other), [], other)


class UnsafeLoads(unittest.TestCase):
    def found(self, src):
        return [f.line for f in run_rules("load.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-004"]

    def test_the_module_or_its_functions_under_another_name(self):
        for src in ("import pickle as pkl\nm = pkl.load(f)\n", "from pickle import loads\nm = loads(data)\n",
                    "import _pickle as cp\nm = cp.loads(data)\n", "from joblib import load as read\nm = read(path)\n",
                    "import pandas\ndf = pandas.read_pickle(p)\n", "from yaml import load, FullLoader\nc = load(f, Loader=FullLoader)\n",
                    "import numpy\na = numpy.load(p, allow_pickle=True)\n"):
            self.assertEqual(self.found(src), [2], src)

    def test_other_functions_of_that_name_are_quiet(self):
        for src in ("from json import loads\nm = loads(data)\n", "from yaml import load, SafeLoader\nc = load(f, Loader=SafeLoader)\n",
                    "from pickle import dumps\ndef loads(x): pass\nloads(y)\n", "import pickle as pkl\npkl.dump(m, f)\n",
                    "import numpy as np\na = np.load(p)\n"):
            self.assertEqual(self.found(src), [], src)
        self.assertEqual(self.found("a, b = pickle.load(f), pickle.load(g)\n"), [1])

    def test_a_safe_loader_under_a_name_of_the_files_own(self):
        fallback = "try:\n    from yaml import {} as Loader\nexcept ImportError:\n    from yaml import {} as Loader\nc = yaml.load(f, Loader=Loader)\n"
        for src in (fallback.format("CSafeLoader", "SafeLoader"), "class Loader(yaml.SafeLoader):\n    pass\nc = yaml.load_all(text, Loader)\n",
                    "L = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)\nc = yaml.load(\n    f,\n    Loader=L,\n)\n", "_Loader = yaml.CSafeLoader\nc = yaml.load(f, _Loader)\n"):
            self.assertEqual(self.found(src), [], src)
        for src, line in ((fallback.format("CLoader", "Loader"), 5), (fallback.format("CLoader", "SafeLoader"), 5),
                          ("class Loader(yaml.Loader):\n    pass\nc = yaml.load(text, Loader)\n", 3), ("class L(yaml.SafeLoader):\n    pass\nc = yaml.load(L)\n", 3),
                          ("class L(yaml.SafeLoader):\n    pass\nc = yaml.load(f, Loader=yaml.Loader)\n", 3)):
            self.assertEqual(self.found(src), [line], src)

    def test_several_yaml_documents_and_a_shelf(self):
        for src in ("docs = list(yaml.load_all(f, Loader=yaml.FullLoader))\n", "docs = yaml.load_all(f)\n", "docs = yaml.unsafe_load_all(f)\n",
                    "db = shelve.open(path)\n"):
            self.assertEqual(self.found(src), [1], src)
        for src in ("docs = yaml.load_all(f, Loader=yaml.SafeLoader)\n", "docs = yaml.safe_load_all(f)\n", "f = open(path)\n"):
            self.assertEqual(self.found(src), [], src)


class CallsShownInAString(unittest.TestCase):
    CALLS = (("pickle.load(f)", "ACR-APP-004"), ("requests.get(url, verify=False)", "ACR-APP-005"), ("DEBUG = True", "ACR-APP-006"),
             ("hashlib.md5(data)", "ACR-APP-007"), ("etree.XMLParser(resolve_entities=True)", "ACR-APP-011"),
             ("ssl.SSLContext(ssl.PROTOCOL_TLSv1)", "ACR-APP-014"), ("tempfile.mktemp()", "ACR-APP-023"),
             ("AES.new(key, AES.MODE_ECB)", "ACR-APP-027"))

    def test_a_docstring_or_a_message_runs_nothing(self):
        for call, rule_id in self.CALLS:
            for src in (f'def f():\n    """Do not write\n\n    {call}\n    """\n', f'log.warning("{call} is not allowed")\n'):
                self.assertNotIn(rule_id, ids("a.py", src, {"app", "lang:python"}), src)

    def test_the_call_itself_is_reported_with_a_string_beside_it(self):
        for call, rule_id in self.CALLS:
            for src in (f'"""{call}"""\n{call}\n', f'{call}; log("{call}")\n'):
                self.assertEqual(ids("a.py", src, {"app", "lang:python"}).count(rule_id), 1, src)


class WorldWritableModes(unittest.TestCase):
    def found(self, src, path="a.py"):
        kind = "lang:go" if path.endswith(".go") else "lang:python"
        return [(f.line, f.end_line) for f in run_rules(path, src, {"app", kind}) if f.rule_id == "ACR-APP-025"]

    def test_the_mode_after_a_nested_call_or_on_a_later_line(self):
        self.assertEqual(self.found('os.WriteFile(filepath.Join(dir, "x"), data, 0666)\n', "a.go"), [(1, None)])
        self.assertEqual(self.found("os.MkdirAll(filepath.Dir(p), 0o777)\n", "a.go"), [(1, None)])
        self.assertEqual(self.found("os.chmod(os.path.join(a, b), 0o777)\n"), [(1, None)])
        self.assertEqual(self.found("os.chmod(\n    path,\n    0o666,\n)\n"), [(1, 4)])

    def test_other_modes_and_text_are_quiet(self):
        for src in ("os.chmod(os.path.join(a, b), 0o755)\n", "os.chmod(\n    path,\n    0o600,  # not 0o777\n)\n",
                    'os.chmod(path("0o777"), 0o600)\n', '"""os.chmod(p, 0o777) is wrong."""\n', "os.chmod(a, 0o600)\nx = 0o777\n"):
            self.assertEqual(self.found(src), [], src)
        self.assertEqual(self.found("os.MkdirAll(filepath.Dir(p), 0777 &^ mask)\n", "a.go"), [])
        self.assertEqual(self.found("os.Mkdir(filepath.Dir(p), 0755) // 0777\n", "a.go"), [])

    def test_a_mode_copied_from_another_file(self):
        self.assertEqual(self.found("tmp.chmod(target.stat().st_mode & 0o777)\n"), [])
        self.assertEqual(self.found("os.chmod(tmp, os.stat(target).st_mode | 0o666)\n"), [(1, None)])

    def test_a_umask_takes_the_bits_away(self):
        self.assertEqual(self.found("old = os.umask(0o177)\n"), [])
        self.assertEqual(self.found("os.umask(0o177); os.chmod(sock, 0o777)\n"), [(1, None)])


class AllowedHosts(unittest.TestCase):
    def found(self, src):
        return [f.line for f in run_rules("settings.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-017"]

    def test_a_wildcard_on_a_line_of_its_own_or_in_a_typed_list(self):
        self.assertEqual(self.found('ALLOWED_HOSTS = [\n    "api.example.com",\n    "*",\n]\n'), [3])
        self.assertEqual(self.found('ALLOWED_HOSTS: list[str] = ["*"]\n'), [1])
        for src in ('ALLOWED_HOSTS = [\n    "api.example.com",\n    # "*",\n]\n', 'ALLOWED_HOSTS = []\nCORS = ["*"]\n',
                    'ALLOWED_HOSTS = [".example.com"]\n'):
            self.assertEqual(self.found(src), [], src)


class CsrfExempt(unittest.TestCase):
    def test_a_class_based_view(self):
        for line, want in (('@method_decorator(csrf_exempt, name="dispatch")', True), ("@method_decorator([never_cache, csrf_exempt])", True),
                           ('@method_decorator(csrf_protect, name="dispatch")', False), ("# @method_decorator(csrf_exempt)", False)):
            found = ids("views.py", line + "\nclass Hook(View):\n    pass\n", {"app", "lang:python"})
            self.assertEqual("ACR-APP-018" in found, want, line)


class RequestsThatAreNotTheLibrary(unittest.TestCase):
    def found(self, src):
        return [f.line for f in run_rules("pods.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-021"]

    def test_a_dict_named_requests(self):
        for src in ('requests = resources.get("requests", {})\ncpu = requests.get("cpu")\n',
                    'def cpu(requests, limits):\n    return requests.get("cpu")\n',
                    'for name, requests in rows:\n    print(requests.get("memory"))\n'):
            self.assertEqual(self.found(src), [], src)

    def test_the_library_is_still_read(self):
        self.assertEqual(self.found("import requests\nr = requests.get(url)\n"), [2])
        self.assertEqual(self.found("import json, requests\ndef f(requests=None):\n    return requests.get(url)\n"), [3])
        self.assertEqual(self.found("r = requests.get(url)\n"), [1])
        self.assertEqual(self.found("requests = rows()\nurllib.request.urlopen(url)\n"), [2])


    def test_urlopen_takes_the_timeout_as_its_third_argument(self):
        for call in ("urllib.request.urlopen(req, None, 10)", 'urlopen("http://a/b?c=1,2", data, timeout_s)',
                     "urlopen(\n    build(url, 'x'),  # a, b\n    None,\n    5.0,\n)"):
            self.assertEqual(self.found(f"r = {call}\n"), [], call)
        for call in ("urlopen(req, data)", "urlopen(Request(url, data, headers))", "urlopen(url, None, context=ctx)",
                     "urlopen(url, None, None)", 'urlopen("http://a/b?c=1,2,3")', "requests.get(url, params, 5)"):
            self.assertEqual(self.found(f"r = {call}\n"), [1], call)          # requests takes no timeout by position


    def test_a_timeout_of_none_waits_forever(self):
        for call in ("requests.get(url, timeout=None)", "requests.post(url, json={'a': 1}, timeout = None, verify=ca)",
                     "urlopen(req, timeout=None)", "requests.get(\n    url,\n    # timeout=5,\n)", "requests.get(address(timeout=5))"):
            self.assertEqual(self.found(f"r = {call}\n"), [1], call)
        for call in ("requests.get(url, timeout=None or 5)", "requests.get(url, timeout=NONE_SET)", "requests.get(url, timeout=self.timeout)",
                     "requests.get(\n    url,\n    timeout=(3, None),\n)", "requests.get(url, **options, timeout=t)"):
            self.assertEqual(self.found(f"r = {call}\n"), [], call)


class ExtractAll(unittest.TestCase):
    def test_pandas_extracts_matches_not_files(self):
        found = lambda src: [f.line for f in run_rules("a.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-022"]  # noqa: E731
        self.assertEqual(found('tags = df["text"].str.extractall(r"#(\\w+)")\n'), [])
        self.assertEqual(found("tarfile.open(p).extractall(dest)\n"), [1])


class SqlAlchemyText(unittest.TestCase):
    def test_a_statement_wrapped_in_text(self):
        found = lambda src: [f.line for f in run_rules("store.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-001"]  # noqa: E731
        self.assertEqual(found('session.execute(text(f"SELECT * FROM users WHERE id = {uid}"))\n'), [1])
        self.assertEqual(found('conn.execute(\n    sa.text("SELECT * FROM " + table)\n)\n'), [1])
        self.assertEqual(found('session.execute(text("SELECT * FROM users WHERE id = :id"), {"id": uid})\n'), [])


class CallsWithoutAnEnd(unittest.TestCase):
    """A pull request's file is read whatever is in it, up to 1 MB."""

    def test_a_file_of_calls_that_never_close(self):
        for path, call in (("a.py", "x.run(a,\n"), ("a.py", "requests.get(u,\n"), ("a.py", "yaml.load(a,\n"), ("a.py", "os.chmod(a, '''\n"),
                           ("a.py", "jwt.decode(a, \"\\\n"), ("a.go", "http.Cookie{a,\n")):
            start = time.perf_counter()
            run_rules(path, call * 6000, {"app", "lang:go" if path.endswith(".go") else "lang:python"})
            self.assertLess(time.perf_counter() - start, 5, call)              # requests.get took over 20 s

    def test_a_file_of_empty_lines(self):
        for path, head, kind in (("a.py", "", "lang:python"), (".github/workflows/a.yml", "on: push\njobs: [\n", "github-actions")):
            start = time.perf_counter()
            run_rules(path, head + "\n" * 60_000, {"app", kind})
            self.assertLess(time.perf_counter() - start, 8, path)                 # took 40 seconds and more
        self.assertEqual([f.line for f in run_rules("a.py", "\n\n  \n\teval = f\neval(x)\n", {"app", "lang:python"})], [])
        self.assertEqual([f.line for f in run_rules("a.py", "\n\n  \n\teval_ = f\neval(x)\n", {"app", "lang:python"})], [5])

    def test_a_long_word_such_as_an_image_in_base64(self):
        for word in ("iVBORw0KGgoAAAANSUhEUgAA" * 790, "token" * 3800):
            start = time.perf_counter()
            run_rules("a.py", f'x = "{word}"\n' * 20, {"app", "lang:python"})
            self.assertLess(time.perf_counter() - start, 4, word[:10])            # took 21 and 35 seconds

    def test_a_name_looked_for_between_others(self):
        for text in ("for requests " * 800 + "\n", "def f(a,\n" * 30_000, "from hashlib import (\n" * 10_000):
            start = time.perf_counter()
            run_rules("a.py", text, {"app", "lang:python"})
            self.assertLess(time.perf_counter() - start, 8, text[:20])            # together they took half a minute
        found = lambda src: [f.line for f in run_rules("a.py", src, {"app", "lang:python"}) if f.rule_id == "ACR-APP-021"]  # noqa: E731
        for src in ("for i, requests in enumerate(all_):\n    requests.get(i)\n", "def f(a, requests=None):\n    requests.get(a)\n", "requests: dict = {}\nrequests.get(a)\n"):
            self.assertEqual(found(src), [], src)                                 # a dict of that name
        self.assertEqual(found("for url in requests_to_make:\n    requests.get(url)\n"), [2])

    def test_what_a_call_holds_is_still_found(self):
        nested = "x.run(" * 300 + "a" + ")" * 299 + ", debug=True)\n"
        found = lambda src: [f.line for f in run_rules("a.py", src, {"app", "lang:python"}) if f.rule_id in ("ACR-APP-006", "ACR-APP-021")]  # noqa: E731
        self.assertEqual(found(nested), [1])
        self.assertEqual(found("requests.get(u, timeout=(1, 2))\nrequests.get(\n    f(u, ')'),\n    timeout=5)\n"), [])
        self.assertEqual(found("requests.get(u, \"it's (\")\nrequests.get(u, timeout=5)\n"), [1])
        self.assertEqual(found("# don't (\nrequests.get(u, headers={'a': ')'}, timeout=5)\nx.run(a, b=[1], debug=True)\n"), [3])
