import time
import time
import unittest

from agentic_code_review.rules.base import REGISTRY, run_rules
from tests.helpers import ids

DF = {"dockerfile"}


class BuildPassword(unittest.TestCase):
    def test_each_way_of_setting_a_password_is_reported(self):
        for line in ("RUN echo 'root:toor' | chpasswd",
                     "RUN echo \"app:${APP_PW}\" | sudo chpasswd",
                     "RUN chpasswd <<< 'dev:dev'",
                     "RUN echo -e 'pw\\npw' | passwd dev",
                     "RUN echo pw | passwd --stdin dev",
                     "RUN useradd -m -p \"$(openssl passwd -1 pw)\" dev",
                     "RUN groupadd app && usermod --password=abc app"):
            self.assertIn("ACR-DOCKER-013", ids("Dockerfile", f"FROM debian:13\n{line}\n", DF), line)

    def test_users_without_passwords_and_locked_accounts_are_quiet(self):
        for line in ("RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin app",
                     "RUN passwd -l root",
                     "RUN usermod -L app && adduser --disabled-password --gecos '' web",
                     "RUN apt-get install -y passwd",
                     "RUN useradd -m app && mkdir -p /data && chown app /data",
                     "RUN adduser -D app; mkdir -p /home/app/.cache"):
            self.assertNotIn("ACR-DOCKER-013", ids("Dockerfile", f"FROM debian:13\n{line}\n", DF), line)


class BuildPasswordOverLines(unittest.TestCase):
    def lines(self, run):
        from agentic_code_review.rules.base import run_rules
        return [f.line for f in run_rules("Dockerfile", f"FROM debian:13\n{run}\nUSER 10001\n", DF) if f.rule_id == "ACR-DOCKER-013"]

    def test_the_password_option_on_a_line_of_its_own(self):
        self.assertEqual(self.lines("RUN useradd --create-home \\\n    --password \"$HASH\" \\\n    dev"), [3])
        self.assertEqual(self.lines("RUN apt-get update && usermod \\\n  -p abc app"), [3])
        self.assertEqual(self.lines("RUN echo pw | passwd \\\n  --stdin dev"), [2])

    def test_another_commands_option_on_a_later_line_is_quiet(self):
        self.assertEqual(self.lines("RUN useradd -m app \\\n && mkdir -p /data \\\n && chown app /data"), [])
        self.assertEqual(self.lines("RUN useradd -m app && install \\\n  -p src dst"), [])


class RemoteScript(unittest.TestCase):
    """ACR-DOCKER-003 and the workflow rule ACR-GHA-012 share one pattern."""

    RUNS = ("curl -fsSL https://get.example.com | sh",
            "wget -qO- https://x/install.sh | sudo bash",
            "curl -fsSL https://x/install.sh | sudo -E bash -",
            "curl -fsSL https://x/install.sh | sudo -H -u app sh",
            "curl -sSL https://x/i.sh | env VERSION=1.2 bash",
            "curl -sSL https://bootstrap.pypa.io/get-pip.py | python3",
            "curl -sSL https://install.python-poetry.org | python3 -",
            "curl -L https://cpanmin.us | perl - App::cpanminus",
            "bash <(curl -fsSL https://x/install.sh)",
            "sh -c \"$(curl -fsSL https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh)\"",
            "/bin/bash -c \"$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\"",
            "curl -fsSL https://x/install.sh | /bin/bash",
            "curl -fsSL https://x/install.sh | sudo /bin/sh -s -- -y",
            "wget -qO- https://x/install.sh | /usr/bin/env bash",
            "curl -sSL https://install.python-poetry.org | /usr/local/bin/python3 -",
            "curl -fsSL https://x/install.sh | sed 's/sudo //' | bash",
            "curl -fsSL https://x/install.sh | sed 's|/usr/local|/opt|g' | sudo bash -s -- -y",
            "wget -qO- https://x/install.sh | tr -d '\\r' | grep -v '^#' | sh",
            "curl -fsSL https://x/install.sh.gz | gunzip | bash",
            "curl -fsSL https://x/install.sh | sudo tee /opt/install.sh | bash",
            "source <(curl -fsSL https://x/env.sh)",
            "set -e; . <(wget -qO- https://x/env.sh)",
            "eval \"$(curl -fsSL https://x/install.sh)\"",
            "eval $(curl -fsSL https://x/env)")
    DATA = ("VERSION=\"$(curl -fsSL https://x/version)\"",
            "echo source \"$(curl -fsSL https://x/version)\"",
            "eval \"$(ssh-agent)\" && curl -fsSL https://x/a -o a",
            "diff install.sh <(curl -fsSL https://x/install.sh)",
            "curl -s https://x/key.asc | sed 's/a/b/' | sudo tee /etc/apt/key.asc",
            "curl -s https://x/list | grep -q ready || bash fallback.sh",
            "curl -s https://x/list | sed -n 1p > version && echo ok | bash check.sh",
            "curl -s https://x/list | sed 's/ | bash//'",
            "curl -s https://api.example.com/v1/x | python3 -m json.tool",
            "curl -s https://api.example.com/v1/x | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"v\"])'",
            "curl -fsSL https://x/x.tar.gz | tar xz",
            "curl -fsSL https://x/install.sh -o install.sh && sha256sum -c install.sh.sha256 && sh install.sh",
            "curl -s https://x/list | shuf | head -1",
            "curl -s https://x/list | /usr/bin/tee /tmp/sh",
            "curl -s https://api.example.com/v1/x | /usr/bin/python3 -m json.tool")

    def test_a_downloaded_script_run_from_a_dockerfile_is_reported(self):
        for cmd in self.RUNS:
            self.assertIn("ACR-DOCKER-003", ids("Dockerfile", f"FROM debian:13\nRUN {cmd}\n", DF), cmd)
        for cmd in self.DATA:
            self.assertNotIn("ACR-DOCKER-003", ids("Dockerfile", f"FROM debian:13\nRUN {cmd}\n", DF), cmd)

    def test_the_same_commands_in_a_workflow(self):
        def wf(cmd):
            return f"on: push\njobs:\n  b:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: {cmd}\n"
        for cmd in self.RUNS:
            self.assertIn("ACR-GHA-012", ids(".github/workflows/x.yml", wf(cmd.replace('"', "'")), {"github-actions"}), cmd)
        for cmd in self.DATA:
            self.assertNotIn("ACR-GHA-012", ids(".github/workflows/x.yml", wf(cmd.replace('"', "'")), {"github-actions"}), cmd)


class RunInstructionsOverSeveralLines(unittest.TestCase):
    def test_an_unpinned_install_in_a_heredoc_is_reported(self):
        df = "FROM python:3.13-slim\nRUN <<EOF\nset -e\npip install requests\nEOF\nUSER 10001\n"
        self.assertIn("ACR-DOCKER-012", ids("Dockerfile", df, DF))
        quoted = "FROM python:3.13-slim\nRUN --mount=type=cache,target=/root/.cache <<'SH'\n  pip install requests==2.32.5\nSH\nUSER 10001\n"
        self.assertNotIn("ACR-DOCKER-012", ids("Dockerfile", quoted, DF))

    def test_a_command_over_several_lines_of_a_heredoc(self):
        def found(script):
            return ids("Dockerfile", f"FROM python:3.13-slim\nRUN <<EOF\nset -e\n{script}\nEOF\nUSER 10001\n", DF)
        self.assertEqual(found("pip install --no-cache-dir \\\n  requests==2.32.5 \\\n  flask"), ["ACR-DOCKER-012"])
        self.assertEqual(found("curl -fsSL https://get.example.com/install.sh |\n  bash"), ["ACR-DOCKER-003"])
        for script in ("pip install --no-cache-dir \\\n  requests==2.32.5 \\\n  flask==3.1.2\nmake", "curl -fsSL https://x/list |\n  sort\nbash build.sh"):
            self.assertEqual(found(script), [], script)

    def test_the_heredoc_ends_at_its_delimiter(self):
        df = "FROM python:3.13-slim\nRUN <<EOF\necho hi\nEOF\nCOPY requirements.txt .\nRUN pip install -r requirements.txt\nUSER 10001\n"
        self.assertEqual(ids("Dockerfile", df, DF), [])

    def test_a_comment_line_does_not_end_a_continued_run(self):
        df = ("FROM python:3.13-slim\nRUN apt-get update && \\\n    # tools for the build\n"
              "    pip install poetry && \\\n    rm -rf /var/lib/apt/lists/*\nUSER 10001\n")
        self.assertIn("ACR-DOCKER-012", ids("Dockerfile", df, DF))

    def test_a_script_piped_to_a_shell_on_the_next_line_is_reported(self):
        for df in ("FROM debian:13\nRUN curl -fsSL https://get.example.com/install.sh \\\n    | bash\nUSER 10001\n",
                   "FROM debian:13\nRUN <<EOF\ncurl -fsSL https://get.example.com/install.sh | bash\nEOF\nUSER 10001\n"):
            self.assertIn("ACR-DOCKER-003", ids("Dockerfile", df, DF), df)
        once = "FROM debian:13\nRUN apt-get update && \\\n    curl -fsSL https://x | bash\nUSER 10001\n"
        self.assertEqual(ids("Dockerfile", once, DF), ["ACR-DOCKER-003"])

    def test_a_change_on_a_continuation_line_is_reported_in_a_diff(self):
        import subprocess

        from agentic_code_review.engine import review
        from tests.helpers import git_repo
        before = "FROM python:3.13-slim\nRUN pip install --no-cache-dir \\\n    flask==3.1.2\nUSER 10001\n"
        root = git_repo({"Dockerfile": before})
        (root / "Dockerfile").write_text(before.replace("flask==3.1.2", "flask==3.1.2 \\\n    gunicorn"))
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        found = review(root, staged=True, use_scanners=False).findings
        self.assertEqual([(f.rule_id, f.line) for f in found], [("ACR-DOCKER-012", 2)])


class InstallOptionValues(unittest.TestCase):
    def test_the_value_of_an_option_is_not_read_as_a_package(self):
        for cmd in ("pip install --only-binary :all: numpy==2.3.4",
                    "pip install --no-cache-dir --target vendor requests==2.32.5",
                    "pip3 install --platform manylinux2014_x86_64 --only-binary=:all: --target deps orjson==3.11.3",
                    "pip install --progress-bar off --root-user-action ignore uv==0.9.5",
                    "uv pip install --system --torch-backend cpu --index-strategy unsafe-best-match -r requirements.txt",
                    "uv pip install -p 3.13 --prerelease allow --index https://pypi.corp/simple uvloop==0.22.1",
                    "npm install -g --prefix tools typescript@5.9.3"):
            self.assertNotIn("ACR-DOCKER-012", ids("Dockerfile", f"FROM python:3.13-slim\nRUN {cmd}\nUSER 10001\n", DF), cmd)

    def test_a_redirection_or_a_variable_is_not_a_loose_package(self):
        for cmd in ("pip install flask==3.1.2 > /dev/null 2>&1", "pip install -q flask==3.1.2 2>/tmp/err >>/tmp/log",
                    "npm install -g pnpm@${PNPM_VERSION}", "npm i -g @scope/tool@$V", "pip install --no-cache-dir ${PACKAGES}",
                    "pip install \"$TORCH_WHEEL\""):
            self.assertNotIn("ACR-DOCKER-012", ids("Dockerfile", f"FROM python:3.13-slim\nRUN {cmd}\nUSER 10001\n", DF), cmd)

    def test_a_scoped_npm_package_without_a_version(self):
        for cmd, loose in (("npm install -g @anthropic-ai/claude-code", True), ("npm install -g @scope/tool@latest", True),
                           ("npm install -g @scope/tool@1.2.3", False), ("npm install -g build/tool", False),
                           ("pip install 'flask>=3' > /dev/null", True)):
            self.assertEqual("ACR-DOCKER-012" in ids("Dockerfile", f"FROM node:22.1\nRUN {cmd}\nUSER 10001\n", DF), loose, cmd)

    def test_a_loose_package_after_an_option_value_is_still_reported(self):
        f = ids("Dockerfile", "FROM python:3.13-slim\nRUN pip install --target vendor requests\nUSER 10001\n", DF)
        self.assertIn("ACR-DOCKER-012", f)


class PackagesAsTheShellReadsThem(unittest.TestCase):
    def details(self, cmd):
        from agentic_code_review.rules.base import run_rules
        return [f.detail for f in run_rules("Dockerfile", f"FROM node:22.1\nRUN {cmd}\nUSER 10001\n", DF) if f.rule_id == "ACR-DOCKER-012"]

    def test_pips_own_options_before_install(self):
        for cmd in ("pip --no-cache-dir install flask", "pip3 -q --timeout 100 install --user flask",
                    "python3 -m pip --cache-dir=/tmp/c --proxy http://p:3128 install flask"):
            self.assertEqual(self.details(cmd), ["'flask' has no version."], cmd)
        for cmd in ("pip --no-cache-dir install flask==3.1.2", "pip --no-cache-dir install -r requirements.txt",
                    "pip --version && npm install", "pip --no-cache-dir download flask", "pip --quiet list | grep install flask"):
            self.assertEqual(self.details(cmd), [], cmd)

    def test_pip_named_after_its_python(self):
        for cmd in ("pip3.12 install flask", "/usr/bin/pip3.12 --no-cache-dir install flask", "pip3 install flask"):
            self.assertEqual(self.details(cmd), ["'flask' has no version."], cmd)
        for cmd in ("pip3.12 install flask==3.1.2", "pip3.12 install -r requirements.txt", "pip3.12 download flask"):
            self.assertEqual(self.details(cmd), [], cmd)

    def test_a_package_beside_a_requirements_file(self):
        for cmd in ("pip install -r requirements.txt gunicorn", "pip install gunicorn --requirement requirements/prod.txt", "pip install -e . gunicorn"):
            self.assertEqual(self.details(cmd), ["'gunicorn' has no version."], cmd)
        for cmd in ("pip install -r requirements.txt gunicorn==23.0.0", "pip install -r requirements.txt -r dev.txt", "pip install -e src",
                    "pip install -c constraints.txt gunicorn", "pip install --constraint=constraints.txt gunicorn"):
            self.assertEqual(self.details(cmd), [], cmd)

    def test_short_options_written_as_one_word(self):
        for cmd in ("pip install -Ur requirements.txt", "pip install -qr requirements.txt", "pip3 install -qqUr dev.txt -Uc constraints.txt", "pip install -Ue src"):
            self.assertEqual(self.details(cmd), [], cmd)
        for cmd in ("pip install -Ur requirements.txt gunicorn", "pip install -qU gunicorn", "pip install -Ue src gunicorn"):
            self.assertEqual(self.details(cmd), ["'gunicorn' has no version."], cmd)

    def test_a_template_placeholder_is_a_variable(self):
        for cmd in ("pip install ${{ MLFLOW_INSTALL }}", "pip install {{ packages | join(' ') }}", "pip install flask=={{ version }}",
                    "npm install -g pnpm@{{ pnpm_version }}"):
            self.assertEqual(self.details(cmd), [], cmd)
        self.assertEqual(self.details("pip install ${{ EXTRA }} flask"), ["'flask' has no version."])

    def test_npms_global_flag_may_follow_the_package(self):
        for cmd in ("npm install pnpm -g", "npm i pnpm --global", "npm install --loglevel error pnpm -g && node -v"):
            self.assertEqual(self.details(cmd), ["'pnpm' has no version."], cmd)
        for cmd in ("npm install pnpm@9.1.0 -g", "npm install pnpm", "npm install && npm ls -g", "npm install -g pnpm@9.1.0"):
            self.assertEqual(self.details(cmd), [], cmd)

    def test_a_requirement_in_quotes_is_one_package(self):
        self.assertEqual(self.details("pip install 'pkg @ https://example.com/pkg-1.0-py3-none-any.whl'"), [])
        self.assertEqual(self.details("pip install \"torch >= 2.0\" flask"), ["'\"torch >= 2.0\"' has a range, not an exact version; 'flask' has no version."])
        self.assertEqual(self.details("pip install \"tomli==2.2.1 ; python_version < '3.11'\""), [])
        self.assertEqual(self.details("pip install \"tomli ; python_version < '3.11'\""), ["'\"tomli ; python_version < '3.11'\"' has no version."])
        self.assertEqual(self.details("bash -c \"pip install flask==3.1.2\" && echo \"done\""), [])
        self.assertEqual(self.details("pip install \"torch == 2.9.0\" 'numpy==2.3.4' > /dev/null"), [])


class SecretInEnv(unittest.TestCase):
    def found(self, line):
        return "ACR-DOCKER-005" in ids("Dockerfile", f"FROM python:3.13-slim\n{line}\nUSER 10001\n", DF)

    def test_a_secret_after_another_variable_on_the_line_is_reported(self):
        for line in ("ENV LANG=C.UTF-8 API_KEY=sk-abc123", 'ENV APP_ENV=prod DB_PASSWORD="hunter2"', "ENV GITHUB_TOKEN ghp_abc",
                     "ARG NPM_TOKEN=xyz"):
            self.assertTrue(self.found(line), line)

    def test_where_a_secret_is_and_what_it_is_called_are_not_secrets(self):
        for line in ("ENV POSTGRES_PASSWORD_FILE=/run/secrets/pg", "ENV TOKEN_URL=https://auth.example.com/token",
                     "ENV VAULT_SECRET_NAME=db-creds API_KEY_HEADER=X-Api-Key", 'ENV DB_PASSWORD=""', "ARG GITHUB_TOKEN",
                     "ENV PORT=8080 LANG=C.UTF-8"):
            self.assertFalse(self.found(line), line)

    def test_each_variable_of_an_env_over_several_lines_is_read_on_its_own_line(self):
        from agentic_code_review.rules.base import run_rules
        df = ("FROM python:3.13-slim\nENV LANG=C.UTF-8 \\\n    # for the registry\n    NPM_TOKEN=npm_abc123 \\\n"
              "    # API_KEY=old \\\n    DB_PASSWORD=\\\n    PORT=8080\nUSER 10001\n")
        found = [(f.line, f.detail) for f in run_rules("Dockerfile", df, DF) if f.rule_id == "ACR-DOCKER-005"]
        self.assertEqual(found, [(4, "NPM_TOKEN is stored in the image's configuration.")])

    def test_tokenizers_token_counts_and_switches_are_not_secrets(self):
        for line in ("ENV TOKENIZERS_PARALLELISM=false", "ENV TOKENIZER=meta-llama/Llama-3.1-8B", "ENV MAX_TOKENS=4096",
                     "ENV VLLM_MAX_TOKEN_LEN 512", "ENV ALLOW_EMPTY_PASSWORD=yes", 'ENV DISABLE_AUTH_TOKEN="1"'):
            self.assertFalse(self.found(line), line)
        for line in ("ENV DB_PASSWORD=12345678", "ENV API_KEY=4096", "ENV HF_TOKEN=hf_4096", "ENV TOKENIZER=x HF_TOKEN=hf_a"):
            self.assertTrue(self.found(line), line)

    def test_settings_about_passwords_and_tokens_are_not_secrets(self):
        for line in ("ENV PASSWORD_HASH_ROUNDS=12", "ENV TOKEN_ALGORITHM=HS256 JWT_SECRET_ALGORITHM=RS256", "ENV SECRETS_MANAGER=aws",
                     "ENV SECRETS_PROVIDER=vault SECRETS_BACKEND=vault", "ENV TOKEN_ISSUER=accounts TOKEN_AUDIENCE=api"):
            self.assertFalse(self.found(line), line)
        for line in ("ENV PASSWORD_HASH=pbkdf2", "ENV SECRET_KEY_BASE=abcdef", "ENV TOKEN_SECRET=abc", "ENV PASSWORD_ROUNDSX=abc"):
            self.assertTrue(self.found(line), line)


class AptLists(unittest.TestCase):
    def found(self, run):
        return "ACR-DOCKER-006" in ids("Dockerfile", f"FROM debian:13\n{run}\nUSER 10001\n", DF)

    def test_lists_removed_another_way_or_kept_in_a_cache_mount_are_clean(self):
        for run in ("RUN apt-get update && apt-get install -y curl && rm -fr /var/lib/apt/lists/*",
                    "RUN apt-get update && apt-get install -y curl && apt-get clean && rm -r /var/lib/apt/lists",
                    "RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \\\n"
                    "    --mount=type=cache,target=/var/lib/apt,sharing=locked \\\n    apt-get update && apt-get install -y curl",
                    "# RUN apt-get install -y curl  (kept for reference)"):
            self.assertFalse(self.found(run), run)

    def test_apt_install_and_options_before_install_are_read(self):
        for run in ("RUN apt update && apt install -y curl", "RUN apt-get -qq update && apt-get -y --no-install-recommends install curl"):
            self.assertTrue(self.found(run), run)


class AptListsOfTheFinalImage(unittest.TestCase):
    INSTALL = "RUN apt-get update && apt-get install -y curl\n"
    CLEAN = "RUN apt-get update && apt-get install -y gcc && rm -rf /var/lib/apt/lists/*\n"

    def lines(self, dockerfile):
        from agentic_code_review.rules.base import run_rules
        return [f.line for f in run_rules("Dockerfile", dockerfile, DF) if f.rule_id == "ACR-DOCKER-006"]

    def test_a_cleanup_that_is_commented_out_cleans_nothing(self):
        self.assertEqual(self.lines(f"FROM debian:13\n{self.INSTALL}# RUN rm -rf /var/lib/apt/lists/*\n"), [2])
        self.assertEqual(self.lines("FROM debian:13\nRUN apt-get install -y curl \\\n  # && rm -rf /var/lib/apt/lists/*\n  && true\n"), [2])

    def test_a_cleanup_in_a_build_stage_is_not_the_final_images(self):
        self.assertEqual(self.lines(f"FROM debian:13 AS build\n{self.CLEAN}FROM debian:13\n{self.INSTALL}"), [4])

    def test_a_cleanup_in_the_final_stage_or_the_stage_it_starts_from(self):
        self.assertEqual(self.lines(f"FROM debian:13 AS base\n{self.INSTALL}FROM base\nRUN rm -rf /var/lib/apt/lists/*\n"), [])
        self.assertEqual(self.lines(f"FROM debian:13 AS Base\n{self.CLEAN}FROM golang:1.27 AS b\nFROM base\nRUN apt-get install -y curl\n"), [])
        self.assertEqual(self.lines(f"FROM debian:13 AS build\n{self.INSTALL}FROM debian:13\n{self.CLEAN}"), [])      # thrown away


class WorldWritable(unittest.TestCase):
    def found(self, line):
        return "ACR-DOCKER-007" in ids("Dockerfile", f"FROM debian:13\n{line}\nUSER 10001\n", DF)

    def test_every_mode_that_lets_others_write_is_reported(self):
        for line in ("RUN chmod -R a+rwx /app", "RUN chmod 666 /app/config.yaml", "RUN chmod 0776 /data",
                     "RUN chmod -R go+w /srv", "RUN chmod u+x,o+w run.sh", "RUN chmod a=rwx /cache", "RUN chmod 2777 /shared",
                     "RUN chmod --recursive 777 /app", "COPY --chmod=666 app.conf /etc/app.conf"):
            self.assertTrue(self.found(line), line)

    def test_modes_that_do_not_and_sticky_directories_are_quiet(self):
        for line in ("RUN chmod 755 /app", "RUN chmod 1777 /tmp/cache", "RUN chmod -R a+rX /srv", "RUN chmod 644 a.txt",
                     "RUN chmod g+w /data", "COPY --chmod=755 run.sh /run.sh", "RUN chmod 775 /data"):
            self.assertFalse(self.found(line), line)


class StagesNamedLikeTheirImage(unittest.TestCase):
    def found(self, text):
        return [f.line for f in run_rules("Dockerfile", text, {"dockerfile"}) if f.rule_id == "ACR-DOCKER-001"]

    def test_from_golang_as_golang_starts_from_the_image(self):
        self.assertEqual(self.found("FROM golang AS golang\nRUN go build\nFROM golang\nUSER 1\n"), [1])
        self.assertEqual(self.found("FROM golang:1.25 AS golang\nFROM golang AS test\nFROM test\nUSER 1\n"), [])

    def test_an_image_named_by_a_build_argument(self):
        for text in ("ARG TAG=latest\nFROM python:${TAG}\n", "ARG BASE=python\nFROM $BASE AS run\n", 'ARG REG="docker.io/library" TAG=latest\nFROM ${REG}/python:${TAG}\n',
                     "ARG TAG\nFROM python:${TAG:-latest}\n", "ARG REG\nFROM ${REG}/python:latest\n"):
            self.assertEqual(self.found(text), [text.count("\n")], text)
        self.assertEqual(self.found("ARG V=latest\nARG BASE=python:${V}\nFROM \\\n  ${BASE}\n"), [3])
        for text in ("ARG TAG=3.12\nFROM python:${TAG}\n", "ARG TAG\nFROM python:${TAG}\n", "ARG BASE\nFROM $BASE\n", "ARG BASE=undefined\nFROM $BASE\n",
                     "ARG BASE=build\nFROM golang:1.27 AS build\nFROM $BASE\n", "FROM golang:1.27\nARG TAG=latest\nFROM python:${TAG}\n",
                     "ARG BASE=python@sha256:" + "a" * 64 + "\nFROM $BASE\n"):
            self.assertEqual(self.found(text), [], text)


class CopiedCredentials(unittest.TestCase):
    def test_the_json_form_of_copy_is_read(self):
        for line in ('COPY [".env", "/app/"]', 'COPY ["config/id_rsa", "/root/.ssh/id_rsa"]', 'ADD ["certs/server.key","/etc/ssl/"]'):
            self.assertIn("ACR-DOCKER-009", ids("Dockerfile", f"FROM debian:13\n{line}\nUSER 10001\n", DF), line)
        for line in ('COPY [".env.example", "/app/"]', 'COPY ["app.py", "/app/"]'):
            self.assertNotIn("ACR-DOCKER-009", ids("Dockerfile", f"FROM debian:13\n{line}\nUSER 10001\n", DF), line)


    def test_the_last_path_is_where_the_files_go_not_a_file_that_is_copied(self):
        for line in ("COPY .env.example .env", "COPY .env.example /app/.env", "COPY known_hosts /root/.ssh/",
                     "COPY config/aws.ini /root/.aws", 'COPY ["npmrc.public", "/root/.npmrc"]',
                     "COPY --chown=app:app \\\n    app.py \\\n    /app/.env"):
            self.assertNotIn("ACR-DOCKER-009", ids("Dockerfile", f"FROM debian:13\n{line}\nUSER 10001\n", DF), line)
        for line in ("COPY .env .env", "COPY .env /app/", "COPY .ssh/ /root/.ssh/", "ADD .npmrc .", "COPY a.py .env /app/",
                     'COPY [".npmrc", "/root/.npmrc"]', "COPY \\\n    .env \\\n    /app/.env"):
            self.assertIn("ACR-DOCKER-009", ids("Dockerfile", f"FROM debian:13\n{line}\nUSER 10001\n", DF), line)

    def test_a_pattern_that_takes_the_file_in(self):
        for line in ("COPY .env* ./", "COPY package.json .npmrc* ./", "COPY certs/*.key /etc/ssl/", "COPY .ssh/* /root/.ssh/", 'COPY ["id_rsa*", "/k/"]'):
            self.assertIn("ACR-DOCKER-009", ids("Dockerfile", f"FROM debian:13\n{line}\nUSER 10001\n", DF), line)
        for line in ("COPY .env.example* ./", "COPY *.keys ./", "COPY *.py ./", "COPY app* /app/.env"):
            self.assertNotIn("ACR-DOCKER-009", ids("Dockerfile", f"FROM debian:13\n{line}\nUSER 10001\n", DF), line)


class AddRemoteUrl(unittest.TestCase):
    def found(self, line):
        return "ACR-DOCKER-004" in ids("Dockerfile", f"FROM debian:13\n{line}\nUSER 10001\n", DF)

    def test_a_download_add_checks_against_a_checksum_is_verified(self):
        digest = "sha256:" + "24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d"
        self.assertFalse(self.found(f"ADD --checksum={digest} https://example.com/tool.tgz /opt/"))
        self.assertFalse(self.found(f"ADD --chown=app:app --checksum={digest} https://example.com/tool.tgz /opt/"))
        self.assertTrue(self.found("ADD --chown=app:app https://example.com/tool.tgz /opt/"))
        self.assertTrue(self.found("ADD --checksum= https://example.com/tool.tgz /opt/"))

    def test_the_url_in_each_form_of_the_instruction(self):
        found = lambda text: [f.line for f in run_rules("Dockerfile", f"FROM debian:13\n{text}\nUSER 1\n", DF) if f.rule_id == "ACR-DOCKER-004"]  # noqa: E731
        url = "https://example.com/tool.tgz"
        for text, line in ((f'ADD ["{url}", "/opt/"]', 2), (f"ADD --chown=app \\\n    {url} \\\n    /opt/", 3), (f'ADD "{url}" /opt/', 2), (f"ADD a.txt {url} /opt/", 2),
                           (f"ONBUILD ADD {url} /opt/", 2)):
            self.assertEqual(found(text), [line], text)
        for text in (f"RUN cat > /f <<EOF\nADD {url} /opt/\nEOF", f"ADD --checksum=sha256:{'a' * 64} \\\n    {url} /opt/", f"ADD <<EOF /etc/motd\nsee {url} for help\nEOF",
                     "ADD mirror/https://x /opt/", 'ADD ["a.txt", "/opt/"]'):
            self.assertEqual(found(text), [], text)


    def test_a_git_repository_at_a_commit_is_verified(self):
        commit = "0123456789abcdef" * 2 + "01234567"
        for url in (f"https://github.com/org/repo.git#{commit}", f"https://github.com/org/repo.git#{commit}:deploy"):
            self.assertFalse(self.found(f"ADD --keep-git-dir=true {url} /src"), url)
        for url in ("https://github.com/org/repo.git", "https://github.com/org/repo.git#main", "https://github.com/org/repo.git#v1.2.3:deploy",
                    f"https://example.com/tool.tgz#{commit}"):
            self.assertTrue(self.found(f"ADD {url} /src"), url)
        self.assertTrue(self.found(f"ADD https://github.com/org/repo.git#{commit} https://example.com/tool.tgz /src/"))


class CopyFromAnImage(unittest.TestCase):
    def found(self, text):
        return [f.line for f in run_rules("Dockerfile", text, DF) if f.rule_id == "ACR-DOCKER-011"]

    def test_the_image_on_a_continuation_line(self):
        self.assertEqual(self.found("FROM debian:13\nCOPY --link \\\n    --from=ghcr.io/astral-sh/uv \\\n    /uv /bin/\nONBUILD COPY --from=busybox /bin/sh /s\n"), [3, 5])

    def test_a_stage_named_on_a_continuation_line_and_a_file_written_by_a_heredoc(self):
        self.assertEqual(self.found("FROM golang:1.27 \\\n    AS build\nFROM debian:13\nCOPY --from=build /app /app\n"), [])
        self.assertEqual(self.found("FROM debian:13\nRUN cat > Dockerfile.out <<EOF\nCOPY --from=busybox /bin/sh /s\nEOF\n"), [])


    def test_an_image_mounted_into_a_run(self):
        for text, line in (("RUN --mount=from=uv,source=/uv,target=/bin/uv uv sync", 2), ("RUN --mount=type=bind,from=ghcr.io/astral-sh/uv:latest,source=/uv,target=/bin/uv uv sync", 2),
                           ("RUN --mount=type=cache,target=/root/.cache \\\n    --mount=source=/uv,target=/bin/uv,from=ghcr.io/astral-sh/uv \\\n    uv sync", 3)):
            self.assertEqual(self.found(f"FROM debian:13\n{text}\n"), [line], text)
        for text in ("RUN --mount=from=ghcr.io/astral-sh/uv:0.13.5,source=/uv,target=/bin/uv uv sync", "RUN --mount=type=bind,from=build,source=/app,target=/app make",
                     "RUN --mount=type=bind,from=0,source=/app,target=/app make", "RUN --mount=type=secret,id=from uv sync", "RUN tool --mount=from=uv",
                     "RUN --mount=from=${UV},source=/uv,target=/bin/uv uv sync"):
            self.assertEqual(self.found(f"FROM golang:1.27 AS build\nFROM debian:13\n{text}\n"), [], text)


class NonrootBaseImage(unittest.TestCase):
    def test_the_rule_runs_on_a_distroless_nonroot_image(self):
        for ref in ("gcr.io/distroless/static:nonroot", "gcr.io/distroless/cc-debian12:debug-nonroot"):
            self.assertEqual(ids("Dockerfile", f"FROM golang:1.27 AS b\nFROM {ref} AS run\nFROM run\n", DF), [], ref)
            self.assertEqual(ids("Dockerfile", f"FROM {ref}\nUSER root\n", DF), ["ACR-DOCKER-002"], ref)

    def test_the_nonroot_tag_of_one_architecture(self):
        for tag, user in (("nonroot-amd64", True), ("nonroot-arm64", True), ("debug-nonroot-arm64@sha256:" + "a" * 64, True),
                          ("latest-amd64", False), ("debug-arm64", False)):
            self.assertEqual("ACR-DOCKER-002" in ids("Dockerfile", f"FROM gcr.io/distroless/static-debian12:{tag}\n", DF), not user, tag)


    def test_a_base_image_named_by_a_build_argument(self):
        def found(text):
            return [f.line for f in run_rules("Dockerfile", text, DF) if f.rule_id == "ACR-DOCKER-002"]
        for text in ("ARG BASE=gcr.io/distroless/static:nonroot\nFROM ${BASE}\n", "ARG TAG=nonroot\nFROM gcr.io/distroless/static:$TAG AS run\nFROM run\n",
                     "ARG LAST=app\nFROM debian:13 AS app\nUSER 10001\nFROM $LAST\n", "FROM golang:1.27 \\\n    AS app\nUSER 10001\nFROM app\n"):
            self.assertEqual(found(text), [], text)
        for text, line in (("ARG BASE=gcr.io/distroless/static:latest\nFROM ${BASE}\n", 2), ("ARG BASE\nFROM ${BASE}\n", 2),
                           ("FROM debian:13 AS app\nARG TAG=nonroot\nUSER 1\nFROM gcr.io/distroless/static:$TAG\n", 4)):
            self.assertEqual(found(text), [line], text)


class UserInQuotes(unittest.TestCase):
    def test_docker_takes_the_quotes_off(self):
        for user, root in (('"root"', True), ("'0'", True), ('"root:root"', True), ('"0":"0"', True), ('"app"', False), ('"rooted"', False), ('"10001:0"', False)):
            self.assertEqual("ACR-DOCKER-002" in ids("Dockerfile", f"FROM debian:13\nUSER app\nUSER {user}\n", DF), root, user)


class LinesInsideAnInstruction(unittest.TestCase):
    """A line of a script that happens to start with an instruction's name is not one."""

    def test_python_imports_in_a_run_are_not_base_images(self):
        for script in ("RUN python3 <<EOF\nfrom pathlib import Path\nEOF\n",
                       "RUN python -c \"\\\nfrom transformers import AutoModel; \\\nAutoModel.from_pretrained('x')\"\n",
                       "COPY <<'PY' /app/main.py\nfrom flask import Flask\nPY\n"):
            self.assertEqual(ids("Dockerfile", f"FROM python:3.13-slim\nUSER 10001\n{script}", DF), [], script)

    def test_a_config_file_does_not_set_the_user(self):
        df = "FROM nginx:1.29\nCOPY <<EOF /etc/nginx/nginx.conf\nuser  nginx;\nEOF\n"
        self.assertEqual(ids("Dockerfile", df, DF), ["ACR-DOCKER-002"])

    def test_a_here_string_or_a_shift_does_not_hide_what_follows(self):
        for run in ('RUN cat <<< "hello"', "RUN echo $((1 <<N))", "RUN echo $((1<<N))"):
            df = f"FROM python:3.13-slim AS a\n{run}\nFROM debian\nRUN pip install flask\n"
            self.assertEqual(ids("Dockerfile", df, DF), ["ACR-DOCKER-001", "ACR-DOCKER-002", "ACR-DOCKER-012"], run)

    def test_an_empty_line_does_not_end_a_continued_run(self):
        df = "FROM python:3.13-slim\nRUN set -e; \\\n\n    pip install flask\nUSER 10001\n"
        self.assertEqual(ids("Dockerfile", df, DF), ["ACR-DOCKER-012"])

    def test_a_backslash_at_the_end_of_a_windows_path(self):
        df = "# escape=`\nFROM mcr.microsoft.com/windows/nanoserver:ltsc2025\nCOPY app C:\\app\\\nUSER ContainerUser\n"
        self.assertEqual(ids("Dockerfile", df, DF), [])
        self.assertEqual(ids("Dockerfile", df + "RUN pip install `\n    flask\n", DF), ["ACR-DOCKER-012"])


class PackagesAndFilesOnContinuationLines(unittest.TestCase):
    def found(self, body, *rules):
        from agentic_code_review.rules.base import run_rules
        df = f"FROM debian:13\n{body}\nUSER 10001\n"
        return [(f.rule_id, f.line) for f in run_rules("Dockerfile", df, DF) if f.rule_id in rules]

    def test_one_package_per_line(self):
        run = ("RUN apt-get update && apt-get install -y --no-install-recommends \\\n    ca-certificates \\\n    openssh-server \\\n"
               "    sudo \\\n  && rm -rf /var/lib/apt/lists/*")
        self.assertEqual(self.found(run, "ACR-DOCKER-006", "ACR-DOCKER-010"), [("ACR-DOCKER-006", 5), ("ACR-DOCKER-010", 4)])

    def test_a_credential_file_on_the_second_line_of_a_copy(self):
        self.assertEqual(self.found("COPY --chown=app:app \\\n    .env config.yaml /app/", "ACR-DOCKER-009"), [("ACR-DOCKER-009", 3)])
        self.assertEqual(self.found("COPY --chown=app:app \\\n    .env.example /app/", "ACR-DOCKER-009"), [])

    def test_an_option_that_skips_tls_checks_on_a_line_of_its_own(self):
        curl = "RUN curl -fsSL \\\n    --insecure \\\n    https://x/t.tgz -o t.tgz"
        self.assertEqual(self.found(curl, "ACR-DOCKER-008"), [("ACR-DOCKER-008", 3)])
        wget = "RUN apt-get update \\\n && wget -q https://x/t.tgz \\\n      --no-check-certificate"
        self.assertEqual(self.found(wget, "ACR-DOCKER-008"), [("ACR-DOCKER-008", 4)])
        self.assertEqual(self.found("RUN curl -fsSL https://x/t.tgz \\\n    -sk -o t.tgz", "ACR-DOCKER-008"), [("ACR-DOCKER-008", 3)])
        kubectl = "RUN curl -fsSLO https://dl.k8s.io/v1.37.0/bin/linux/amd64/kubectl \\\n && kubectl apply \\\n    -k ./overlays"
        self.assertEqual(self.found(kubectl, "ACR-DOCKER-008"), [])

    def test_the_text_of_a_heredoc_and_a_later_command_are_not_the_list(self):
        self.assertEqual(self.found("COPY <<EOF /entry.sh\n. /app/.env\nEOF", "ACR-DOCKER-009"), [])
        purge = "RUN apt-get install -y curl \\\n  && apt-get purge -y openssh-server"
        self.assertEqual(self.found(purge, "ACR-DOCKER-010"), [])

    def test_using_sudo_after_an_install_is_not_installing_it(self):
        for run in ("RUN apt-get install -y curl && rm -rf /var/lib/apt/lists/* && sudo -u app true",
                    "RUN apt-get install -y \\\n    curl \\\n  && rm -rf /var/lib/apt/lists/* \\\n  && sudo -u app true"):
            self.assertEqual(self.found(run, "ACR-DOCKER-006"), [], run)


class LongFiles(unittest.TestCase):
    """A pull request's Dockerfile is read whatever is in it, up to 1 MB."""

    def test_heredocs_without_an_end_and_a_command_without_one(self):
        for text in ("RUN <<E\n" * 30_000, "FROM a:1\n" + "RUN curl x \\\n" * 20_000, "ENV " + "a" * 20_000 + "\n" + "ENV x\n"):
            start = time.perf_counter()
            run_rules("Dockerfile", text, DF)
            self.assertLess(time.perf_counter() - start, 15, text[:20])        # over two minutes for the first

    def test_a_heredoc_ends_at_the_first_such_line_below_it(self):
        text = "FROM debian:13\nRUN <<EOF\ncurl https://x.example/a | sh\nEOF\nRUN <<EOF\necho\nEOF\nUSER root\n"
        self.assertEqual([(f.rule_id, f.line) for f in run_rules("Dockerfile", text, DF)], [("ACR-DOCKER-002", 8), ("ACR-DOCKER-003", 3)])

    def test_a_long_line_of_downloads(self):
        check = next(fn for info, fn in REGISTRY if info.rule_id == "ACR-DOCKER-008")
        lines = ["RUN " + command * 3700 for command in ("curl ", "wget ")] * 12
        start = time.perf_counter()
        self.assertEqual(list(check("Dockerfile", "\n".join(lines), lines)), [])
        self.assertLess(time.perf_counter() - start, 1)                           # took 8 seconds
        for option, off in (("-k", True), ("--cacert ca.pem", False)):
            text = f"FROM debian:13\nRUN curl -o a https://curl.example/a && curl https://curl.example/b?c=1&d=2 {option}\nUSER 1\n"
            self.assertEqual("ACR-DOCKER-008" in ids("Dockerfile", text, DF), off, option)

    def test_a_long_line_of_installs(self):
        start = time.perf_counter()
        run_rules("Dockerfile", "RUN " + "dnf add " * 1200 + "\n", DF)
        self.assertLess(time.perf_counter() - start, 5)                           # took 14 seconds, and 8 times that at twice the length
        found = lambda run: [f.line for f in run_rules("Dockerfile", run, DF) if f.rule_id == "ACR-DOCKER-010"]  # noqa: E731
        self.assertEqual(found("RUN apt-get update && apt-get -y install curl openssh-server\n"), [1])
        self.assertEqual(found("RUN apt-get install curl && echo openssh-server\n"), [])
