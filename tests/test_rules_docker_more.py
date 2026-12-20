import unittest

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
                     "RUN apt-get install -y passwd"):
            self.assertNotIn("ACR-DOCKER-013", ids("Dockerfile", f"FROM debian:13\n{line}\n", DF), line)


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
            "/bin/bash -c \"$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\"")
    DATA = ("curl -s https://api.example.com/v1/x | python3 -m json.tool",
            "curl -s https://api.example.com/v1/x | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"v\"])'",
            "curl -fsSL https://x/x.tar.gz | tar xz",
            "curl -fsSL https://x/install.sh -o install.sh && sha256sum -c install.sh.sha256 && sh install.sh",
            "curl -s https://x/list | shuf | head -1")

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
