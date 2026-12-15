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
