import unittest

from agentic_code_review.rules.base import run_rules

TF = {"terraform"}


def found(src, rule_id):
    return [(f.line, f.detail) for f in run_rules("main.tf", src, TF) if f.rule_id == rule_id]


class IamAccessKey(unittest.TestCase):
    def test_access_keys_are_reported_with_how_the_secret_is_kept(self):
        src = ('resource "aws_iam_user" "ci" {\n  name = "ci"\n}\n\nresource "aws_iam_access_key" "ci" {\n'
               '  user = aws_iam_user.ci.name\n}\n\nresource "aws_iam_access_key" "deploy" {\n'
               '  user    = "deploy"\n  pgp_key = "keybase:ops"\n}\n')
        self.assertEqual(found(src, "ACR-TF-015"), [
            (5, "The secret is stored in the Terraform state in plain text."),
            (9, "The secret is stored in the Terraform state encrypted with a PGP key.")])

    def test_roles_and_data_sources_are_quiet(self):
        src = 'resource "aws_iam_role" "ci" {\n  name = "ci"\n}\ndata "aws_iam_access_keys" "x" {\n  user = "y"\n}\n'
        self.assertEqual(found(src, "ACR-TF-015"), [])


class GceDefaultAccount(unittest.TestCase):
    def vm(self, sa):
        return ('resource "google_compute_instance" "web" {\n  name         = "web"\n  machine_type = "e2-small"\n'
                + sa + '}\n')

    def test_no_email_or_the_default_account_with_cloud_platform(self):
        self.assertEqual(found(self.vm('  service_account {\n    scopes = ["cloud-platform"]\n  }\n'), "ACR-TF-016"),
                         [(4, "service_account has the cloud-platform scope and no email of its own, so the VM gets the "
                              "Compute Engine default account.")])
        default = ('  service_account {\n    email  = "123456789-compute@developer.gserviceaccount.com"\n'
                   '    scopes = ["https://www.googleapis.com/auth/cloud-platform"]\n  }\n')
        self.assertEqual(len(found(self.vm(default), "ACR-TF-016")), 1)
        data = ('  service_account {\n    email  = data.google_compute_default_service_account.default.email\n'
                '    scopes = ["cloud-platform"]\n  }\n')
        self.assertEqual(len(found(self.vm(data).replace("google_compute_instance", "google_compute_instance_template", 1),
                                   "ACR-TF-016")), 1)

    def test_own_account_or_narrow_scopes_are_quiet(self):
        own = '  service_account {\n    email  = google_service_account.web.email\n    scopes = ["cloud-platform"]\n  }\n'
        narrow = '  service_account {\n    scopes = ["logging-write", "monitoring-write"]\n  }\n'
        self.assertEqual(found(self.vm(own), "ACR-TF-016") + found(self.vm(narrow), "ACR-TF-016"), [])
