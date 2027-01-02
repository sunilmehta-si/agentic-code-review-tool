import time
import unittest

from agentic_code_review.rules.base import REGISTRY, run_rules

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

    def test_an_email_or_a_scope_in_a_comment_is_not_set(self):
        scope = '    scopes = ["cloud-platform"]\n'
        for email in ("    # email = google_service_account.web.email\n", "    /* email = var.sa */\n", "    email = null\n", '    email = ""\n'):
            found_ = found(self.vm("  service_account {\n" + email + scope + "  }\n"), "ACR-TF-016")
            self.assertEqual([(line, "no email of its own" in detail) for line, detail in found_], [(4, True)], email)
        for narrow in ('    scopes = ["logging-write"] # not cloud-platform\n    # "cloud-platform"\n',
                       '    scopes = ["https://www.googleapis.com/auth/cloud-platform.read-only"]\n'):
            self.assertEqual(found(self.vm("  service_account {\n" + narrow + "  }\n"), "ACR-TF-016"), [], narrow)


class BlocksAndComments(unittest.TestCase):
    KEY = 'resource "aws_iam_access_key" "x" {\n  user = "a"\n}\n'

    def test_a_brace_in_a_comment_or_a_string_does_not_hide_the_blocks_after_it(self):
        for before in ("# see variables.tf {\n", 'locals {\n  open = "{" // {\n}\n', "/* resource \"x\" \"y\" {\n*/\n",
                       'resource "null_resource" "a" {\n  triggers = "a}"\n  user_data = <<-EOT\n    if x; then {\n  EOT\n}\n'):
            found_ = found(before + self.KEY, "ACR-TF-015")
            self.assertEqual([line for line, _ in found_], [before.count("\n") + 1], before)

    def test_a_setting_inside_a_block_comment_is_not_in_use(self):
        src = 'resource "aws_db_instance" "x" {\n  /*\n  publicly_accessible = true\n  */\n}\n'
        self.assertEqual(found(src, "ACR-TF-002"), [])
        src = 'resource "aws_db_instance" "x" {\n  /* for the demo */ publicly_accessible = true\n}\n'
        self.assertEqual(found(src, "ACR-TF-002"), [(2, "")])


    def test_a_setting_spelt_out_in_a_comment_after_the_code_or_in_a_description_is_not_set(self):
        for line, rule_id in (('publicly_accessible = false # publicly_accessible = true would expose it', "ACR-TF-002"),
                              ('member = "user:a@example.com" // never "allUsers"', "ACR-TF-002"),
                              ('storage_encrypted = true // storage_encrypted = false fails the audit', "ACR-TF-003"),
                              ('role = "roles/viewer" /* was role = "roles/owner" */', "ACR-TF-004"),
                              ('endpoint_public_access = false # endpoint_public_access = true for the demo', "ACR-TF-005"),
                              ('description = "Set deletion_protection = false to allow terraform destroy"', "ACR-TF-007"),
                              ('description = "http_tokens = \\"optional\\" keeps IMDSv1 working"', "ACR-TF-008"),
                              ('enable_key_rotation = true # enable_key_rotation = false keeps one key', "ACR-TF-010"),
                              ('uniform_bucket_level_access = true # uniform_bucket_level_access = false', "ACR-TF-012"),
                              ('purge_protection_enabled = true # purge_protection_enabled = false', "ACR-TF-014")):
            self.assertEqual(found(f'resource "aws_x" "x" {{\n  {line}\n}}\n', rule_id), [], line)
        trail = 'resource "aws_cloudtrail" "x" {\n  enable_logging = true # enable_logging = false pauses the trail\n}\n'
        self.assertEqual(found(trail, "ACR-TF-011"), [])
        url = 'resource "aws_lambda_function_url" "x" {\n  authorization_type = "AWS_IAM" # not authorization_type = "NONE"\n}\n'
        self.assertEqual(found(url, "ACR-TF-013"), [])

    def test_a_setting_before_a_comment_in_a_list_or_in_a_heredoc_is_still_read(self):
        for line, rule_id in (('publicly_accessible = true # for the demo', "ACR-TF-002"),
                              ('members = ["user:a@example.com", "allUsers"] // public', "ACR-TF-002"),
                              ('member = "${var.public ? "allUsers" : "user:a@example.com"}"', "ACR-TF-002"),
                              ('db = { note = "a # b", deletion_protection = false }', "ACR-TF-007"),
                              ('metadata = { "disable-legacy-endpoints" = "false" }', "ACR-TF-008")):
            self.assertEqual(found(f'resource "aws_x" "x" {{\n  {line}\n}}\n', rule_id), [(2, "")], line)
        policy = 'resource "google_x" "x" {\n  policy_data = <<EOF\n  {"bindings": [{"members": ["allUsers"]}]}\nEOF\n}\n'
        self.assertEqual(found(policy, "ACR-TF-002"), [(3, "")])
        trail = 'resource "aws_cloudtrail" "x" {\n  enable_logging = false # paused\n}\n'
        self.assertEqual(found(trail, "ACR-TF-011"), [(2, "")])


class QuotedBooleans(unittest.TestCase):
    """Terraform converts "true" and "false" to the bool the provider asks for."""

    def test_a_quoted_boolean_is_the_boolean(self):
        for setting, rule_id in (('publicly_accessible = "true"', "ACR-TF-002"), ('storage_encrypted = "false"', "ACR-TF-003"),
                                 ('skip_final_snapshot = "true"', "ACR-TF-007"), ('enable_key_rotation = "false"', "ACR-TF-010")):
            for value in (setting, setting.replace('"', "")):
                self.assertEqual(found(f'resource "x" "y" {{\n  {value}\n}}\n', rule_id), [(2, "")], value)

    def test_the_safe_value_and_a_description_are_quiet(self):
        for setting in ('publicly_accessible = "false"', 'storage_encrypted = "true"', 'description = "set storage_encrypted = false"',
                        'publicly_accessible = "${var.public}"'):
            for rule_id in ("ACR-TF-002", "ACR-TF-003"):
                self.assertEqual(found(f'resource "x" "y" {{\n  {setting}\n}}\n', rule_id), [], setting)


class ClusterEndpoint(unittest.TestCase):
    def eks(self, cidrs):
        return ('resource "aws_eks_cluster" "x" {\n  vpc_config {\n    endpoint_public_access = true\n'
                f'    public_access_cidrs = {cidrs}\n  }}\n}}\n')

    def lines(self, src):
        return [line for line, _ in found(src, "ACR-TF-005")]

    def test_an_endpoint_open_only_to_listed_networks_is_the_fix_not_the_finding(self):
        for cidrs in ('["203.0.113.0/24"]', '[\n      "203.0.113.0/24",\n      "198.51.100.7/32",\n    ]', "var.office_cidrs"):
            self.assertEqual(self.lines(self.eks(cidrs)), [], cidrs)
        module = ('module "eks" {\n  source = "terraform-aws-modules/eks/aws"\n  version = "21.3.1"\n'
                  '  cluster_endpoint_public_access = true\n  cluster_endpoint_public_access_cidrs = ["203.0.113.0/24"]\n}\n')
        self.assertEqual(self.lines(module), [])

    def test_an_endpoint_open_to_everyone_is_still_reported(self):
        for cidrs in ('["0.0.0.0/0"]', '["203.0.113.0/24", "0.0.0.0/0"]', "[]", '[] # ["203.0.113.0/24"]'):
            self.assertEqual(self.lines(self.eks(cidrs)), [3], cidrs)
        other = 'resource "aws_eks_cluster" "y" {\n  vpc_config {\n    endpoint_public_access = true\n  }\n}\n'
        self.assertEqual(self.lines(self.eks('["203.0.113.0/24"]') + other), [9])
        legacy = self.eks('["203.0.113.0/24"]').replace("  vpc_config", "  enable_legacy_abac = true\n  vpc_config")
        self.assertEqual(self.lines(legacy), [2])

    def test_an_aks_api_server_open_only_to_listed_ranges(self):
        def aks(ranges, more=""):
            return ('resource "azurerm_kubernetes_cluster" "x" {\n  private_cluster_enabled = false\n' + more
                    + f"  api_server_access_profile {{\n    authorized_ip_ranges = {ranges}\n  }}\n}}\n")
        self.assertEqual(self.lines(aks('["203.0.113.0/24"]')), [])
        self.assertEqual(self.lines(aks("var.office_cidrs", "  local_account_disabled = false\n")), [3])
        for ranges in ("[]", '["0.0.0.0/0"]'):
            self.assertEqual(self.lines(aks(ranges)), [2], ranges)


class MinimumTls(unittest.TestCase):
    def test_the_old_versions_as_google_and_cloudfront_write_them(self):
        for line in ('min_tls_version = "TLS_1_0"', 'min_tls_version = "TLS_1_1"', 'minimum_protocol_version = "TLSv1"',
                     'minimum_protocol_version = "TLSv1.1_2016"'):
            self.assertEqual(found(f'resource "x" "x" {{\n  {line}\n}}\n', "ACR-TF-003"), [(2, "")], line)
        for line in ('min_tls_version = "TLS_1_2"', 'minimum_protocol_version = "TLSv1.2_2021"', 'minimum_protocol_version = "TLSv1.3_2025"'):
            self.assertEqual(found(f'resource "x" "x" {{\n  {line}\n}}\n', "ACR-TF-003"), [], line)


class DeletionProtection(unittest.TestCase):
    def lines(self, kind):
        return [line for line, _ in found(f'resource "{kind}" "x" {{\n  name = "x"\n  deletion_protection = false\n}}\n', "ACR-TF-007")]

    def test_a_cluster_a_service_or_a_vm_is_not_a_database(self):
        for kind in ("google_container_cluster", "google_cloud_run_v2_service", "google_cloud_run_v2_job", "google_compute_instance"):
            self.assertEqual(self.lines(kind), [], kind)
        for kind in ("google_sql_database_instance", "google_spanner_database", "google_bigquery_table", "aws_db_instance"):
            self.assertEqual(self.lines(kind), [3], kind)


class ModulePins(unittest.TestCase):
    def module(self, body):
        return [line for line, _ in found('module "net" {\n' + body + '}\n', "ACR-TF-006")]

    def test_a_ref_after_another_argument_of_the_url_is_a_pin(self):
        for source in ("git::https://github.com/org/net.git?depth=1&ref=v1.2.0",
                       "git::https://github.com/org/net.git//modules/vpc?depth=1&ref=v1.2.0",
                       "github.com/org/net?sshkey=abc&ref=4f1e2d3"):
            self.assertEqual(self.module(f'  source = "{source}"\n'), [], source)
        for source in ("git::https://github.com/org/net.git?depth=1", "git::https://github.com/org/pref=x.git"):
            self.assertEqual(self.module(f'  source = "{source}"\n'), [1], source)

    def test_a_branch_is_not_a_pin(self):
        for ref in ("main", "master&depth=1", "HEAD", "refs/heads/release", ""):
            self.assertEqual(self.module(f'  source = "git::https://github.com/org/net.git?ref={ref}"\n'), [1], ref)
        for ref in ("v1.2.0", "4f1e2d3", "main-2026.12", "refs/tags/v1"):
            self.assertEqual(self.module(f'  source = "git::https://github.com/org/net.git?ref={ref}"\n'), [], ref)

    def test_a_ref_pins_bitbuckets_shorthand_too(self):
        self.assertEqual(self.module('  source = "bitbucket.org/org/net?ref=v1.2.0"\n'), [])
        self.assertEqual(self.module('  source = "bitbucket.org/org/net"\n'), [1])

    def test_the_source_is_the_one_in_use(self):
        remote = '  source = "terraform-aws-modules/vpc/aws"\n'
        self.assertEqual(self.module('  # source = "../../modules/vpc"\n' + remote), [1])
        self.assertEqual(self.module('  /* source = "./vpc" */\n' + remote), [1])
        self.assertEqual(self.module('  event_source = "./events"\n' + remote), [1])
        self.assertEqual(self.module(remote + '  /*\n  version = "5.8.1"\n  */\n'), [1])
        self.assertEqual(self.module('  # source = "terraform-aws-modules/vpc/aws"\n  source = "../modules/vpc"\n'), [])


class ModuleArguments(unittest.TestCase):
    HEAD = 'module "eks" {\n  source = "terraform-aws-modules/eks/aws"\n'

    def found(self, body):
        return [f.line for f in run_rules("m.tf", self.HEAD + body + "}\n", {"terraform"}) if f.rule_id == "ACR-TF-006"]

    def test_a_version_inside_an_input_does_not_pin_the_module(self):
        addons = '  cluster_addons = {\n    vpc-cni = {\n      version = "v1.18.1"\n    }\n  }\n'
        self.assertEqual(self.found(addons), [1])
        self.assertEqual(self.found("  user_data = <<EOT\nversion = 3\nEOT\n"), [1])

    def test_the_modules_own_version_does(self):
        addons = '  cluster_addons = {\n    vpc-cni = { version = "v1.18.1" }\n  }\n'
        self.assertEqual(self.found(addons + '  version = "20.8.5"\n'), [])
        self.assertEqual(self.found('  version = "20.8.5"\n' + addons), [])

    def test_a_range_without_an_upper_bound_is_no_pin(self):
        for version in (">= 20.0", "> 20", ">= 20.0, != 20.4.1"):
            self.assertEqual(self.found(f'  version = "{version}"\n'), [1], version)
        for version in ("20.8.5", "= 20.8.5", "~> 20.8", ">= 20.0, < 21.0", ">= 20.0, ~> 20.8", "< 21"):
            self.assertEqual(self.found(f'  version = "{version}"\n'), [], version)
        self.assertEqual(self.found("  version = local.eks_version\n"), [])


class OpenIngress(unittest.TestCase):
    def rule(self, cidr, ports="    from_port = 22\n    to_port   = 22\n", protocol='"tcp"'):
        return ('resource "aws_security_group" "x" {\n  ingress {\n' + ports + f"    protocol = {protocol}\n    {cidr}\n" + "  }\n}\n")

    def lines(self, src):
        return [line for line, _ in found(src, "ACR-TF-001")]

    def test_the_whole_internet_anywhere_in_the_list(self):
        self.assertEqual(self.lines(self.rule('cidr_blocks = ["10.0.0.0/8", "0.0.0.0/0"]')), [6])
        self.assertEqual(self.lines(self.rule('cidr_blocks = [\n      "10.0.0.0/8", # vpn\n      "0.0.0.0/0",\n    ]')), [8])
        self.assertEqual(self.lines(self.rule('cidr_blocks = [\n      "10.0.0.0/8",\n      # "0.0.0.0/0",\n    ]')), [])
        self.assertEqual(self.lines(self.rule('cidr_blocks = var.vpn\n    description = "not 0.0.0.0/0"')), [])

    def test_the_other_ways_to_write_the_port_and_the_protocol(self):
        everyone = 'cidr_blocks = ["0.0.0.0/0"]'
        self.assertEqual(self.lines(self.rule(everyone, "    from_port = 0\n    to_port = 0\n", "-1")), [6])
        self.assertEqual(self.lines(self.rule(everyone, "    to_port = 22\n    from_port = 20\n")), [6])
        self.assertEqual(self.lines(self.rule(everyone, "    from_port = -1\n    to_port = -1\n", '"icmp"')), [])
        self.assertEqual(self.lines(self.rule(everyone, "    from_port = 443\n    to_port = 443\n")), [])

    def test_the_ipv6_attribute_of_the_standalone_rule(self):
        src = ('resource "aws_vpc_security_group_ingress_rule" "x" {\n  cidr_ipv6 = "::/0"\n  from_port = 22\n  to_port = 22\n'
               '  ip_protocol = "tcp"\n}\n')
        self.assertEqual(self.lines(src), [2])

    def test_port_ranges_on_gcp_and_port_lists_on_azure(self):
        gcp = ('resource "google_compute_firewall" "x" {\n  allow {\n    protocol = "tcp"\n    ports = ["80", "3000-4000"]\n  }\n'
               '  source_ranges = ["0.0.0.0/0"]\n}\n')
        self.assertEqual(self.lines(gcp), [6])
        self.assertEqual(self.lines(gcp.replace("3000-4000", "8000-9000")), [])
        azure = ('resource "azurerm_network_security_rule" "x" {\n  direction = "Inbound"\n  access = "Allow"\n'
                 '  destination_port_ranges = [\n    "443",\n    "22",\n  ]\n  source_address_prefix = "*"\n}\n')
        self.assertEqual(self.lines(azure), [8])
        self.assertEqual(self.lines(azure.replace('"22"', '"-"')), [])

    def test_ports_written_as_numbers(self):
        gcp = ('resource "google_compute_firewall" "x" {\n  allow {\n    protocol = "tcp"\n    ports = [80, 22]\n  }\n'
               '  source_ranges = ["0.0.0.0/0"]\n}\n')
        self.assertEqual(found(gcp, "ACR-TF-001"), [(6, "Ports [22] are reachable from anywhere.")])
        for ports in ("[80, 443]", "[8022, 2200]", "[var.ssh_port]", "[local.ports[22]]"):
            self.assertEqual(self.lines(gcp.replace("[80, 22]", ports)), [], ports)
        azure = ('resource "azurerm_network_security_rule" "x" {\n  priority = 3389\n  direction = "Inbound"\n'
                 '  access = "Allow"\n  destination_port_range = 22\n  source_address_prefix = "*"\n}\n')
        self.assertEqual(found(azure, "ACR-TF-001"), [(6, "Ports [22] are reachable from anywhere.")])
        self.assertEqual(self.lines(azure.replace("range = 22", "range = 443")), [])
        self.assertEqual(self.lines(azure.replace("range = 22", "ranges = [443, 5432]")), [6])

    AZURE = ('  security_rule {{\n    direction = "{}"\n    access = "{}"\n    destination_port_range = "{}"\n'
             '    source_address_prefix = "*"\n  }}\n')

    def test_a_rule_that_denies_lets_nobody_in(self):
        deny = ('resource "google_compute_firewall" "x" {\n  deny {\n    protocol = "all"\n  }\n  priority = 65000\n'
                '  source_ranges = ["0.0.0.0/0"]\n}\n')
        self.assertEqual(self.lines(deny), [])
        self.assertEqual(self.lines(deny.replace("deny", "allow")), [6])
        group = 'resource "azurerm_network_security_group" "x" {\n' + self.AZURE.format("Inbound", "Deny", "*") + "}\n"
        self.assertEqual(self.lines(group), [])

    def test_each_rule_of_a_network_security_group_is_judged_alone(self):
        group = ('resource "azurerm_network_security_group" "x" {\n' + self.AZURE.format("Outbound", "Allow", "*")
                 + self.AZURE.format("Inbound", "Allow", "22") + self.AZURE.format("Inbound", "Allow", "443") + "}\n")
        self.assertEqual(found(group, "ACR-TF-001"), [(12, "Ports [22] are reachable from anywhere.")])

    def test_a_gcp_allow_block_without_ports_opens_them_all(self):
        allow = ('resource "google_compute_firewall" "x" {\n  allow {\n    protocol = "tcp"\n  }\n  allow {\n    protocol = "udp"\n'
                 '    ports = ["53"]\n  }\n  source_ranges = ["0.0.0.0/0"]\n}\n')
        self.assertEqual(found(allow, "ACR-TF-001"), [(9, "Every port is reachable from anywhere.")])
        self.assertEqual(self.lines(allow.replace('"tcp"', '"icmp"')), [])

    def dynamic(self, name, port, cidr, protocol="tcp"):
        return (f'  dynamic "{name}" {{\n    for_each = var.rules\n    content {{\n      from_port = {port}\n      to_port = {port}\n'
                f'      protocol = "{protocol}"\n      cidr_blocks = ["{cidr}"]\n    }}\n  }}\n')

    def group(self, *parts):
        return 'resource "aws_security_group" "x" {\n' + "".join(parts) + "}\n"

    def test_a_dynamic_block_is_judged_like_the_blocks_it_writes(self):
        egress = '  egress {\n    from_port = 0\n    to_port = 0\n    protocol = "-1"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n'
        self.assertEqual(self.lines(self.group(self.dynamic("ingress", 443, "0.0.0.0/0"), egress)), [])
        self.assertEqual(self.lines(self.group(self.dynamic("egress", 0, "0.0.0.0/0", "-1"))), [])
        self.assertEqual(self.lines(self.group(egress, self.dynamic("ingress", 22, "0.0.0.0/0"))), [14])
        web = '  ingress {\n    from_port = 443\n    to_port = 443\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n'
        self.assertEqual(self.lines(self.group(web, self.dynamic("ingress", 22, "0.0.0.0/0"))), [13])
        self.assertEqual(self.lines(self.group(web, self.dynamic("ingress", 22, "10.0.0.0/8"))), [])

    def test_rules_given_as_a_list_of_objects_are_judged_one_by_one(self):
        item = '{{\n    from_port = {0}\n    to_port = {0}\n    protocol = "tcp"\n    description = "a }} in text"\n    cidr_blocks = ["{1}"]\n  }}'
        ssh, web = item.format(22, "10.0.0.0/8"), item.format(443, "0.0.0.0/0")
        self.assertEqual(self.lines(self.group(f"  ingress = [{ssh}, {web}]\n")), [])
        self.assertEqual(self.lines(self.group(f"  ingress = [{web}, {item.format(22, '0.0.0.0/0')}]\n")), [13])
        everything = '  egress = [{ from_port = 0, to_port = 0, protocol = "-1", cidr_blocks = ["0.0.0.0/0"] }]\n'
        self.assertEqual(self.lines(self.group(everything, f"  ingress = [{ssh}]\n")), [])
        one_line = '  ingress = [{ from_port = 22, to_port = 22, cidr_blocks = ["%s"] }, { from_port = 443, to_port = 443, cidr_blocks = ["%s"] }]\n'
        self.assertEqual(self.lines(self.group(one_line % ("10.0.0.0/8", "0.0.0.0/0"))), [])
        self.assertEqual(self.lines(self.group(one_line % ("0.0.0.0/0", "10.0.0.0/8"))), [2])
        rule = '{{ direction = "Inbound", access = "Allow", destination_port_range = "{}", source_address_prefix = "{}", destination_address_prefix = "*" }}'
        azure = 'resource "azurerm_network_security_group" "x" {\n  security_rule = [\n    %s,\n    %s,\n  ]\n}\n'
        self.assertEqual(self.lines(azure % (rule.format(443, "*"), rule.format(22, "10.0.0.0/8"))), [])
        self.assertEqual(self.lines(azure % (rule.format(443, "*"), rule.format(22, "*"))), [4])

    def test_the_security_group_module_and_its_inputs(self):
        def module(*body):
            return ('module "security_group" {\n  source = "terraform-aws-modules/security-group/aws"\n  version = "5.3.0"\n'
                    + "".join(f"  {b}\n" for b in body) + "}\n")
        entry = '{{ from_port = {0}, to_port = {0}, protocol = "tcp", cidr_blocks = "{1}" }}'
        ssh, web = entry.format(22, "10.0.0.0/8"), entry.format(443, "0.0.0.0/0")
        out = 'egress_cidr_blocks = ["0.0.0.0/0"]'
        self.assertEqual(self.lines(module(out, f"ingress_with_cidr_blocks = [{ssh}]")), [])
        self.assertEqual(self.lines(module(f"ingress_with_cidr_blocks = [{ssh}, {web}]")), [])
        self.assertEqual(self.lines(module(f"egress_with_cidr_blocks = [{entry.format(22, '0.0.0.0/0')}]")), [])
        self.assertEqual(self.lines(module(out, f"ingress_with_cidr_blocks = [{entry.format(22, '0.0.0.0/0')}, {web}]")), [5])
        shared = module('ingress_cidr_blocks = ["0.0.0.0/0"]', "ingress_with_cidr_blocks = [{ from_port = 22, to_port = 22 }]")
        self.assertEqual(self.lines(shared), [4])


class PolicyStatements(unittest.TestCase):
    def policy(self, *statements):
        return ('resource "aws_s3_bucket_policy" "x" {\n  policy = jsonencode({\n    Statement = [\n'
                + "".join(f"      {{ {s} }},\n" for s in statements) + "    ]\n  })\n}\n")

    def test_action_star_in_jsonencode_and_in_lists(self):
        for action in ('Action = "*"', 'Action = ["*"]', 'Action = ["s3:GetObject", "*"]', '"Action": ["*"]'):
            src = self.policy('Effect = "Allow", Action = "s3:*"', f'Effect = "Allow", {action}, Resource = "*"')
            self.assertEqual(found(src, "ACR-TF-004"), [(5, "")], action)
        doc = 'data "aws_iam_policy_document" "x" {\n  statement {\n    actions = [\n      "*",\n    ]\n  }\n}\n'
        self.assertEqual(found(doc, "ACR-TF-004"), [(4, "")])
        for action in ('NotAction = "*"', 'Action = ["s3:*"], Resource = ["*"]'):
            self.assertEqual(found(self.policy(f'Effect = "Allow", {action}'), "ACR-TF-004"), [], action)
        self.assertEqual(found(doc.replace("actions", "not_actions"), "ACR-TF-004"), [])

    def test_denying_every_action_grants_nothing(self):
        self.assertEqual(found(self.policy('Effect = "Deny", Action = "*"'), "ACR-TF-004"), [])
        doc = ('data "aws_iam_policy_document" "x" {\n  statement {\n    effect = "Deny"\n    actions = ["*"]\n  }\n'
               '  statement {\n    actions = ["*"]\n  }\n}\n')
        self.assertEqual(found(doc, "ACR-TF-004"), [(7, "")])

    def test_a_deny_or_condition_covers_only_its_own_statement(self):
        public = 'Effect = "Allow", Principal = "*", Action = "s3:GetObject"'
        deny = 'Effect = "Deny", Principal = "*", Condition = { Bool = { "aws:SecureTransport" = "false" } }'
        self.assertEqual(found(self.policy(public, deny), "ACR-TF-009"), [(4, "")])
        scoped = 'Effect = "Allow", Principal = { AWS = ["*"] }, Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-1" } }'
        self.assertEqual(found(self.policy(deny, scoped), "ACR-TF-009"), [])
        doc = ('data "aws_iam_policy_document" "x" {\n  statement {\n    principals {\n      type = "AWS"\n'
               '      identifiers = ["*"]\n    }\n  }\n  statement {\n    effect = "Deny"\n    principals {\n'
               '      type = "*"\n      identifiers = ["*"]\n    }\n  }\n}\n')
        self.assertEqual(found(doc, "ACR-TF-009"), [(5, "")])

    def test_json_in_a_heredoc(self):
        src = ('resource "aws_sqs_queue_policy" "x" {\n  policy = <<POLICY\n{\n  "Statement": [{\n    "Effect": "Allow",\n'
               '    "Principal": {\n      "AWS": "*"\n    },\n    "Action": "*"\n  }]\n}\nPOLICY\n}\n')
        self.assertEqual(found(src, "ACR-TF-009") + found(src, "ACR-TF-004"), [(7, ""), (9, "")])


class LongFiles(unittest.TestCase):
    """A pull request's file is read whatever is in it, up to 1 MB."""

    def test_thousands_of_statements_and_lists_without_an_end(self):
        group = 'resource "aws_security_group" "a" {\n'
        for text in ('Action = "*"\n' * 20_000, "{ actions = [\n" * 20_000, '"Principal": "*",\n' * 20_000, group + "ingress = [\n" * 20_000,
                     group + "egress {\n}\n" * 10_000 + "}\n"):
            start = time.perf_counter()
            run_rules("main.tf", text, TF)
            self.assertLess(time.perf_counter() - start, 10, text[:50])            # took minutes

    def test_a_file_that_ends_inside_a_statement(self):
        for effect, lines in (("Allow", [3]), ("Deny", [])):
            self.assertEqual(found(f'statement {{\n  effect = "{effect}"\n  actions = ["*"]\n', "ACR-TF-004"), [(n, "") for n in lines], effect)

    def test_thousands_of_settings_to_place_in_thousands_of_blocks(self):
        trail = 'resource "aws_cloudtrail" "t" {\n enable_logging=false\n}\n'
        url = 'resource "aws_lambda_function_url" "u" {\n authorization_type="NONE"\n}\n'
        cluster = 'module "a" { public_access_cidrs = ["10.0.0.0/8"] }\n' * 11_000 + "endpoint_public_access=true\n" * 14_000
        project = 'resource "google_project" "p" {}\n' * 15_000 + "deletion_protection=false\n" * 18_000
        for rule, text, count in (("ACR-TF-011", trail * 16_000, 16_000), ("ACR-TF-013", url * 13_000, 13_000),
                                  ("ACR-TF-005", cluster, 14_000), ("ACR-TF-007", project, 18_000)):
            check = next(fn for info, fn in REGISTRY if info.rule_id == rule)
            start = time.perf_counter()
            lines = [f.line for f in check("main.tf", text, text.splitlines())]
            self.assertLess(time.perf_counter() - start, 1.5, rule)                 # took 2 to 7 seconds
            self.assertEqual(len(lines), count, rule)
