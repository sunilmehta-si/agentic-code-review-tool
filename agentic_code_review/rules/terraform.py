"""Terraform rules for AWS, Azure and GCP: exposure, public data, encryption, IAM and cluster endpoints.

A light block splitter is enough here: each check reports the exact line that sets the risky value.
"""
from __future__ import annotations

import bisect
import re

from ..models import Severity
from .base import LINE_FILTERS, make, rule

TF = ["terraform"]
SENSITIVE_PORTS = {22, 3389, 3306, 5432, 1433, 27017, 6379, 9200, 5601, 2375, 2376, 6443, 10250}
# Where a rule's sources are listed, up to the end of the list, which terraform fmt often puts one item to a line, or of
# the single value, which a comma ends in an object written on one line.
# egress_cidr_blocks, an input of the usual security group module, says where traffic may go.
SOURCES = re.compile(r"(?<!\w)(?!egress)\w*(cidr_blocks|source_ranges|source_address_prefix(es)?|cidr_ipv[46])\s*=\s*(?P<value>\[[^\]]*|[^\n,]*)")
ANYWHERE = re.compile(r'"(0\.0\.0\.0/0|::/0|\*|Internet)"')


STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"')
HEREDOC = re.compile(r"<<[-~]?\s*\"?([A-Za-z_]\w*)\"?\s*$")
TOKEN = re.compile(STRING.pattern + r"|/\*|#|//")


def _code(lines: list[str]) -> tuple[list[str], set[int]]:
    """The lines without their comments, and the numbers of the lines inside a heredoc, whose text is left as it is (a
    policy's JSON, a start-up script)."""
    out, heredoc, inside, end = [], set(), False, None
    for i, line in enumerate(lines, start=1):
        if end is not None:
            heredoc.add(i)
            out.append(line)
            end = None if line.strip() == end else end
            continue
        kept, pos = "", 0
        while pos < len(line):
            if inside:                                       # /* ... */ may close on a later line
                close = line.find("*/", pos)
                inside, pos = close < 0, len(line) if close < 0 else close + 2
                continue
            m = TOKEN.search(line, pos)
            if m is None or m.group(0) in ("#", "//"):
                kept += line[pos:m.start() if m else None]
                break
            inside = m.group(0) == "/*"
            kept += line[pos:m.start() if inside else m.end()]
            pos = m.end()
        out.append(kept)
        if (m := HEREDOC.search(kept)):
            end = m.group(1)
    return out, heredoc


def _commented(lines: list[str]) -> set[int]:
    """The lines that hold only a comment: a rule does not report a setting inside /* ... */."""
    code, _heredoc = _code(lines)
    return {i for i, (raw, kept) in enumerate(zip(lines, code), start=1) if raw.strip() and not kept.strip()}


LINE_FILTERS["terraform"] = _commented


def _settings(info, path: str, lines: list[str], pattern: re.Pattern[str]):
    """A finding for each line that sets what `pattern` describes. A comment after the code is not a setting, and neither
    is a string that spells one out (a variable's description): a match counts when it starts in the code or with a
    quote of its own ("allUsers", also inside "${...}"). A heredoc's text is read as it is, less its own comment lines."""
    code, heredoc = _code(lines)
    for i, kept in enumerate(code, start=1):
        if i in heredoc:
            hit = not kept.lstrip().startswith(("#", "//")) and pattern.search(kept)
        else:
            kept = re.sub(r'(=\s*)"(true|false)"', r"\1\2", kept)            # converted to the bool the provider asks for
            strings = [m.span() for m in STRING.finditer(kept)]
            hit = any(m.group(0)[0] == '"' or not any(a < m.start() < b for a, b in strings) for m in pattern.finditer(kept))
        if hit:
            yield make(info, path, i)


def _line_ends(text: str) -> list[int]:
    """To count the lines above a position with bisect, not from the top of the file each time."""
    return [m.start() for m in re.finditer("\n", text)]


def _balance(line: str) -> int:
    """How many blocks a line opens, less those it closes. A brace in a string is text."""
    line = STRING.sub("", line)
    return line.count("{") - line.count("}")


def _blocks(lines: list[str]):
    """Yield (start_line, end_line, header) for each top-level block."""
    code, heredoc = _code(lines)
    depth, start, header = 0, None, ""
    for i, line in enumerate(code, start=1):
        if i in heredoc:
            continue
        if depth == 0 and re.match(r'^\s*(resource|module|data)\s+"', line):
            start, header = i, line.strip()
        depth = max(depth + _balance(line), 0)
        if start is not None and depth == 0:
            yield start, i, header
            start = None


def _inside(blocks: list[tuple[int, int]], line: int) -> bool:
    """Whether one of the blocks, which are in order and do not overlap, holds the line. Found with bisect: a file can have
    thousands of blocks, and thousands of findings to place in them."""
    at = bisect.bisect_right(blocks, (line, float("inf")))
    return at > 0 and line <= blocks[at - 1][1]


def _open_sources(unit: str) -> list[int]:
    """The lines of `unit`, counted from 0, on which it names the whole internet as a source."""
    at = [m.start("value") + a.start() for m in SOURCES.finditer(unit) for a in ANYWHERE.finditer(m.group("value"))]
    ends = _line_ends(unit)
    return sorted({bisect.bisect_left(ends, pos) for pos in at})


def _ports(block: str) -> set[int]:
    ports: set[int] = set()

    def add(lo: str, hi: str):
        ports.update(range(max(int(lo), 0), min(int(hi), 65535) + 1))

    # Either may be written first, and -1 (ICMP) is no port.
    for lo, hi in zip(re.findall(r'\bfrom_port\s*=\s*"?(-?\d+)', block), re.findall(r'\bto_port\s*=\s*"?(-?\d+)', block)):
        add(lo, hi)
    for spec in re.findall(r"destination_port_ranges?\s*=\s*(\[[^\]]*|[^\n,]*)", block):
        for lo, hi in _port_items(spec.lstrip("[")):
            add("0" if lo == "*" else lo, "65535" if lo == "*" else hi or lo)
    for spec in re.findall(r"\bports\s*=\s*\[([^\]]*)", block):          # GCP: "22" or "8000-9000"
        for lo, hi in _port_items(spec):
            if lo != "*":
                add(lo, hi or lo)
    return ports


def _port_items(spec: str) -> list[tuple[str, str]]:
    """(first, last or "") for each port of a list or a single value: "22", "8000-9000", Azure's "*", or a bare 22,
    which Terraform converts to the string the provider asks for. A number inside an expression (var.ports[0]) is not one."""
    found = re.findall(r'"(\*|\d+)(?:-(\d+))?"|(?:^|[,\s])(\d+)(?=\s*(?:,|$))', spec.strip())
    return [(lo or bare, hi) for lo, hi, bare in found]


ALL_PORTS = re.compile(r'\b(ip_)?protocol\s*=\s*("(-1|all)"|-1\b)', re.I)  # AWS -1 / GCP "all": every port, every protocol


def _closing(blank: str) -> dict[int, int]:
    """Where each bracket that closes does so, just past it. `blank` is the text with its strings blanked."""
    out, opened = {}, []
    for m in re.finditer(r"[{\[}\]]", blank):
        if m.group() in "{[":
            opened.append(m.start())
        elif opened:
            out[opened.pop()] = m.end()
    return out


def _nested(text: str, name: str) -> list[tuple[int, int]]:
    """(start, end) in `text` of each `name { ... }` block, of each `dynamic "name" { ... }` block that writes them, and
    of each object of a `name = [{ ... }, { ... }]` list, which is the same thing as an attribute."""
    blank = STRING.sub(lambda m: "x" * len(m.group(0)), text)
    closing = _closing(blank)
    out, pos = [], 0
    header = re.compile(rf'^[ \t]*(?:(?:{name}|dynamic\s+"{name}")\s*(?=\{{)|{name}\s*=\s*(?=\[))', re.M)
    while (m := header.search(text, pos)):
        end = closing.get(m.end())
        pos = end or m.end()
        if end and text[m.end()] == "{":
            out.append((m.start(), end))
        elif end:
            i = m.end() + 1
            while (i := blank.find("{", i, end)) >= 0:
                out.append((i, closing.get(i, end)))
                i = out[-1][1]
    return out


# Rules that let nothing in: outbound ones, and Azure's access = "Deny".
NOT_LET_IN = re.compile(r'\b(type|direction)\s*=\s*"(egress|Outbound)"|\baccess\s*=\s*"Deny"', re.I)
GCP_TCP = re.compile(r'\bprotocol\s*=\s*"(tcp|6)"', re.I)          # an allow block with a protocol and no ports: all of them


@rule("ACR-TF-001", "Sensitive port open to the whole internet", Severity.CRITICAL, "iac", TF,
      fix="Restrict the source to known CIDRs, a bastion, or a private endpoint/VPN. Never expose SSH, RDP, databases or the Kubernetes API to 0.0.0.0/0.")
def open_ingress(path, text, lines):
    info = open_ingress.info
    code, _heredoc = _code(lines)
    for start, end, header in _blocks(lines):
        if not re.search(r"security_group|firewall|network_security|nsg|security_rule", header, re.I):
            continue
        if "egress_rule" in header:
            continue
        # Inline ingress blocks, and a network security group's rules, are judged one by one, and an egress block is left
        # out, so an open egress block or an outbound rule never counts for or against them.
        block = "\n".join(code[start - 1:end])
        kept, at = [], 0
        for a, b in sorted(_nested(block, "egress") + _nested(block, r"egress_with_\w+")):
            if b > at:
                kept += [block[at:max(a, at)], re.sub(r"[^\n]", " ", block[max(a, at):b])]
                at = b
        block = "".join(kept) + block[at:]
        ends = _line_ends(block)
        units = _nested(block, "ingress") or _nested(block, "security_rule")
        # terraform-aws-modules/security-group: each entry names its own sources, unless ingress_cidr_blocks does for all.
        if not units and not re.search(r"\bingress_(ipv6_)?cidr_blocks\s*=", block):
            units = _nested(block, r"ingress_with_\w+")
        units = units or [(0, len(block))]
        for s, e in units:
            unit = ports = block[s:e]
            if NOT_LET_IN.search(unit):
                continue
            allow = [unit[a:b] for a, b in _nested(unit, "allow")]
            if "google_compute_firewall" in header and (allow or _nested(unit, "deny")):
                ports = "\n".join(allow)               # what the rule denies is closed
            every = ALL_PORTS.search(ports) or any(GCP_TCP.search(a) and not re.search(r"\bports\s*=", a) for a in allow)
            exposed = SENSITIVE_PORTS if every else _ports(ports) & SENSITIVE_PORTS
            if not exposed:
                continue
            what = "Every port is" if every else f"Ports {sorted(exposed)[:6]} are"
            for n in _open_sources(unit):
                yield make(info, path, start + bisect.bisect_left(ends, s) + n, f"{what} reachable from anywhere.")


@rule("ACR-TF-002", "Storage or data service exposed publicly", Severity.HIGH, "iac", TF,
      fix="Keep buckets/accounts private, block public access, and reach data services through private endpoints.")
def public_data(path, text, lines):
    pat = re.compile(r'acl\s*=\s*"public-read(-write)?"|allow_nested_items_to_be_public\s*=\s*true|allow_blob_public_access\s*=\s*true'
                     r'|public_network_access_enabled\s*=\s*true|"all(Authenticated)?Users"|publicly_accessible\s*=\s*true'
                     r'|block_public_(acls|policy)\s*=\s*false')
    yield from _settings(public_data.info, path, lines, pat)


@rule("ACR-TF-003", "Encryption or TLS weakened", Severity.HIGH, "iac", TF,
      fix="Enable encryption at rest, require HTTPS, and set the minimum TLS version to 1.2.")
def encryption(path, text, lines):
    pat = re.compile(r'\b(encrypted|storage_encrypted|enable_https_traffic_only|https_traffic_only_enabled|encryption_at_host_enabled)\s*=\s*false'
                     # Azure's TLS1_0, Google's TLS_1_0, Cloudflare's 1.0; CloudFront's minimum_protocol_version has a policy's year
                     r'|min(imum)?_tls_version\s*=\s*"(TLS_?1_0|TLS_?1_1|1\.0|1\.1|TLSv1|TLSv1\.1)"'
                     r'|\bminimum_protocol_version\s*=\s*"(SSLv3|TLSv1(_2016)?|TLSv1\.1_2016)"')
    yield from _settings(encryption.info, path, lines, pat)


DENY = re.compile(r'\beffect"?\s*[:=]\s*"Deny"', re.I)
CONDITION = re.compile(r'\bcondition"?\s*[:={]', re.I)


class _Statements:
    """The policy statements of a file. The one around a position is the innermost braces that set an effect or belong to
    a `statement` block, or the outermost ones when there are none. Another statement's Deny or condition says nothing
    about this one. Everything is found once: a file can hold thousands of them."""

    def __init__(self, text: str):
        blank = STRING.sub(lambda m: '"' * len(m.group(0)), text)   # a brace inside a string is text
        self.opens, self.around, self.span, inside = [], [], {}, []
        for m in re.finditer(r"[{}]", blank):                       # at each brace, the one that is open after it
            if m.group() == "{":
                self.span[m.start()] = (m.start(), len(text), inside[-1] if inside else None)
                inside.append(m.start())
            elif inside:
                start = inside.pop()
                self.span[start] = (start, m.end(), self.span[start][2])
            self.opens.append(m.end())
            self.around.append(inside[-1] if inside else None)
        self.effects = [m.start() for m in re.finditer(r'\beffect"?\s*[:=]', text, re.I)]
        self.blocks = {m.end() for m in re.finditer(r"\bstatement\s*(?=\{)", text)}
        self.found: dict[int | None, tuple[int, int]] = {None: (0, 0)}

    def at(self, pos: int) -> tuple[int, int]:
        n = bisect.bisect_right(self.opens, pos)
        brace = self.around[n - 1] if n else None
        way, result = [], None
        while result is None and brace not in self.found:
            start, end, parent = self.span[brace]
            way.append(brace)
            if parent is None or start in self.blocks or self.holds(self.effects, (start, end)):
                result = (start, end)
            brace = parent
        result = result or self.found[brace]
        self.found.update(dict.fromkeys(way, result))
        return result

    @staticmethod
    def holds(positions: list[int], span: tuple[int, int]) -> bool:
        n = bisect.bisect_left(positions, span[0])
        return n < len(positions) and positions[n] < span[1]


@rule("ACR-TF-004", "Wildcard or owner-level IAM permission", Severity.HIGH, "iac", TF,
      fix="Grant specific actions on specific resources; avoid Owner/Contributor and '*' at subscription or account scope.")
def iam_wildcard(path, text, lines):
    yield from _settings(iam_wildcard.info, path, lines,
                         re.compile(r'role_definition_name\s*=\s*"Owner"|role\s*=\s*"roles/(owner|editor)"'))
    # Action "*" in JSON, in jsonencode({ Action = "*" }) and in an aws_iam_policy_document, alone or in a list.
    text = "\n".join(_code(lines)[0])
    statements, denied, ends = _Statements(text), [m.start() for m in DENY.finditer(text)], _line_ends(text)
    for m in re.finditer(r'(?<!\w)("?Action"?\s*[:=]|actions\s*=)\s*(\[[^\[\]]*?)?(?P<star>"\*")', text):
        if not statements.holds(denied, statements.at(m.start())):
            yield make(iam_wildcard.info, path, bisect.bisect_left(ends, m.start("star")) + 1)


@rule("ACR-TF-005", "Kubernetes control plane reachable from the internet or legacy auth on", Severity.MEDIUM, "iac", TF,
      fix="Use a private cluster (or restrict authorised IP ranges), disable local/legacy accounts and use cloud IAM for access.")
def cluster_endpoint(path, text, lines):
    pat = re.compile(r'endpoint_public_access\s*=\s*true|private_cluster_enabled\s*=\s*false|enable_legacy_abac\s*=\s*true'
                     r'|local_account_disabled\s*=\s*false')
    code, _heredoc = _code(lines)
    # A public endpoint that answers only the networks listed for it is the fix this rule gives. EKS names them in
    # public_access_cidrs, AKS in authorized_ip_ranges. An empty list is the default, everyone.
    listed = {setting: [(start, end) for start, end, _header in _blocks(lines)
                        if (m := re.search(networks + r"\s*=\s*(\[[^\]]*\]|[^\n]+)", "\n".join(code[start - 1:end])))
                        and not ANYWHERE.search(m.group(1)) and not re.fullmatch(r"\[\s*\]\s*", m.group(1))]
              for setting, networks in (("endpoint_public_access", "public_access_cidrs"),
                                        ("private_cluster_enabled", "authorized_ip_ranges"))}
    for f in _settings(cluster_endpoint.info, path, lines, pat):
        if not any(setting in code[f.line - 1] and _inside(blocks, f.line) for setting, blocks in listed.items()):
            yield f


# The names a repository's default branch and its development branch go by: each new commit moves them.
MOVING_REF = re.compile(r"(refs/heads/.+|main|master|HEAD|develop|trunk)")

# A constraint with no upper bound. The lock file records providers, not modules, so each init takes the newest release.
OPEN_RANGE = re.compile(r"\s*(>=?|!=)[^,<~=]*(,\s*(>=?|!=)[^,<~=]*)*")


@rule("ACR-TF-006", "Module source not pinned to a version", Severity.LOW, "iac", TF,
      fix="Pin git modules with ?ref=<tag-or-sha> and registry modules with version = \"x.y.z\".")
def module_pin(path, text, lines):
    info = module_pin.info
    code, heredoc = _code(lines)
    for start, end, header in _blocks(lines):
        if not header.startswith("module"):
            continue
        # Without comments, where an earlier source or a version is often left behind; and the module's own arguments: not an
        # input whose name ends in source (event_source), nor a version inside a map given to it (an EKS add-on's).
        own, depth = [], 0
        for n in range(start, end + 1):
            if n not in heredoc:
                own += [code[n - 1]] if depth <= 1 else []
                depth += _balance(code[n - 1])
        block = "\n".join(own)
        src = re.search(r'(?<![\w-])source\s*=\s*"([^"]+)"', block)
        if not src or src.group(1).startswith(("./", "../")):
            continue
        s = src.group(1)
        # ref is one argument of the URL's query and need not be the first: ?depth=1&ref=v1.2.0. A branch is no pin.
        ref = re.search(r"[?&]ref=([^&]*)", s)
        if ref or s.startswith(("git::", "github.com", "git@")):
            pinned = bool(ref and ref.group(1)) and not MOVING_REF.fullmatch(ref.group(1))
        else:
            version = re.search(r'^[ \t]*version\s*=\s*("(?P<range>[^"]*)")?', block, re.M)
            pinned = bool(version) and not OPEN_RANGE.fullmatch(version.group("range") or "=")
            if version and not pinned:
                yield make(info, path, start, f"Module '{s}' takes the newest version there is: '{version.group('range')}' has no upper bound.")
                continue
        if not pinned:
            yield make(info, path, start, f"Module source '{s}' is not pinned.")


# Resources that take deletion_protection = false and hold no data of their own: Google's provider turns the protection on
# by default, so every cluster, service, job and VM that Terraform may replace has to say false.
NO_DATA = re.compile(r'resource\s+"google_(container_cluster|cloud_run_v2_\w+|compute_(region_)?instance\w*|workflows_workflow|project|folder)"')


@rule("ACR-TF-007", "Database can be destroyed without protection or a final backup", Severity.MEDIUM, "iac", TF,
      fix="Set deletion_protection = true and keep a final snapshot (skip_final_snapshot = false) on stateful data stores.")
def db_protection(path, text, lines):
    pat = re.compile(r"\bdeletion_protection(_enabled)?\s*=\s*false|\bskip_final_snapshot\s*=\s*true|\bprevent_destroy\s*=\s*false")
    compute = [(start, end) for start, end, header in _blocks(lines) if NO_DATA.match(header)]
    for f in _settings(db_protection.info, path, lines, pat):
        if not _inside(compute, f.line):
            yield f


@rule("ACR-TF-008", "Instance metadata reachable without session tokens (credential theft via SSRF)", Severity.MEDIUM, "iac", TF,
      fix="Require IMDSv2 (metadata_options { http_tokens = \"required\" }) on AWS, and use GKE Workload Identity "
          "(workload_metadata_config { mode = \"GKE_METADATA\" }) so pods cannot read node credentials.",
      references=["https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html",
                  "https://cloud.google.com/kubernetes-engine/docs/how-to/protecting-cluster-metadata"])
def instance_metadata(path, text, lines):
    pat = re.compile(r'\bhttp_tokens\s*=\s*"optional"|\bmode\s*=\s*"GCE_METADATA"|"?disable-legacy-endpoints"?\s*=\s*"?false"?'
                     r'|\bnode_metadata\s*=\s*"(EXPOSE|UNSPECIFIED)"')
    yield from _settings(instance_metadata.info, path, lines, pat)


@rule("ACR-TF-009", "Resource policy allows any principal (\"*\") without conditions", Severity.HIGH, "iac", TF,
      fix="Name the accounts, roles or services that need access, or add a Condition (aws:SourceVpce, aws:PrincipalOrgID, "
          "aws:SourceArn) that narrows who \"*\" can be.",
      references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html"])
def public_principal(path, text, lines):
    info = public_principal.info
    wildcard = re.compile(r'(?<!\w)"?Principal"?\s*[:=]\s*(\{\s*"?AWS"?\s*[:=]\s*)?(\[[^\[\]]*?)?(?P<star>"\*")'
                          r'|\bidentifiers\s*=\s*\[[^\[\]]*?(?P<id>"\*")')
    text = "\n".join(_code(lines)[0])
    statements, ends = _Statements(text), _line_ends(text)
    narrowed = sorted(m.start() for pat in (DENY, CONDITION) for m in pat.finditer(text))
    for m in wildcard.finditer(text):
        # Deny statements with "*" are the safe idiom (e.g. deny insecure transport); conditions may scope "*" down.
        if not statements.holds(narrowed, statements.at(m.start())):
            yield make(info, path, bisect.bisect_left(ends, m.start("star" if m.group("star") else "id")) + 1)


@rule("ACR-TF-010", "Encryption key rotation turned off", Severity.MEDIUM, "iac", TF,
      fix="Set enable_key_rotation = true on customer-managed KMS keys so a leaked or over-used key material is replaced yearly.",
      references=["https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html"])
def key_rotation(path, text, lines):
    yield from _settings(key_rotation.info, path, lines, re.compile(r"\benable_key_rotation\s*=\s*false\b"))


@rule("ACR-TF-011", "Cloud audit logging turned off", Severity.MEDIUM, "iac", TF,
      fix="Keep the audit trail on (enable_logging = true, include_global_service_events = true); without it there is no "
          "record of who changed what during an incident.",
      references=["https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html"])
def audit_logging(path, text, lines):
    pat = re.compile(r"\benable_logging\s*=\s*false\b|\binclude_global_service_events\s*=\s*false\b")
    trails = [(start, end) for start, end, header in _blocks(lines) if "aws_cloudtrail" in header]
    for f in _settings(audit_logging.info, path, lines, pat):
        if _inside(trails, f.line):
            yield f


@rule("ACR-TF-012", "Bucket uses per-object ACLs instead of uniform access", Severity.LOW, "iac", TF,
      fix="Set uniform_bucket_level_access = true (and public_access_prevention = \"enforced\") so access is governed by "
          "IAM alone and one object can't be made public by its own ACL.",
      references=["https://cloud.google.com/storage/docs/uniform-bucket-level-access"])
def object_acls(path, text, lines):
    yield from _settings(object_acls.info, path, lines, re.compile(r"\buniform_bucket_level_access\s*=\s*false\b"))


@rule("ACR-TF-013", "Serverless function exposed on a public URL without authentication", Severity.HIGH, "iac", TF,
      fix="Use authorization_type = \"AWS_IAM\" and call it with signed requests, or put it behind API Gateway with an "
          "authorizer; a NONE function URL can be invoked (and billed) by anyone who finds it.",
      references=["https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html"])
def public_function_url(path, text, lines):
    urls = [(start, end) for start, end, header in _blocks(lines) if "aws_lambda_function_url" in header]
    for f in _settings(public_function_url.info, path, lines, re.compile(r'\bauthorization_type\s*=\s*"NONE"')):
        if _inside(urls, f.line):
            yield f


@rule("ACR-TF-014", "Secrets and keys can be permanently deleted at once", Severity.MEDIUM, "iac", TF,
      fix="Turn on purge protection for Key Vaults and keep a recovery window (7-30 days) on secrets, so a mistaken or "
          "malicious delete can be undone.",
      references=["https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview"])
def secret_store_purge(path, text, lines):
    pat = re.compile(r"\bpurge_protection_enabled\s*=\s*false\b|\brecovery_window_in_days\s*=\s*0\b")
    yield from _settings(secret_store_purge.info, path, lines, pat)


@rule("ACR-TF-015", "Long-lived IAM user access key created in Terraform", Severity.MEDIUM, "iac", TF,
      fix="Give workloads a role instead (an instance profile, IRSA or EKS Pod Identity, GitHub OIDC for CI). If a key is "
          "unavoidable, create it outside Terraform: the secret is written in plain text to the state file, and anyone "
          "who can read the state has it until the key is rotated.",
      references=["https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_access_key",
                  "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#bp-workloads-use-roles"])
def iam_access_key(path, text, lines):
    """aws_iam_access_key without a pgp_key keeps the secret in state unencrypted; with one, the encrypted secret is
    there instead, which is still a long-lived key, so both are reported and the detail says which."""
    info = iam_access_key.info
    for start, end, header in _blocks(lines):
        if re.match(r'^resource\s+"aws_iam_access_key"', header):
            body = "\n".join(lines[start - 1:end])
            how = "encrypted with a PGP key" if re.search(r"^[ \t]*pgp_key\s*=", body, re.M) else "in plain text"
            yield make(info, path, start, f"The secret is stored in the Terraform state {how}.")


@rule("ACR-TF-016", "VM runs as the default service account with the cloud-platform scope", Severity.HIGH, "iac", TF,
      fix="Create a service account for the VM with only the roles it needs, set it in service_account.email, and keep "
          "scopes = [\"cloud-platform\"] with IAM doing the limiting. The Compute Engine default account has Editor on the "
          "project in many organisations, so any code on the VM (or an SSRF to the metadata server) gets that.",
      references=["https://cloud.google.com/compute/docs/access/service-accounts#default_service_account"])
def gce_default_account(path, text, lines):
    info = gce_default_account.info
    kinds = ("google_compute_instance", "google_compute_instance_template", "google_compute_region_instance_template")
    code, _heredoc = _code(lines)
    for start, end, header in _blocks(lines):
        if not re.match(rf'^resource\s+"({"|".join(kinds)})"', header):
            continue
        body = "\n".join(code[start - 1:end])
        sa = re.search(r"service_account\s*\{([^{}]*)\}", body)
        # The whole scope: cloud-platform.read-only is another one.
        if not sa or not re.search(r'\bcloud-platform"', sa.group(1)):
            continue
        # null and "" are how an optional variable leaves the email out.
        email = re.search(r'\bemail\s*=\s*(?!\s|null\s*$|""\s*$)([^\n]+)', sa.group(1), re.M)
        if email is None or re.search(r"-compute@developer\.gserviceaccount\.com|default_service_account", email.group(1)):
            yield make(info, path, start + body[:sa.start()].count("\n"),
                       "service_account has the cloud-platform scope and no email of its own, so the VM gets the "
                       "Compute Engine default account." if email is None else
                       "service_account is the Compute Engine default account, with the cloud-platform scope.")
