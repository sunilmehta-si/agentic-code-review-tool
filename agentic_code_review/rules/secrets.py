"""Hardcoded secrets in any text file. Findings never echo the secret value."""
from __future__ import annotations

import re

from ..models import Severity
from .base import make, rule

# Where a token starts and ends, for the rule and for what is masked before it goes to a model. Not at a \b: _ is a word
# character, and so is the last one of an escape before the token: \n, \r and \t in a notebook or a JSON log, \u003d there
# and %3D in a URL. scripts/check_secrets.py has the same two.
START = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=\\u[0-9A-Fa-f]{4})|(?<=%[0-9A-Fa-f]{2}))"
END = r"(?![A-Za-z0-9])"

PROVIDER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # AWS's documentation keys end in EXAMPLE (AKIAIOSFODNN7..., the one every tutorial and mock uses)
    ("AWS access key ID", re.compile(START + r"(AKIA|ASIA)(?![0-9A-Z]{9}EXAMPLE(?![A-Za-z0-9]))[0-9A-Z]{16}" + END)),
    ("GitHub token", re.compile(START + r"gh[pousr]_[A-Za-z0-9]{36,}" + END)),
    ("GitHub fine-grained token", re.compile(START + r"github_pat_[A-Za-z0-9_]{50,}" + END)),
    ("Slack token", re.compile(START + r"xox[abprs]-[A-Za-z0-9-]{10,}" + END)),
    # one in 64 ends in a hyphen, which is no word boundary before a quote
    ("Google API key", re.compile(START + r"AIza[0-9A-Za-z_\-]{35}(?!\w)")),
    ("Anthropic API key", re.compile(START + r"sk-ant-[A-Za-z0-9_\-]{20,}" + END)),
    ("OpenAI API key", re.compile(START + r"sk-(?:proj-)?[A-Za-z0-9_\-]{32,}" + END)),
    ("Hugging Face token", re.compile(START + r"hf_[A-Za-z0-9]{30,}" + END)),
    # Package registry tokens publish code under the owner's name: GitLab, npm and PyPI (formats as in gitleaks).
    ("GitLab token", re.compile(START + r"glpat-[A-Za-z0-9_\-]{20,}")),
    ("npm token", re.compile(START + r"npm_[A-Za-z0-9]{36}" + END)),
    ("PyPI token", re.compile(START + r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}")),
    ("Stripe live key", re.compile(START + r"[sr]k_live_[A-Za-z0-9]{16,}" + END)),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY")),
]
# A key written as ghp_xxxxxxxx..., or with your-bot-token after its prefix, in a .env.example or a README shows what one
# looks like. And words joined by hyphens after the prefix are a name, a CSS class or a Slovak page's address
# (/sk-ochrana-osobnych-...): a generated key mixes digits and cases inside its parts.
SHOWN_FORM = re.compile(r"(?i:x{8,}|[_-]your[_-])|^[a-z]+(?:[_-]+(?:[a-z]{1,20}|[A-Z]{1,20})){2,}$")
# The name may be a quoted key ("password": in JSON, os.environ["API_KEY"] =), annotated (password: str = in Python and
# TypeScript) or assigned with := (Go) or => (Ruby, PHP).
_ASSIGN = r"['\"]?\]?\s*(?::=|=>|:\s*[a-z][\w.\[\]| ]{0,40}=|[:=])\s*"


def _assigned(value: str) -> re.Pattern[str]:
    """A quoted value of these characters, assigned to a name with a secret's word in it.

    The name's length is bounded: every dot and hyphen starts a new word, so on a long run of them (SVG path data, a list
    of versions) an unbounded name is scanned to the end of the line again from each one. The word may stand at any place
    in the name, and each is tried against the rest of the pattern, which is slow where a name repeats it ("token.token."):
    the two lookaheads first pass over a start whose name is too long (80 characters, the longest word, 80 more) or has no
    such value after it."""
    return re.compile(
        r"(?i)\b(?![a-z0-9_.-]{174})(?=[a-z0-9_.-]+" + _ASSIGN + rf"['\"]{value}{{8,}}['\"])"
        r"([a-z0-9_.-]{0,80}(password|passwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)[a-z0-9_.-]{0,80})"
        + _ASSIGN + rf"['\"]({value}{{8,}})['\"]")


GENERIC = _assigned(r"[^'\"`\s]")
# What the AI layer masks: a value with a backtick is most often a code span in prose, not worth a finding, but it can be a
# password, and then it must not be sent.
GENERIC_TO_MASK = _assigned(r"[^'\"\s]")
# Plural "tokens" names are settings, not credentials: max_tokens, http_tokens = "required", tokens_per_minute. A name
# that ends in name, ref, key-name, path, flag and the like holds where a secret lives, not the secret: a
# secret_name set to aws-creds, an initialPasswordSecretName naming a Kubernetes Secret, a TokenKey naming a key in it,
# or a field of such a reference reached by a dot (Spec.SecretStoreRef.Name, secretRef.kind). A tokenizer is a
# model file, a page token the place a listing stopped, a list of secrets holds their names, and detect-secrets' baseline
# records a hashed_secret.
NOT_A_SECRET_NAME = re.compile(r"(?i)tokens(\b|_|Per)|tokeni[sz]|page[_-]?token|hashed[_-]|secrets$|(_|\.|[a-z])(names?|ref|refs|path|file|flag|flagname|header|field|label|prefix|suffix|"
                               r"type|kind|mode|url|uri|env|var|id|interval|ttl|count|length|len|endpoint|audience|annotation|"
                               r"format|version|subject|claims|keykey|param|pattern|mtime|address)$|"
                               r"(secret|token|password|passwd)[_-]?key$|(secret|token|password)key$")
# But SECRET_KEY = "..." is also what Django, Flask and S3 clients call the secret itself: for that name the value decides.
SECRET_KEY = re.compile(r"(?i)secret[_-]?key$")
KEY_VALUE = re.compile(r"(?!arn:)(?=.*[0-9])(?=.*[A-Za-z]).{12,}")
# A value made of lower-case words joined by separators is a setting, a reference or a fixture label, not a credential
# (a dotted settings key, a snake_case constant, a hyphenated label, a model's token_id:9707). Credentials mix cases and
# digits.
SLUG_VALUE = re.compile(r"^[a-z][a-z0-9]*([._/:-][a-z0-9]+)+$")
# An UPPER_SNAKE value is the name of the environment variable the secret is read from; a URL is where to get one
# (an OAuth token endpoint).
NAME_OR_URL_VALUE = re.compile(r"^[A-Z][A-Z0-9_]{6,}$|^[a-z][a-z0-9+.-]*://")
# A single word with no digit, lower-case or camelCase, is an identifier (a parameter name, an auth method, a key inside
# a Secret), and a value that is just the secret word itself names a field: the password field is called "password".
# Credentials mix letters with digits or symbols. A dotted or comma-separated number is a version, an address or a list, and
# letters joined by dots alone name a translation or a class.
CAMEL_WORD_VALUE = re.compile(r"^[A-Za-z][a-z]+(?:[A-Z][a-z]+)*$|^[A-Za-z]+(?:\.[A-Za-z]+)+$|^[~^]?\d+(?:[.,:]\d+)+$")
PLACEHOLDER = re.compile(r"(?i)(example|changeme|placeholder|dummy|sample|test|your[_-]|<[^>]+>|^\$|\$\{|\$\(|\{\{|x{4,}|\*{4,}|\.\.\.|redacted|env\[|getenv)")
# A key's own base64, on the header's line (\\n-escaped in JSON) or on the lines under it. A header alone is a form's
# placeholder, a pattern that looks for keys, or a sample with the body left out.
KEY_BODY = re.compile(r"[A-Za-z0-9+/]{40,}")


def public_url(url: str) -> str:
    """The URL as a finding may show it: no user:token@ and no query string, which is where credentials travel."""
    return re.sub(r"(://)[^/\s@]*@", r"\1", url).split("?", 1)[0]


FIX = ("Remove the value from the code, rotate it immediately (it is already in git history), and load it at runtime "
       "from a secret manager or an injected environment variable.")


@rule("ACR-SEC-001", "Provider credential committed to source", Severity.CRITICAL, "secrets", ["*"], fix=FIX,
      references=["https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"])
def provider_secret(path, text, lines):
    info = provider_secret.info
    for i, line in enumerate(lines, start=1):
        for name, pat in PROVIDER_PATTERNS:
            if m := next((m for m in pat.finditer(line) if not SHOWN_FORM.search(m.group(0))), None):
                if name == "Private key" and not KEY_BODY.search("\n".join([line[m.end():], *lines[i:i + 6]])):
                    continue
                yield make(info, path, i, f"Looks like a {name}. The value is not shown here on purpose.")
                break


@rule("ACR-SEC-002", "Hardcoded password or token", Severity.HIGH, "secrets", ["*"], fix=FIX)
def generic_secret(path, text, lines):
    info = generic_secret.info
    for i, line in enumerate(lines, start=1):
        for m in GENERIC.finditer(line):               # a setting named like one can come first on the line
            named = not NOT_A_SECRET_NAME.search(m.group(1)) or SECRET_KEY.search(m.group(1)) and KEY_VALUE.fullmatch(m.group(3))
            if (named and not PLACEHOLDER.search(m.group(3))
                    and not SLUG_VALUE.match(m.group(3)) and not NAME_OR_URL_VALUE.match(m.group(3))
                    and not CAMEL_WORD_VALUE.match(m.group(3)) and m.group(3).isascii()       # translated text is not
                    and re.sub(r"[_-]", "", m.group(3).lower()) != re.sub(r"[_-]", "", m.group(2).lower())):
                yield make(info, path, i, f"A value is assigned to a '{m.group(2).lower()}'-like name in source.")
                break
