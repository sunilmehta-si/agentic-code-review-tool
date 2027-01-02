"""Mask credentials before any text leaves the machine for a model provider.

The deterministic rules already report these secrets; the model only needs to know a secret is
there, never its value.
"""
from __future__ import annotations

import base64
import re

from ..rules.dockerfile import _is_secret
from ..rules.kubernetes import NOT_LITERAL
from ..rules.secrets import GENERIC_TO_MASK, NAME_OR_URL_VALUE, PROVIDER_PATTERNS, SLUG_VALUE

PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")
PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")
# The same key in base64, as client-key-data in a kubeconfig and tls.key in a Kubernetes Secret hold it. One encoding of
# "-----BEGIN" fits, a certificate's too, so what follows is decoded.
PEM_BASE64 = re.compile(r"LS0tLS1CRUdJTi[A-Za-z0-9+/]{40,}={0,2}((?:\n[+ -]?[ \t]*[A-Za-z0-9+/]{40,}={0,2})*)")
# A line of a key's body: a diff sign, quotes or an escaped line end around base64, or a header (Proc-Type, DEK-Info).
PEM_BODY = re.compile(r"""[+-]?\s*["']?(?:([A-Za-z0-9+/=]*)|[A-Za-z-]+:.*?)(?:\\n)?["']?[,;+\\]?\s*""")

# GENERIC_TO_MASK reads `password = "..."`; this is the same name as a quoted key, in JSON, a dict or `config["password"] = "..."`.
# That a value follows is looked at first: each "token" in a long name would otherwise be tried with all of what follows it.
_AFTER_NAME = r"""['"]\s*(?:\]\s*)?[:=]\s*"""
QUOTED_NAME = re.compile(r"""(?i)(['"](?=[a-z0-9_.-]+""" + _AFTER_NAME + r"""['"][^'"\s]{8,}['"])"""
                         r"""[a-z0-9_.-]*(password|passwd|secret|token|api[_-]?key|access[_-]?key)[a-z0-9_.-]*""" + _AFTER_NAME
                         + r""")['"]([^'"\s]{8,})['"]""")
# The same inside a string that is itself quoted, where each quote has a backslash before it: a cell of a notebook, JSON in
# an annotation or in a shell command.
ESCAPED_QUOTES = re.compile(r"""(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[a-z0-9_.-]{0,80}(?:\\+["'])?\]?[ \t]{0,20}"""
                            r"""(?::=|=>|[:=])[ \t]{0,20}\\+["'])([^\s"'\\]{8,})(?=\\+["'])""")
# The same with a prefix on the string, as Python writes bytes, raw and formatted ones: PASSWORD = b"...". The colon may be
# an annotation's.
_SECRET_WORD = r"(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)"
PREFIXED = re.compile(r"""(?i)(""" + _SECRET_WORD + r"""[a-z0-9_.-]{0,80})(["']?\]?[ \t]{0,20}(?::[ \t]{0,20}[a-z][\w.\[\]| ]{0,40})?[:=][ \t]{0,20})"""
                      r"""(br|rb|fr|rf|[bfru])(["'])([^"'\s]{8,})(?=\4)""")
PREFIXED_QUOTE = re.compile(r"""(?i)[bfru]["']""")
# The names that GENERIC_TO_MASK and QUOTED_NAME do not know, before a quoted value. A "pwd" is often a directory and a "private_key" a
# file, so the value is looked at too.
OTHER_NAME = re.compile(r"""(?i)((?:passphrase|pwd|private[_-]?key)[a-z0-9_.-]{0,80})(\\*["']?\]?[ \t]{0,20}(?::[ \t]{0,20}[a-z][\w.\[\]| ]{0,40}=|:=|=>|[:=])"""
                        r"""[ \t]{0,20}\\*["'])([^"'\s\\]{8,})(?=\\*["'])""")
# A value between backticks: a raw string of Go, a template of JavaScript, or code in a README ("password: `...`").
BACKTICKS = re.compile(r"""(?i)(""" + _SECRET_WORD + r"""[a-z0-9_.-]{0,80})(["']?\]?[ \t]{0,20}(?::[ \t]{0,20}[a-z][\w.\[\]| ]{0,40}=|:=|=>|[:=])[ \t]{0,20}`["']?)(?![\[{])([^`"'\s]{8,})(?=["']?`)""")
# The value handed to a setter: user.set_password("..."), config.setApiKey("..."), option.WithAPIKey("...").
SETTER = re.compile(r"""(?i)((?:set|with)_?""" + _SECRET_WORD + r""")(\([ \t]{0,20}["'`])([^"'`\s]{8,})(?=["'`])""")
# A value between three quotes, which the patterns above see as an empty string and what follows it.
TRIPLE_QUOTED = re.compile(r"""(?i)(""" + _SECRET_WORD + r"""[a-z0-9_.-]{0,80})(["']?\]?[ \t]{0,20}(?::[ \t]{0,20}[a-z][\w.\[\]| ]{0,40})?[:=][ \t]{0,20})"""
                           r"""(""\"|''')([^"'\s]{8,})(?=\3)""")
# What a raw string is mostly for: a regular expression.
REGEX = re.compile(r"\\[wdsbWDSB.]|\[[^\[\]]+\]|\{\d|\(\?|[\w.)][*+]|^\^|\$$")
# A whole quoted value with a space or the other kind of quote in it, which the patterns above stop at. Under such a name
# stands a passphrase or the text of a form ("At least 8 characters"), so the name has to end in the word, and the value has
# to hold a digit between letters or be the four groups of four of a Google app password, one of them without a vowel, as
# "your pass goes here" has none. What starts or ends with a space or
# an operator is the code between two strings: "&token=" + user2token + "&x=".
WHOLE_VALUE = re.compile(r"""(?i)(""" + _SECRET_WORD + r"""(?:[_-]?\d{1,3})?["']?\]?[ \t]{0,20}(?::=|=>|[:=])[ \t]{0,20})"""
                         r"""("(?![\s+,.;)%&|])(?:[^"\\\r\n]|\\.){8,100}(?<![\s+,.(%&|])"|'(?![\s+,.;)%&|])(?:[^'\\\r\n]|\\.){8,100}(?<![\s+,.(%&|])')""")
GENERATED_WORD = re.compile(r"[A-Za-z]\d+[A-Za-z]")
APP_PASSWORD = re.compile(r"(?=(?:[a-z]{4} ){0,3}[b-df-hj-np-tv-xz]{4}\b)[a-z]{4}(?: [a-z]{4}){3}")
# Values that are plainly not a secret. Stricter than the rules' PLACEHOLDER, which leaves out any value with "test" or
# "sample" somewhere in it: there a miss is a finding not reported, here it is a password sent to the model provider.
NOT_A_VALUE = re.compile(r"(?i)\$\{[^}]*\}|\$\([^)]*\)|\$\w+|\{\{.*\}\}|<[^>]*>|%\(?\w+\)?s?|change-?me|placeholder|your[_-][a-z_-]+|x{4,}|\*{4,}")
KEY_TEXT = re.compile(r"[A-Za-z0-9+/=]{16}")

# A credential with no name beside it: the password of scheme://user:password@host (what ACR-K8S-018 reports in a
# ConfigMap), and the token or encoded user:password after Bearer or Basic (what ACR-MCP-002 reports in a header).
# docker://alpine:3.20@sha256:... is an image's tag and digest.
URL_PASSWORD = re.compile(r"""(://[^/\s:@'"]*:)([^/\s@'"]+)(?=@)(?!@sha\d+:)""")
# GitHub and others take "token" or "ApiKey" for the scheme: too common a word in a sentence to count outside the header.
AUTH_SCHEME = re.compile(r"""(?i)(\b(?:bearer|basic)[ \t]+|\bauthorization["']?[ \t]{0,20}[:=][ \t]{0,20}["']?(?:token|api-?key)[ \t]{1,20})([A-Za-z0-9._~+/=-]{16,})""")
# Put into the string by the program, not written in it: {password}, %s, %(pw)s.
FORMAT_FIELD = re.compile(r"\{[^{}]*\}|%\(?\w*\)?[sd]")

# Values written without quotes, which is how the secrets ACR-DOCKER-005 and ACR-K8S-018 report are written. NAME=value
# with the name in capitals is an env file, a shell export, a Compose entry or a Dockerfile's ENV and ARG, where what
# follows the = is the value itself; ENV NAME value is the Dockerfile's older form.
ENV_STYLE = re.compile(r"""(?<![\w.-])([A-Z][A-Z0-9_]*)=([^\s'"]+)""")
ENV_LEGACY = re.compile(r"(?im)^([+ -]?[ \t]*ENV[ \t]+)(\w+)([ \t]+)(\S.*?)[ \t]*$")
# The value a program falls back to: os.getenv("DB_PASSWORD", "..."), ENV.fetch("API_KEY", "..."), System.getenv()
# .getOrDefault("API_KEY", "..."), config("SECRET_KEY", default="..."), and process.env.API_KEY || "...".
ENV_DEFAULT = re.compile(r"""(?i)((?:env\w{0,30}(?:\(\))?(?:\.\w{1,30})?|\bconfig)\([\s+-]{0,80}["']([\w.-]{1,100})["'][ \t]{0,20},[\s+-]{0,80}"""
                         r"""(?:default[ \t]{0,5}=[ \t]{0,5})?(["']))([^"'\s]+)(?=\3)""")
ENV_OR = re.compile(r"""(?i)((?:\benv(?:iron)?(?:\.get\(|\.|\[)|getenv\()["']?(\w{1,100})["']?[)\]]?[ \t]{0,20}(?:\|\||\?\?|\bor\b)[ \t]{0,20}(["'`]))([^"'`\s]+)(?=\3)""")
# What says that there is no secret, and a word for the secret; and names of settings about one.
NO_DEFAULT = re.compile(r"(?i)none|null|unset|undefined|missing|empty|dummy|test|unused|n/?a|nan|no(t)?(key|token|set)|password|secret|token")
ABOUT_A_SECRET = re.compile(r"(?i)(namespace|unit|weight|seconds|resource|(password|token)_key)$")
# Any other `name: value` or `name=value` (a YAML key, a properties file, a command-line option). In code the same shape
# holds a variable, a type or a call, so only a value that looks like a credential is masked: see _credential_like.
UNQUOTED = re.compile(r"""(?im)(?<![\w.-])([a-z0-9_.-]{0,80}""" + _SECRET_WORD
                      + r"""[a-z0-9_.-]{0,80})(["']?[ \t]*[:=][ \t]*)([^\s'"`,;(){}\[\]\\]{8,})(?=$|[\s,;)\]}\\"'])""")
# An option and its value as two words, or as two items of a list: --password VALUE, ["--token", "VALUE"], what
# ACR-MCP-002 reports among a server's arguments. Redis takes its password so in its configuration file too, without the dashes.
OPTION_VALUE = re.compile(r"""(?i)(?<![\w-])(--?[\w-]{0,40}""" + _SECRET_WORD
                          + r"""|(?:--)?(?:requirepass|masterauth))((?:["'],[ \t]{0,40}(?:\r?\n[+ -]?[ \t]{0,80})?["']|["']?\r?\n[+ -]?[ \t]{0,80}-[ \t]{1,40}["']?|[ \t]{1,40}["']?))"""
                          r"""([^\s"'`,\])}\\]{8,})""")
# The password of an account in an image, which ACR-DOCKER-013 reports: echo "root:VALUE" | chpasswd, useradd -p VALUE.
ACCOUNT_PASSWORD = re.compile(r"""(?m)([\w.-]{1,64}:)([^\s"'|:]+)(?=["']?[ \t]{0,40}\|[ \t]{0,40}(?:sudo[ \t]+)?chpasswd\b)"""
                              r"""|(\b(?:useradd|usermod|adduser)\b[^\n#;&|]{0,200}?[ \t](?:-p|--password)[ \t=]{1,40}["']?)([^\s"']+)""")
# mysql, mysqldump and mysqladmin take the password right after -p. A directory of that name (/var/lib/mysql) or a host of it
# runs nothing, and -p3306:3306 is a port that docker publishes.
MYSQL_PASSWORD = re.compile(r"""((?<![\w.@-])(?<!lib/)(?:mysql(?:dump|admin|import|check|show|slap|sh)?|mariadb(?:-\w{1,20})?)["']?[ \t,](?:[^\n;&|\\]|\\\r?\n|\\){0,200}?"""
                            r"""(?<=[\s"'])-p["']?)([^\s"'\\,]+)""")
# Other commands whose option for the password does not name it: curl -u user:VALUE, docker login -p VALUE, sshpass -p VALUE
# and redis-cli -a VALUE.
COMMAND_PASSWORD = re.compile(r"""((?<![\w.@/-])(?:curl[ \t](?:[^\n;|\\]|\\\r?\n|\\){0,200}?(?<=\s)(?:-u[ \t]{0,20}|--user[ \t=]{1,20})["']?[^\s:"'$]{1,100}:"""
                              r"""|(?:docker|podman|buildah|nerdctl|helm|oras)[ \t](?:registry[ \t])?login[ \t](?:[^\n;&|\\]|\\\r?\n|\\){0,200}?(?<=\s)-p[ \t=]{0,20}["']?"""
                              r"""|sshpass[ \t]{1,20}-p[ \t]{0,20}["']?|redis-cli[ \t](?:[^\n;&|\\]|\\\r?\n|\\){0,200}?(?<=\s)-a[ \t]{1,20}["']?))([^\s"'\\]+)""")
# The password of an account in SQL: CREATE USER app IDENTIFIED BY '...' (MySQL, Oracle's too), ALTER ROLE app PASSWORD '...'
# (PostgreSQL), CREATE LOGIN app WITH PASSWORD = N'...' (SQL Server). On a line without its CREATE the words have to be in
# capitals: "a cluster identified by 'name'" is a sentence.
SQL_PASSWORD = re.compile(r"""((?i:\b(?:create|alter)[ \t]{1,20}(?:user|role|login)\b[^\n;]{0,200}?[ \t](?:password|identified[ \t][^\n;]{0,60}?\bby(?:[ \t]{1,20}password)?))"""
                          r"""|\bIDENTIFIED[ \t](?:WITH[ \t][^\s;]{1,40}[ \t]{1,20})?BY(?:[ \t]{1,20}PASSWORD)?|\b(?:WITH|ENCRYPTED)[ \t]{1,20}PASSWORD)"""
                          r"""([ \t]{0,20}=?[ \t]{0,20}N?\\?["'])([^"'\s\\]+)(?=\\?["'])""")
PORTS = re.compile(r"[\d.:]*:\d+(/\w+)?")
# An entry with the name in one field and the value in the next, in YAML, JSON or Terraform: a container's env in a
# Kubernetes manifest, an ECS task or a Helm values file. The value follows on the same line or on the next one.
_VALUE_FIELD = r"""["']?value["']?[ \t]{0,40}[:=][ \t]{0,40})("[^"\r\n]*"|'[^'\r\n]*'|[^\s'",}\]|>][^\s,}\]]*)"""
NAME_FIELD = re.compile(r"""(?i)\bname["']?[ \t]{0,40}[:=][ \t]{0,40}["']?([\w.-]{1,100})["']?[ \t]{0,40},?[ \t]{0,40}\r?$""")
NAME_AND_VALUE = re.compile(r"""(?i)(\bname["']?[ \t]{0,40}[:=][ \t]{0,40}["']?([\w.-]{1,100})["']?[ \t]{0,40},[ \t]{0,40}""" + _VALUE_FIELD)
VALUE_LINE = re.compile(r"(?i)([+ -]?[ \t]*" + _VALUE_FIELD)
# The same in XML, which has no comma between the two: <add key="DbPassword" value="..."/> of a .NET web.config, <property
# name="password" value="..."/> of a Spring or Hibernate file, <entry key="password">...</entry> of Java's properties; and an
# element of that name, <password>...</password>, as in Maven's settings.xml.
XML_ATTRIBUTES = re.compile(r"""(?i)(\b(?:name|key)\s{0,20}=\s{0,20}["']([\w.:-]{1,100})["'](?:\s{1,80}value\s{0,20}=\s{0,20}["']|[ \t]{0,20}>))([^"'<>\s]+)(?=["'<])""")
XML_ELEMENT = re.compile(r"(?i)(<([\w.:-]{0,80}" + _SECRET_WORD + r"[\w.:-]{0,80})>(?:<!\[CDATA\[)?)([^<>\s]+?)(?=(?:\]\]>)?</)")
# Every value of a Kubernetes Secret, whatever its key is called: ACR-K8S-011 reports them all. The lines may be a diff's.
DOCUMENT_START = re.compile(r"[+ -]?---(\s|$)|diff --git ")
SECRET_KIND = re.compile(r"""[+ -]?kind:[ \t]*["']?Secret["']?[ \t]*(#.*)?\r?""")
SECRET_DATA = re.compile(r"[+ -]?(data|stringData):[ \t]*(#.*)?\r?")
SECRET_ENTRY = re.compile(r"""([+ -]?([ \t]+)(?:"[^"]*"|'[^']*'|[\w.-]+):[ \t]+)(\S.*)""")
# No literal at all: a reference ($TOKEN, ${{ secrets.X }}), what an earlier pass left, a call, a path to a file, a
# constant's name, or dots standing for a value.
NOT_A_LITERAL = re.compile(r"\$|\[REDACTED|[^()]*\(|(\.{0,2}|~)/[\w./-]*:?$|[A-Z_]+$|[^A-Za-z0-9]*$")
# A name for where a secret is kept or what it is called, or a setting about tokens: secretName, tokenUrl, max_tokens.
REFERENCE_NAME = re.compile(r"(?i)(tokens|tokeni[sz]\w*|page[_-]?token|names?|refs?|path|file|dir|url|uri|endpoint|header|type|kind|mode|ttl"
                            r"|length|count|id|env|var|field|label|prefix|suffix|format|version|enabled|required)$")


def env_secret(name: str, value: str) -> bool:
    """What the rules take for a secret in an environment variable, and DB_PWD or GPG_PASSPHRASE too. PWD alone is the
    directory a shell is in."""
    return _is_secret(re.sub(r"(?i)passphrase|(?<=[a-z0-9_])pwd", "PASSWORD", name), value)


def _credential_like(name: str, value: str) -> bool:
    """Whether an unquoted value is a credential rather than code or a setting: not a reference or a placeholder, not
    lower-case words joined by separators (a resource's name), not one word of letters (a type, a variable) or an
    attribute of something (args.password), and not a number."""
    if NOT_A_LITERAL.match(value) or NOT_A_VALUE.fullmatch(value) or REFERENCE_NAME.search(name):
        return False
    if SLUG_VALUE.match(value) or NAME_OR_URL_VALUE.match(value) or re.fullmatch(r"[\d.,:_-]+|[A-Za-z_]\w*(\.[A-Za-z_]\w*)+", value):
        return False
    return bool(re.search(r"\d|[^\w.]", value))


def _redact_keys(text: str) -> str:
    """Mask private keys line by line, keeping the number of lines. A key with no END line (a diff that shows only its
    first lines) is masked as far as its lines look like one; the code after a mere mention of the header is kept."""
    if not PEM_BEGIN.search(text):
        return text
    lines, i = text.split("\n"), 0
    while i < len(lines):
        begin = PEM_BEGIN.search(lines[i])
        i += 1
        if not begin:
            continue
        head, rest = lines[i - 1][:begin.start()], lines[i - 1][begin.end():]
        if end := PEM_END.search(rest):                                       # a whole key in one string
            lines[i - 1] = head + "[REDACTED private key]" + rest[end.end():]
            i -= 1                                                            # there may be another on the line
            continue
        lines[i - 1] = head + "[REDACTED private key]" + ("" if KEY_TEXT.search(rest) else rest)
        n = i
        while n < len(lines) and PEM_BODY.fullmatch(lines[n]) and not PEM_END.search(lines[n]):
            n += 1
        if n < len(lines) and (end := PEM_END.search(lines[n])):
            lines[i:n + 1] = ["[REDACTED]"] * (n - i) + ["[REDACTED]" + lines[n][end.end():]]
            i = n + 1
            continue
        while i < n and (m := PEM_BODY.fullmatch(lines[i])) and (m.group(1) is None or len(m.group(1)) >= 16):
            lines[i] = "[REDACTED]"
            i += 1
    return "\n".join(lines)


def _masked_value(name: str, written: str) -> str:
    quote = written[0] if written[0] in "\"'" else ""
    value = written.strip(quote) if quote else written
    if NOT_A_LITERAL.match(value) or NOT_A_VALUE.fullmatch(value) or not env_secret(name, value):
        return written
    return f"{quote}[REDACTED]{quote}"


def _redact_entries(text: str) -> str:
    """Mask the value field of an entry whose name field names a secret."""
    lines = NAME_AND_VALUE.sub(lambda m: m.group(1) + _masked_value(m.group(2), m.group(3)), text).split("\n")
    for i, line in enumerate(lines):
        if not (name := NAME_FIELD.search(line)):
            continue
        for n in range(i + 1, len(lines)):
            if not (m := VALUE_LINE.match(lines[n])):
                break
            lines[n] = m.group(1) + _masked_value(name.group(1), m.group(2)) + lines[n][m.end():]
            if not lines[n].startswith("-"):              # a diff that changes the value has the old one first
                break
    return "\n".join(lines)


def _mask_data(lines: list[str]) -> None:
    """Mask the values under data: and stringData: in the lines of one Secret, in place."""
    inside, block = False, None                           # block: the indentation of a key whose value is on the lines below it
    for i, line in enumerate(lines):
        if SECRET_DATA.fullmatch(line):
            inside, block = True, None
            continue
        body = line[1:] if line[:1] in ("+", "-", " ") else line
        if not inside or not body.strip():
            continue
        indent = len(body) - len(body.lstrip())
        if not indent:                                    # the next key of the Secret, or the end of the hunk
            inside = False
        elif block is not None and indent > block:
            lines[i] = line[:len(line) - len(body) + indent] + "[REDACTED]"
        elif m := SECRET_ENTRY.fullmatch(line):
            value = m.group(3).rstrip()
            block = indent if value[0] in "|>" else None
            if block is None and value[0] != "#" and value.strip("\"'") and "[REDACTED" not in value and not NOT_LITERAL.search(value):
                lines[i] = m.group(1) + "[REDACTED]" + m.group(3)[len(value):]


def _redact_secrets(text: str) -> str:
    lines = text.split("\n")
    if not any(SECRET_KIND.fullmatch(line) for line in lines):
        return text
    starts = [i for i, line in enumerate(lines) if DOCUMENT_START.match(line)]
    out = []
    for start, end in zip([0, *starts], [*starts, len(lines)]):
        document = lines[start:end]
        if any(SECRET_KIND.fullmatch(line) for line in document):
            _mask_data(document)
        out += document
    return "\n".join(out)


def _encoded_key(m: re.Match) -> str:
    header = base64.b64decode(m.group()[:48]).split(b"\n")[0]
    return "[REDACTED private key]" + "\n[REDACTED]" * m.group(1).count("\n") if b" PRIVATE" in header else m.group()


def redact(text: str) -> str:
    text = PEM_BASE64.sub(_encoded_key, _redact_keys(text))
    for name, pat in PROVIDER_PATTERNS:
        text = pat.sub(f"[REDACTED {name}]", text)

    def _value(m: re.Match) -> str:
        if NOT_A_VALUE.fullmatch(m.group(3)):
            return m.group(0)
        start, end = m.start(3) - m.start(0), m.end(3) - m.start(0)
        return m.group(0)[:start] + "[REDACTED]" + m.group(0)[end:]

    # These three look far ahead after each "token" or "secret"; a text without the quotes they end in is not searched.
    if "\\\"" in text or "\\'" in text:
        text = ESCAPED_QUOTES.sub(lambda m: m.group(0) if NOT_A_VALUE.fullmatch(m.group(2)) else m.group(1) + "[REDACTED]", text)

    def _prefixed(m: re.Match) -> str:
        name, prefix, value = m.group(1), m.group(3).lower(), m.group(5)
        if "f" in prefix:                        # what is between the fields is written in the code; "secret:{name}" labels a field
            parts = [part for part in FORMAT_FIELD.split(value) if len(part) >= 8 and part[-1] not in ":=/"]
            plain = "{" in "".join(parts) or not any(_credential_like(name, part) for part in parts)
        else:
            plain = bool(NOT_A_VALUE.fullmatch(value) or "r" in prefix and REGEX.search(value))
        plain = plain or name.lower().startswith(("tokeniz", "tokenis"))
        return m.group(0) if plain else "".join(m.groups()[:4]) + "[REDACTED]"
    if PREFIXED_QUOTE.search(text):
        text = PREFIXED.sub(_prefixed, text)

    def _other(m: re.Match) -> str:
        return m.group(1) + m.group(2) + "[REDACTED]" if _credential_like(m.group(1), m.group(3)) and not FORMAT_FIELD.search(m.group(3)) else m.group(0)
    text = OTHER_NAME.sub(_other, text)
    if "`" in text:                              # as above: it looks far ahead
        text = BACKTICKS.sub(_other, text)
    text = SETTER.sub(_other, text)

    def _triple(m: re.Match) -> str:
        plain = NOT_A_LITERAL.match(m.group(4)) or NOT_A_VALUE.fullmatch(m.group(4)) or not _credential_like(m.group(1), m.group(4))
        return m.group(0) if plain else "".join(m.groups()[:3]) + "[REDACTED]"
    if '"""' in text or "'''" in text:
        text = TRIPLE_QUOTED.sub(_triple, text)

    def _whole(m: re.Match) -> str:
        quote, value = m.group(2)[0], m.group(2)[1:-1]
        if not re.search(r"[\s\"']", value) or "{{" in value or NOT_A_LITERAL.match(value) or not (GENERATED_WORD.search(value) or APP_PASSWORD.fullmatch(value)):
            return m.group(0)
        return f"{m.group(1)}{quote}[REDACTED]{quote}"
    text = WHOLE_VALUE.sub(_whole, text)

    def _url(m: re.Match) -> str:
        value = m.group(2)
        return m.group(0) if NOT_A_LITERAL.match(value) or NOT_A_VALUE.fullmatch(value) or FORMAT_FIELD.fullmatch(value) \
            else m.group(1) + "[REDACTED]"

    def _scheme(m: re.Match) -> str:
        value = m.group(2)                       # a token mixes digits or cases; a word after "Basic" in a sentence does not
        mixed = re.search(r"\d", value) or (value != value.lower() and value != value.upper())
        return m.group(1) + "[REDACTED]" if mixed else m.group(0)
    text = AUTH_SCHEME.sub(_scheme, URL_PASSWORD.sub(_url, text))

    def _env(m: re.Match) -> str:
        name, value = m.group(1), m.group(2).rstrip(").,;")          # the punctuation of the sentence or call around it
        if NOT_A_LITERAL.match(value) or NOT_A_VALUE.fullmatch(value) or not env_secret(name, value):
            return m.group(0)
        return f"{name}=[REDACTED]{m.group(2)[len(value):]}"

    def _default(m: re.Match) -> str:
        name, value = m.group(2), m.group(4)
        plain = (NOT_A_LITERAL.match(value) or NOT_A_VALUE.fullmatch(value) or NO_DEFAULT.fullmatch(value)
                 or SLUG_VALUE.match(value) or NAME_OR_URL_VALUE.match(value))
        named = env_secret(name, re.sub(r"[-+.]", "", value)) and not REFERENCE_NAME.search(name) and not ABOUT_A_SECRET.search(name)
        return m.group(1) + "[REDACTED]" if named and not plain else m.group(0)
    text = ENV_OR.sub(_default, ENV_DEFAULT.sub(_default, text))

    def _xml(m: re.Match) -> str:
        name, value = m.group(2), m.group(3)
        return m.group(1) + "[REDACTED]" if _credential_like(name, value) and not FORMAT_FIELD.fullmatch(value) and env_secret(name, value) else m.group(0)
    text = XML_ELEMENT.sub(_xml, XML_ATTRIBUTES.sub(_xml, text))

    def _env_legacy(m: re.Match) -> str:
        value = m.group(4).strip("\"'")
        if NOT_A_LITERAL.match(value) or NOT_A_VALUE.fullmatch(value) or not env_secret(m.group(2), value):
            return m.group(0)
        return m.group(1) + m.group(2) + m.group(3) + "[REDACTED]"

    def _unquoted(m: re.Match) -> str:
        # `--ServerApp.token= --ip=0.0.0.0` sets an empty token: what follows the space is the next option
        next_option = m.group(2)[-1].isspace() and m.group(3).startswith("-")
        # and ${TOKEN:+GPU_TARGET="$TOKEN"} sets another variable when there is a token
        next_option = next_option or re.fullmatch(r"\+\w+=", m.group(3))
        return m.group(1) + m.group(2) + "[REDACTED]" if _credential_like(m.group(1), m.group(3)) and not next_option else m.group(0)

    def _option(m: re.Match) -> str:
        masked = _credential_like(m.group(1), m.group(3)) and not m.group(3).startswith("-")
        return m.group(1) + m.group(2) + "[REDACTED]" if masked else m.group(0)

    def _account(m: re.Match) -> str:
        before, value = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        return m.group(0) if NOT_A_LITERAL.match(value) or NOT_A_VALUE.fullmatch(value) else before + "[REDACTED]"

    def _command(m: re.Match) -> str:
        value = m.group(2)
        plain = NOT_A_LITERAL.match(value) or NOT_A_VALUE.fullmatch(value) or FORMAT_FIELD.fullmatch(value) or PORTS.fullmatch(value)
        return m.group(0) if plain else m.group(1) + "[REDACTED]"

    def _sql(m: re.Match) -> str:
        value = m.group(3)
        plain = NOT_A_LITERAL.match(value) or NOT_A_VALUE.fullmatch(value) or FORMAT_FIELD.fullmatch(value)
        return m.group(0) if plain else m.group(1) + m.group(2) + "[REDACTED]"
    text = SQL_PASSWORD.sub(_sql, COMMAND_PASSWORD.sub(_command, MYSQL_PASSWORD.sub(_command, text)))
    text = OPTION_VALUE.sub(_option, ACCOUNT_PASSWORD.sub(_account, text))
    text = ENV_STYLE.sub(_env, ENV_LEGACY.sub(_env_legacy, _redact_entries(_redact_secrets(text))))
    return UNQUOTED.sub(_unquoted, QUOTED_NAME.sub(_value, GENERIC_TO_MASK.sub(_value, text)))
