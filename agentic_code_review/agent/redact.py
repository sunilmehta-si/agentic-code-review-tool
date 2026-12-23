"""Mask credentials before any text leaves the machine for a model provider.

The deterministic rules already report these secrets; the model only needs to know a secret is
there, never its value.
"""
from __future__ import annotations

import re

from ..rules.secrets import GENERIC_TO_MASK, PROVIDER_PATTERNS

PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")
PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")
# A line of a key's body: a diff sign, quotes or an escaped line end around base64, or a header (Proc-Type, DEK-Info).
PEM_BODY = re.compile(r"""[+-]?\s*["']?(?:([A-Za-z0-9+/=]*)|[A-Za-z-]+:.*?)(?:\\n)?["']?[,;+\\]?\s*""")

# GENERIC_TO_MASK reads `password = "..."`; this is the same name as a quoted key, in JSON, a dict or `config["password"] = "..."`.
QUOTED_NAME = re.compile(r"""(?i)(['"][a-z0-9_.-]*(password|passwd|secret|token|api[_-]?key|access[_-]?key)[a-z0-9_.-]*['"]\s*\]?"""
                         r"""\s*[:=]\s*)['"]([^'"\s]{8,})['"]""")
# Values that are plainly not a secret. Stricter than the rules' PLACEHOLDER, which leaves out any value with "test" or
# "sample" somewhere in it: there a miss is a finding not reported, here it is a password sent to the model provider.
NOT_A_VALUE = re.compile(r"(?i)\$\{[^}]*\}|\$\([^)]*\)|\$\w+|\{\{.*\}\}|<[^>]*>|%\(?\w+\)?s?|change-?me|placeholder|your[_-][a-z_-]+|x{4,}|\*{4,}")
KEY_TEXT = re.compile(r"[A-Za-z0-9+/=]{16}")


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


def redact(text: str) -> str:
    text = _redact_keys(text)
    for name, pat in PROVIDER_PATTERNS:
        text = pat.sub(f"[REDACTED {name}]", text)

    def _value(m: re.Match) -> str:
        if NOT_A_VALUE.fullmatch(m.group(3)):
            return m.group(0)
        start, end = m.start(3) - m.start(0), m.end(3) - m.start(0)
        return m.group(0)[:start] + "[REDACTED]" + m.group(0)[end:]
    return QUOTED_NAME.sub(_value, GENERIC_TO_MASK.sub(_value, text))
