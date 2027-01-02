"""Dockerfile rules: base image pinning, root user, remote downloads and baked-in secrets."""
from __future__ import annotations

import bisect
import re

from ..models import Severity
from .base import ignored, line_matches, make, rule

DF = ["dockerfile"]
CIS = "https://docs.docker.com/build/building/best-practices/"


# <<EOF, <<-EOF, <<"EOF"; not the shell's here-string (<<< "x").
HEREDOC = re.compile(r"(?<!<)<<-?([\"']?)([A-Za-z_]\w*)\1")


# Of one instruction, what is read: as much as of a line, since each download in it is followed to the end of the command.
LONGEST = 20_000


def _instructions(lines: list[str]):
    """(first line, last line, joined text) for every instruction, 1-based. One may span several physical lines, with
    backslashes or as a heredoc (RUN <<EOF ... EOF), so a line inside it that starts with FROM or USER is a program's
    own text (Python's `from x import y`), not an instruction."""
    # Windows Dockerfiles make ` the escape character at the top, so a path ending in \ does not continue the line.
    escape = "`" if any(re.match(r"#\s*escape\s*=\s*`", l, re.I) for l in lines[:2]) else "\\"
    ends: dict[str, list[int]] = {}                     # where each line stands, for the one that closes a heredoc
    i = 0
    while i < len(lines):
        if not lines[i].strip() or lines[i].lstrip().startswith("#"):
            i += 1
            continue
        start, parts = i, [lines[i]]
        # Comment and empty lines inside the instruction are dropped by Docker before lines are joined, so one does not
        # end it even without a backslash, and it is not part of the command.
        more = lines[i].rstrip().endswith(escape)
        while more and i + 1 < len(lines):
            i += 1
            if lines[i].strip() and not lines[i].lstrip().startswith("#"):
                parts.append(lines[i])
                more = lines[i].rstrip().endswith(escape)
        text = " ".join(x.rstrip().rstrip(escape).strip() for x in parts)
        if re.match(r"(RUN|COPY|ADD)\b", text, re.I):
            for m in HEREDOC.finditer(text):
                if not ends:
                    for n, line in enumerate(lines):
                        ends.setdefault(line.strip(), []).append(n)
                after = ends.get(m.group(2), [])
                below = bisect.bisect_right(after, i)
                end = after[below] if below < len(after) else None
                if end is None:                  # no such line: a shift ($((1<<N))), not a heredoc
                    continue
                body = [b.strip() for b in lines[i + 1:end]]
                script = " ; ".join(b for b in body if b and not b.startswith("#"))
                # a line that ends in a backslash or a pipe goes on with the next
                text = text.replace(m.group(0), "", 1) + " ; " + re.sub(r"\\ ; |(?<=\|) ; ", " ", script)
                i = end
        yield start + 1, i + 1, text[:LONGEST]
        i += 1


def _run_blocks(lines: list[str]):
    """(first line, last line, joined text) for every RUN instruction, 1-based."""
    return [block for block in _instructions(lines) if re.match(r"RUN\b", block[2], re.I)]


def _over_lines(info, path: str, lines: list[str], pattern: re.Pattern[str], what: re.Pattern[str]):
    """A finding for each instruction over several lines that matches `pattern` only once joined, on the line that holds
    `what` (the package, the option), which is the one to change."""
    for start, end, text in _instructions(lines):
        body = range(start, end + 1)
        if end == start or not pattern.search(text) or any(pattern.search(lines[i - 1]) for i in body):
            continue
        for i in body:
            if what.search(lines[i - 1]) and not lines[i - 1].lstrip().startswith("#"):
                yield make(info, path, i)
                break


@rule("ACR-DOCKER-001", "Base image not pinned (latest or no tag)", Severity.MEDIUM, "container", DF,
      fix="Pin the base image to a version and, ideally, a digest: FROM python:3.12-slim@sha256:...", references=[CIS])
def base_pin(path, text, lines):
    info = base_pin.info
    stages, args = set(), {}
    for start, _end, text in _instructions(lines):
        if not stages:                                   # one above the first FROM is for the FROMs
            args |= _defaults(text, args)
        m = re.match(r"FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", text, re.I)
        if not m:
            continue
        ref, image, alias = m.group(1), _filled(m.group(1), args), m.group(2)
        built = image.lower() in stages                # by a stage above: in FROM golang AS golang the first is the image
        stages.add((alias or "").lower())
        if built or image.lower() == "scratch" or "@sha256:" in image or NO_IMAGE.fullmatch(image):
            continue
        name = image.rsplit("/", 1)[-1]
        if name.endswith(":latest") or ":" not in name and "$" not in image:
            yield make(info, path, start, f"'{ref}' can change between builds." if image == ref else
                       f"'{ref}' is '{image}' unless the build sets it, and that can change between builds.")


# What an argument says when the build has to set it: ARG BASE_IMAGE=undefined.
NO_IMAGE = re.compile(r"undefined|unset|none|null|invalid|required|missing|placeholder|change[_-]?me", re.I)
# $NAME, ${NAME} or ${NAME:-default}.
VARIABLE = re.compile(r"\$(?:\{(\w+)(?::?-([^{}]*))?\}|(\w+))")


def _filled(text: str, args: dict[str, str]) -> str:
    """The text with the defaults of the build arguments in it put in; one without a default stays as it is. Cut at the
    length of a long image name: ARG A=$A$A doubles on every line."""
    return VARIABLE.sub(lambda m: args.get(m.group(1) or m.group(3)) or m.group(2) or args.get(m.group(1) or m.group(3), m.group(0)), text)[:500]


def _defaults(text: str, args: dict[str, str]) -> dict[str, str]:
    """The defaults that an ARG instruction gives its names; none for another instruction."""
    m = re.match(r"ARG\s+(.*)", text, re.I)
    return {name: _filled(value.strip("\"'"), args)
            for name, value in re.findall(r"""(?<!\S)(\w+)=("[^"]*"|'[^']*'|\S*)""", m.group(1))} if m else {}


@rule("ACR-DOCKER-002", "Image runs as root (no USER instruction)", Severity.MEDIUM, "container", DF,
      fix="Create an unprivileged user and switch to it before CMD/ENTRYPOINT: USER 10001.", references=[CIS])
def root_user(path, text, lines):
    info = root_user.info
    # The user that counts is the final stage's: a USER in a build stage does not carry into a later FROM, unless that
    # FROM starts from the build stage itself.
    stages: list[dict] = []
    args: dict[str, str] = {}
    for i, _end, line in _instructions(lines):
        if not stages:
            args |= _defaults(line, args)
        m = re.match(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
        if m:
            stages.append({"line": i, "ref": _filled(m.group(1), args).lower(), "alias": (m.group(2) or "").lower(), "user": None})
        elif re.match(r"^\s*USER\s+", line, re.I):
            if not stages:
                stages.append({"line": 1, "ref": "", "alias": "", "user": None})
            stages[-1]["user"] = (i, line)
    if not stages:
        stages.append({"line": 1, "ref": "", "alias": "", "user": None})
    by_alias = {s["alias"]: s for s in stages if s["alias"]}
    final, seen = stages[-1], set()
    user = final["user"]
    parent = final
    while user is None and parent["ref"] in by_alias and parent["ref"] not in seen:
        seen.add(parent["ref"])
        parent = by_alias[parent["ref"]]
        user = parent["user"]
    # distroless's nonroot tags (static:nonroot, cc-debian12:debug-nonroot, static:nonroot-arm64) are built with USER 65532.
    if user is None:
        if not re.search(r"[:-]nonroot(-(amd64|arm64|arm|ppc64le|s390x|riscv64))?(@|$)", parent["ref"]):
            yield make(info, path, final["line"], "The final stage never switches away from root.")
        return
    i, l = user
    if re.match(r"^\s*USER\s+[\"']?(root|0)[\"']?(:|\s|$)", l, re.I):                 # Docker takes the quotes off
        yield make(info, path, i, "The last USER instruction is root.")


# A downloaded script run without being saved and checked first; shared with the workflow rule ACR-GHA-012:
# - piped into a shell, also through sudo with options (sudo -E bash, sudo -H sh) or env VAR=x, each by its name or
#   its full path (| /bin/bash, | /usr/bin/env bash), and after filters that pass the text on (| sed 's|a|b|' | bash);
# - piped into an interpreter that reads its program from stdin (python3 -, bare perl), but not `| python -m json.tool`
#   or `| python3 -c '...'`, which only read the download as data;
# - a shell given the download as a file or a -c string: bash <(curl ...), sh -c "$(curl ...)";
# - read into the shell that is running: source <(curl ...), . <(curl ...), eval "$(curl ...)".
BIN = r"(?:[\w./-]{0,80}/)?"      # bounded, so a long run of slashes is not scanned again from each download
FILTER = (r"\s*(?:sudo\s+)?" + BIN + r"(?:sed|awk|tr|grep|egrep|head|tail|cut|cat|tee|gunzip|zcat|gzip|base64|envsubst|dos2unix)\b"
          r"(?:[^|&;\n\"']|\"[^\"\n]*\"|'[^'\n]*')*\|")
REMOTE_SCRIPT = re.compile(
    r"\b(curl|wget)\b[^|\n]*\|(?:" + FILTER + r"){0,5}\s*(" + BIN + r"sudo\s+(-[ugCDhpTr]\s+\S+\s+|-\S+\s+)*)?(" + BIN + r"env\s+(\w+=\S*\s+)*)?"
    + BIN + r"((ba|z|da|k)?sh\b|(python[\d.]*|perl|ruby|node)(\s+-(\s|$)|\s*($|[;&|)])))"
    r"|(?<![\w.-])(ba|z|da|k)?sh\s+(-\w+\s+)*<\(\s*(curl|wget)\b"        # not diff install.sh <(curl ...)
    r"|(?<![\w.-])(ba|z|da|k)?sh\s+(-\w+\s+)*-c\s+[\"']?\$\(\s*(curl|wget)\b"
    r"|(?<![\w./-])(source|\.)\s+<\(\s*(curl|wget)\b|\beval\s+[\"']?\$\(\s*(curl|wget)\b")


@rule("ACR-DOCKER-003", "Remote script piped straight into a shell", Severity.HIGH, "container", DF,
      fix="Download to a file, verify its checksum or signature, then run it, or install from a package manager.")
def curl_pipe(path, text, lines):
    info = curl_pipe.info
    found = list(line_matches(info, path, lines, REMOTE_SCRIPT))
    yield from found
    on = {f.line for f in found}
    # The download and the shell on different lines of one RUN (curl ... \ then | bash), or in a heredoc.
    for start, end, cmd in _run_blocks(lines):
        if end > start and not on & set(range(start, end + 1)) and REMOTE_SCRIPT.search(cmd) \
                and not any(ignored(l, info.rule_id) for l in lines[start - 1:end]):
            f = make(info, path, start)
            f.end_line = end
            yield f


@rule("ACR-DOCKER-004", "ADD fetches a remote URL", Severity.LOW, "container", DF,
      fix="Use COPY for local files; for remote files, download with checksum verification in a RUN step.",
      references=[CIS])
def add_url(path, text, lines):
    for start, end, text in _instructions(lines):
        m = re.match(r"(?:ONBUILD\s+)?ADD\s+(?P<flags>(?:--\S+\s+)*)(?P<paths>.*)", text, re.I)
        # ADD --checksum=sha256:... fails the build when the download differs, which is the verification the fix asks for.
        if not m or re.search(r"--checksum=\S", m.group("flags"), re.I) or HEREDOC.search(lines[start - 1]):      # a file written here
            continue
        # Any source, bare or in quotes, also in the JSON form, ADD ["https://...", "/opt/"]. The last path is the target.
        sources = re.findall(r"[^\s\"',\[\]]+", m.group("paths"))[:-1]
        if url := next((s for s in sources if re.match(r"https?://", s, re.I) and not GIT_COMMIT.search(s)), None):
            yield make(add_url.info, path, next((i for i in range(start, end + 1) if url in lines[i - 1]), start))


# ADD https://github.com/org/repo.git#<commit>, or #<commit>:<directory>: git names a commit by the hash of what is in it.
GIT_COMMIT = re.compile(r"\.git#[0-9a-f]{40}(?::|$)")


SECRET_NAME = re.compile(r"PASSWORD|PASSWD|SECRET|TOKEN(?!IZ)|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY", re.I)
# Names that hold where a secret is or what it is called, not the secret: POSTGRES_PASSWORD_FILE=/run/secrets/pg,
# TOKEN_URL, SECRET_NAME, API_KEY_HEADER; or how it is handled: PASSWORD_HASH_ROUNDS, TOKEN_ALGORITHM, SECRETS_MANAGER=aws.
NOT_A_SECRET = re.compile(r"_(FILE|PATH|DIR|URL|URI|ENDPOINT|NAME|HEADER|LENGTH|TTL|EXPIRY|ENABLED|REQUIRED|TYPE|ENV|VAR"
                          r"|ALGORITHM|ROUNDS|MANAGER|PROVIDER|BACKEND|ISSUER|AUDIENCE)$", re.I)
# A switch (ALLOW_EMPTY_PASSWORD=yes) or, for a model's tokens, a count (MAX_TOKENS=4096).
SWITCH = re.compile(r"true|false|yes|no|on|off|[01]", re.I)


def _is_secret(key: str, value: str) -> bool:
    names = {n.upper() for n in SECRET_NAME.findall(key)}
    if not names or NOT_A_SECRET.search(key) or not value or SWITCH.fullmatch(value):
        return False
    return not (names == {"TOKEN"} and value.isdigit())


@rule("ACR-DOCKER-005", "Secret baked into the image via ENV or ARG", Severity.HIGH, "container", DF,
      fix="Use BuildKit secrets (RUN --mount=type=secret) at build time and inject runtime secrets from the platform.",
      references=["https://docs.docker.com/build/building/secrets/"])
def secret_env(path, text, lines):
    info = secret_env.info
    # One ENV often sets many variables, each on a continuation line of its own, and that line is the one to report.
    settings = [(i, m.group(1).upper(), lines[i - 1][m.end():] if i == start else lines[i - 1])
                for start, end, _text in _instructions(lines)
                if (m := re.match(r"^\s*(ENV|ARG)\b", lines[start - 1], re.I)) for i in range(start, end + 1)]
    for i, keyword, body in settings:
        if body.lstrip().startswith("#") or ignored(lines[i - 1], info.rule_id):
            continue
        body = body.split(" #")[0].strip()
        # ENV KEY=value KEY2="a b" ... or the legacy ENV KEY value (one pair, the rest of the line is the value)
        pairs = re.findall(r"""(?<![\w.-])([\w.-]+)=("[^"]*"|'[^']*'|[^\s\\]*)""", body) or \
            ([tuple(body.split(None, 1))] if keyword == "ENV" and len(body.split(None, 1)) == 2 else [])
        for key, value in pairs:
            if _is_secret(key, value.strip("\"'")):
                yield make(info, path, i, f"{key} is stored in the image's configuration.")
                break


# The lists are gone if they are removed (rm -rf, rm -fr, rm -r ... /var/lib/apt/lists), or never in a layer when the
# directory is a BuildKit cache mount (RUN --mount=type=cache,target=/var/lib/apt).
LISTS_CLEANED = re.compile(r"\brm\s+(-\w+\s+)*[^\n&|;]*/var/lib/apt/lists\b"
                           r"|--mount=[^\s]*type=cache[^\s]*(target|dst|destination)=/var/lib/apt\b")


def _lists_left(lines: list[str]) -> set[int]:
    """The lines of the instructions whose apt lists nothing removes. What the final image is made of, the last stage and
    the stages it starts from, has to clean up for itself; a build stage is thrown away, so any cleanup will do there."""
    stages: list[dict] = [{"alias": "", "ref": "", "lines": set(), "cleaned": False}]
    for start, end, text in _instructions(lines):
        if m := re.match(r"FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", text, re.I):
            stages.append({"alias": (m.group(2) or "").lower(), "ref": m.group(1).lower(), "lines": set(), "cleaned": False})
        stages[-1]["lines"].update(range(start, end + 1))
        stages[-1]["cleaned"] |= bool(LISTS_CLEANED.search(text))
    image = [stages[-1]]
    for stage in reversed(stages[:-1]):
        if stage["alias"] and stage["alias"] == image[-1]["ref"]:
            image.append(stage)
    left = set() if any(s["cleaned"] for s in image) else {i for s in image for i in s["lines"]}
    if not any(s["cleaned"] for s in stages):
        left = {i for s in stages for i in s["lines"]}
    return left


SUDO_INSTALL = re.compile(r"\b(apt-get|apt|apk|yum|dnf)\s+(-\S+\s+)*(install|add)\b[^&|;]*\ssudo(\s|$|=)")


@rule("ACR-DOCKER-006", "Package manager cache or sudo left in the image", Severity.LOW, "container", DF,
      fix="Use apt-get install --no-install-recommends ... && rm -rf /var/lib/apt/lists/*, and don't install sudo.")
def apt_hygiene(path, text, lines):
    info = apt_hygiene.info
    left = _lists_left(lines)
    for i, line in enumerate(lines, start=1):
        if line.lstrip().startswith("#"):
            continue
        if re.search(r"\bapt(-get)?\s+(-\S+\s+)*install\b", line) and i in left:
            yield make(info, path, i, "apt lists are never cleaned, which bloats the image and widens the attack surface.")
        elif SUDO_INSTALL.search(line):
            yield make(info, path, i, "sudo inside a container is almost never needed.")
    for f in _over_lines(info, path, lines, SUDO_INSTALL, re.compile(r"^\s*(sudo\b|[^&|;]*\s(install|add)\b[^&|;]*\ssudo\b)")):
        f.detail = "sudo inside a container is almost never needed."
        yield f


@rule("ACR-DOCKER-007", "World-writable permissions set in the image", Severity.MEDIUM, "container", DF,
      fix="Give ownership to the runtime user (COPY --chown / chown) and use 755 for directories and 644 for files.")
def world_writable(path, text, lines):
    # An octal mode whose last digit grants others write (2, 3, 6, 7), unless it sets the sticky bit as /tmp does
    # (1777): there only a file's owner can delete it. Or a symbolic mode giving a (all) or o (others) w.
    mode = r"([0246]?[0-7]{2}[2367]|(\S*,)?[ugoa]*[ao][ugoa]*[+=][rwxXst]*w[rwxXst]*(,\S*)?)"
    pat = re.compile(r"\bchmod\s+(-\w+\s+|--\S+\s+)*" + mode + r"(\s|$)|--chmod=" + mode + r"(\s|$)")
    yield from line_matches(world_writable.info, path, lines, pat)


# Download and install commands told to skip TLS or signature checks; shared with the workflow rule ACR-GHA-021.
# curl's -k is its own only up to the end of its command (&&, ; or |): kubectl apply -k, sort -k 2 and kill -KILL after
# it are not, and neither is -K, which names a config file. An & alone is part of a URL's query string.
# From the last curl before the option: from each of them, a long line would be read to its end again and again.
VERIFICATION_OFF = re.compile(r"\bcurl\b(?:(?!\bcurl\b)(?:[^|&;\n]|&(?!&)))*\s(-(?-i:[a-zA-Z]*k[a-zA-Z]*)|--insecure)\b"
                              r"|\bwget\b(?:(?!\bwget\b)[^|\n])*--no-check-certificate"
                              r"|--trusted-host\b|strict-ssl(\s+|=)false|--allow-untrusted\b|--allow-unauthenticated\b"
                              r"|--nogpgcheck\b|http\.sslVerify(\s+|=)false\b|GIT_SSL_NO_VERIFY|PIP_TRUSTED_HOST", re.I)


@rule("ACR-DOCKER-008", "TLS or package signature checks disabled during the build", Severity.HIGH, "container", DF,
      fix="Keep verification on. Add the private CA to the image (COPY ca.crt + update-ca-certificates) or use a trusted "
          "mirror instead of skipping checks; a man-in-the-middle can otherwise swap what gets installed.")
def build_verification_off(path, text, lines):
    yield from line_matches(build_verification_off.info, path, lines, VERIFICATION_OFF)
    # curl or wget on one line of a RUN and the option on a line of its own.
    yield from _over_lines(build_verification_off.info, path, lines, VERIFICATION_OFF,
                           re.compile(r"(?<!\S)(-[a-zA-Z]*k[a-zA-Z]*|--insecure|--no-check-certificate)\b"))


# Also by a pattern that takes it in: .env*, .ssh/*, certs/*.key.
CREDENTIAL_FILE = (r"(?<=[\s/\"\[,])(\.env(?![\w.-]*(example|sample|template))[\w.-]*|id_rsa|id_ecdsa|id_ed25519"
                   r"|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.aws/?|\.ssh/?|[\w.*-]*\.key|credentials\.json"
                   r"|[\w.*-]*\.tfstate)\*?([\"\s,\]]|$)")


@rule("ACR-DOCKER-009", "Credential file copied into the image", Severity.HIGH, "container", DF,
      fix="Never COPY credential files: anyone who can pull the image can read every layer. Use RUN --mount=type=secret "
          "for build-time credentials and inject runtime secrets from the platform; add the files to .dockerignore.",
      references=["https://docs.docker.com/build/building/secrets/"])
def copied_credentials(path, text, lines):
    # Also the JSON form, COPY [".env", "/app/"]. The last path is where the files go, so another has to follow the
    # one that matches: COPY .env.example .env and COPY known_hosts /root/.ssh/ copy no credential.
    pat = re.compile(r"^\s*(COPY|ADD)\s+(--\S+\s+)*[^\n;]*?" + CREDENTIAL_FILE + r"(?=[\s\",\]]*[^\s\",\]])", re.I)
    yield from line_matches(copied_credentials.info, path, lines, pat)
    yield from _over_lines(copied_credentials.info, path, lines, pat, re.compile(CREDENTIAL_FILE, re.I))


@rule("ACR-DOCKER-010", "SSH server installed or exposed in the image", Severity.MEDIUM, "container", DF,
      fix="Don't run sshd in containers; use docker exec / kubectl exec (or an ephemeral debug container) for access, "
          "so there are no long-lived keys or passwords in the image.",
      references=[CIS])
def ssh_in_image(path, text, lines):
    # From the start of a command to its first manager and the first install after it: every pair of them would be tried.
    install = (r"(?:^|[;&|\n])(?:(?!\b(?:apt-get|apt|apk|yum|dnf|microdnf|zypper)\b)[^\n;&|])*\b(?:apt-get|apt|apk|yum|dnf|microdnf|zypper)\b"
               r"(?:(?!\b(?:install|add)\b)[^\n;&|])*\b(?:install|add)\b[^\n;&|]*\bopenssh-server\b")
    pat = re.compile(install +
                     r"|^\s*EXPOSE\s+([^\n#]*\s)?22(/tcp)?(\s|$)", re.I)
    yield from line_matches(ssh_in_image.info, path, lines, pat)
    yield from _over_lines(ssh_in_image.info, path, lines, re.compile(install), re.compile(r"\bopenssh-server\b"))


@rule("ACR-DOCKER-011", "Stage copies from an external image not pinned (latest or no tag)", Severity.MEDIUM, "container", DF,
      fix="Pin the image a COPY --from takes files from, ideally by digest: COPY --from=ghcr.io/astral-sh/uv:0.13.5@sha256:... "
          "The copied binary runs in your image with none of the base-image checks applied to it.",
      references=[CIS])
def copy_from_pin(path, text, lines):
    info = copy_from_pin.info
    instructions = list(_instructions(lines))
    stages = {m.group(1).lower() for *_, text in instructions if (m := re.match(r"FROM\s+(?:--\S+\s+)*\S+\s+AS\s+(\S+)", text, re.I))}
    for start, end, text in instructions:
        m = re.match(r"(?:ONBUILD\s+)?COPY\s+(?:--(?!from=)\S+\s+)*--from=(?P<ref>\S+)", text, re.I)
        for ref in [m.group("ref").strip("\"'")] if m else _mounted_from(text):
            if ref.lower() in stages or ref.isdigit() or "@sha256:" in ref or "$" in ref:
                continue
            i = next((i for i in range(start, end + 1) if re.search(r"\bfrom=[\"']?" + re.escape(ref), lines[i - 1], re.I)), start)
            name = ref.rsplit("/", 1)[-1]
            if ":" not in name or name.endswith(":latest"):
                yield make(info, path, i, f"'{ref}' can change between builds.")


def _mounted_from(text: str) -> list[str]:
    """What the mounts of a RUN take files from: RUN --mount=from=ghcr.io/astral-sh/uv,source=/uv,target=/bin/uv uv sync."""
    flags = re.match(r"(?:ONBUILD\s+)?RUN((?:\s+--\S+)+)", text, re.I)
    mounts = re.findall(r"--mount=(\S+)", flags.group(1), re.I) if flags else []
    return [option[5:] for mount in mounts for option in mount.strip("\"'").split(",") if option.lower().startswith("from=")]


# pip and npm options whose value is the next word (pip install --help, npm help install).
OPTIONS_WITH_VALUES = {"-r", "--requirement", "-e", "--editable", "-t", "--target", "--platform", "--python-version", "--implementation", "--abi", "--root", "--prefix",
                       "--only-binary", "--no-binary", "--progress-bar", "--cache-dir", "--src", "--log", "--trusted-host",
                       "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--upgrade-strategy", "--python",
                       "--root-user-action", "--report", "--config-settings", "-C", "--global-option", "--timeout",
                       "--retries", "--proxy", "--cert", "--client-cert", "--exists-action", "--use-feature",
                       "--registry", "--cache", "--loglevel", "--omit", "--include",
                       # uv pip install --help
                       "--index-strategy", "--torch-backend", "--index", "--default-index", "--keyring-provider", "--resolution",
                       "--prerelease", "--link-mode", "--exclude-newer", "--python-platform", "-p", "--override", "--overrides",
                       "--build-constraint", "--build-constraints", "-b", "--extra", "--refresh-package"}


# pip's short options written as one word, the last of which takes a value: -Ur requirements.txt is -U -r requirements.txt.
PIP_BUNDLE = re.compile(r"(?<!\S)-([qvUI]{1,4})([rectif])(?=\s)")
NPM_SCOPED = re.compile(r"@[\w.-]+/[\w.-]+(@\S+)?")      # @scope/package, not a path


# The rest of a command, up to a &, | or ; that no quotes hold ("tomli==2.2.1 ; python_version < '3.11'").
ARGUMENTS = r"""(?:(?<=[\s=])"[^"]*"|(?<=[\s=])'[^']*'|[^&|;])*"""
# pip's own options may stand before the command, each with a value or without: pip --no-cache-dir --timeout 60 install.
# Their number is bounded, or a long line of "pip -q pip -q" would be read to its end from each pip. pip3.12 is Python 3.12's.
PIP_INSTALL = r"\bpip(?:3(?:\.\d+)?)?(?:\s+-[^\s&|;]+(?:\s+(?!install\b)[^\s&|;-][^\s&|;]*)?){0,20}\s+install\b"
UNPINNED_INSTALL = re.compile(
    rf"{PIP_INSTALL}(?P<pip>{ARGUMENTS})|\bnpm\s+(install|i|add)\b(?P<npm>{ARGUMENTS})|\bgo\s+install\s+(?P<go>\S+@(latest|main|master))")

# What a template fills in, spaces and all: ${{ MLFLOW_INSTALL }}, {{ version }}. A variable, as "$PKGS" is.
TEMPLATE_FIELD = re.compile(r"\$?\{\{[^{}]*\}\}")


def _words(arguments: str) -> list[str]:
    """The words of a command as the shell splits them, "torch >= 2.0" being one, without redirections (> /dev/null 2>&1)."""
    words, target = [], False
    for word in re.findall(r"""(?:(?<!\S)"[^"]*"|(?<!\S)'[^']*'|\S)+""", arguments):
        redirect = re.match(r"\d*>>?(?!=)(.*)", word)
        if not redirect and not target:
            words.append(word)
        target = bool(redirect) and not redirect.group(1)          # the file is the next word
    return words


@rule("ACR-DOCKER-012", "Package installed into the image at whatever version is latest", Severity.MEDIUM, "container", DF,
      fix="Pin every package the image installs: `pip install pkg==1.2.3` (or `-r` a requirements file with hashes), "
          "`npm install -g pkg@1.2.3`, `go install pkg@v1.2.3`. An image that pins its base and then installs "
          "unpinned tools rebuilds differently every time, and takes a compromised release the day it is published.",
      references=["https://docs.docker.com/build/building/best-practices/#pin-base-image-versions"])
def unpinned_install(path, text, lines):
    info = unpinned_install.info
    for line_no, end, cmd in _run_blocks(lines):
        loose_all = []
        for m in UNPINNED_INSTALL.finditer(TEMPLATE_FIELD.sub("${...}", cmd)):
            if m.group("go"):
                loose_all.append(f"'{m.group('go')}' moves with the branch")
                continue
            args = _words(PIP_BUNDLE.sub(r"-\1 -\2", m.group("pip")) if m.group("pip") else m.group("npm") or "")
            if m.group("npm") is not None and not {"-g", "--global", "--location=global"} & set(args):
                continue                               # without the flag, before or after the package, package.json pins it
            # The word after an option that takes a value is that value, not a package: --only-binary :all:,
            # --target vendor, --platform manylinux2014_x86_64, npm's --prefix.
            values = {i + 1 for i, a in enumerate(args) if a in OPTIONS_WITH_VALUES}
            # a local path (".", "..", ".[claude]", "./pkg") is the image's own code, pinned by the build context
            # and a package or version from a variable ("$PKGS", pnpm@${PNPM_VERSION}) is pinned, or not, where it is set.
            pkgs = [a for i, a in enumerate(args) if i not in values and not a.strip("\"'").startswith(("-", ".", "$"))
                    and a not in ("install",) and ("/" not in a or NPM_SCOPED.fullmatch(a.strip("\"'")))]
            # -r files, -e ., URLs and local paths are pinned elsewhere or deliberate, and a -c file pins the names beside it;
            # a bare name is the problem, also after -r requirements.txt
            if any(re.match(r"-c|--constraint\b", a) for a in args if m.group("pip") is not None) or not pkgs:
                continue
            loose = [p for p in pkgs if not re.search(r"==|@\d|@v\d|@v?\$|@\^|@~|@[0-9a-f]{7,}", p.split(";")[0]) and not p.endswith((".whl", ".tar.gz", ".tgz"))]
            loose_all += [f"'{p}' has a range, not an exact version" if re.search(r"[<>~!]=?", p.split(";")[0]) else f"'{p}' has no version"
                          for p in loose]
        if loose_all and not any(ignored(l, info.rule_id) for l in lines[line_no - 1:end]):
            # One finding per RUN, naming everything loose in it. It spans the instruction, so a package added on a
            # continuation line is reported in a diff that changes only that line.
            f = make(info, path, line_no, "; ".join(loose_all) + ".")
            f.end_line = end if end > line_no else None
            yield f


@rule("ACR-DOCKER-013", "Account password set during the image build", Severity.HIGH, "container", DF,
      fix="Don't give image users a password: run as a non-root USER with no login, and use `docker exec` or an "
          "orchestrator's exec to get in. The password stays in the image's layers or build history for anyone who "
          "pulls it, and every container from the image shares it.",
      references=["https://docs.docker.com/build/building/best-practices/#user"])
def build_password(path, text, lines):
    pat = re.compile(r"\|\s*(sudo\s+)?chpasswd\b|\bchpasswd\b[^\n]*<<<|\|\s*(sudo\s+)?passwd\b|\bpasswd\s+--stdin\b"
                     r"|\b(useradd|usermod|adduser)\b[^\n#;&|]*\s(-p|--password)[\s=]+\S")      # not mkdir -p after &&
    yield from line_matches(build_password.info, path, lines, pat)
    yield from _over_lines(build_password.info, path, lines, pat, re.compile(r"(?<!\S)(-p|--password|--stdin)\b"))
