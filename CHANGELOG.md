# Changelog

All notable changes to this project. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `ACR-SEC-001` recognises GitLab (`glpat-`), npm (`npm_`) and PyPI (`pypi-`) tokens, which publish packages under
  their owner's name. The formats are the ones gitleaks uses.

### Fixed

- `ACR-DOCKER-002` judges the final stage: a `USER` set in a build stage no longer hides a final stage that runs as
  root, unless the final stage starts `FROM` that build stage. distroless `nonroot` images count as non-root.
- `ACR-K8S-009` checks init containers too, as Pod Security's restricted profile does.
- `ACR-K8S-008` reports the container that lacks the GPU limit, on its own line, rather than the first GPU line in the
  file.
- `ACR-K8S-001` and `ACR-K8S-002` read flow-style YAML (`securityContext: {privileged: true}`).
- Diff parsing: a form feed or Unicode line separator inside a changed line no longer ends it and drops the rest of
  the hunk; `--diff-file` accepts patches from `diff -u`, whose file names are followed by a timestamp.
- Swept over the same 55 repositories on disk as before (`scripts/sweep.py`), these fixes changed six findings each
  way: four `ACR-GHA-005` reports of a secret piped into `base64 -d > ~/.kube/config` or `gpg --import`, a commented-out
  step under `ACR-GHA-003`, and `"$PIP_INDEX"` read as a package under `ACR-DOCKER-012` are gone; five Dockerfiles that
  `apt install` and never remove the lists (`ACR-DOCKER-006`) and `get-pip.py | python3` (`ACR-DOCKER-003`) are new.
- `acr review --root` a subdirectory of the repository (one service of a monorepo) reviews the changes under it, with
  paths relative to it; it found no changed file there before, in every mode but `--all`.
- `ACR-DOCKER-003` and `ACR-GHA-012` also report a download piped into an interpreter that reads its program from
  stdin (`| python3 -`, `| perl`), through `sudo` with options or `env VAR=x`, and `sh -c "$(curl ...)"`; `| python -m
  json.tool` stays quiet. Both read `curl ... \` with `| bash` on the next line, and the Dockerfile rule heredocs.
- Dockerfile `RUN` instructions: heredoc bodies are read, a comment line no longer ends a continued `RUN`, and
  `ACR-DOCKER-012` reports a package added on a continuation line in a diff.
- `ACR-DOCKER-012`: the value of an option (`--only-binary :all:`, `--target vendor`) is not read as a package.
- `ACR-DOCKER-005` reads every variable on an `ENV` line, and leaves names that say where a secret is
  (`POSTGRES_PASSWORD_FILE`, `TOKEN_URL`) and empty values alone.
- `ACR-DOCKER-006` accepts `rm -fr` and `rm -r` of the apt lists and BuildKit cache mounts of `/var/lib/apt`, and reads
  `apt install`.
- `ACR-DOCKER-007` reports every mode that lets others write (`a+rwx`, `666`, `go+w`, `u+x,o+w`), not only `777`;
  sticky directories (`1777`) stay quiet.
- `ACR-DOCKER-009` reads the JSON form, `COPY [".env", "/app/"]`.
- `ACR-GHA-002` treats `workflow_run`'s branch, commit message and title, `default_branch` and `page_name` as untrusted.
- `ACR-GHA-003` no longer reports a digest-pinned `docker://` step or a commented-out step.
- `ACR-GHA-005` no longer reports a secret written to a file or piped into a command (`| base64 -d > kubeconfig`,
  `| docker login --password-stdin`) or `::add-mask::`.
- `acr review --head` without `--base` is refused instead of quietly reviewing the working tree, and `--max-steps` and
  `--ai-max-findings` must be at least 1 (`--ai-max-findings -1` dropped the last finding from the AI request).

#### Review round of 23 December

73 defects, each with a test. Over six repositories (KServe, kaito, AIBrix, llm-d Router, k8sgpt, flytekit) no real
finding was lost in the samples read, and committed credentials in quoted JSON, wildcard RBAC rules and a Redis port on
every interface are new. Findings of the structural Kubernetes rules move from line 1 to the container or rule they are
about, and containers that share a name are no longer merged, so a baseline made before this may list some of them again.

- Changes that were not reviewed at all now are: a source file `.gitattributes` marks as binary (a pull request could
  hide its own changes), a file that replaces a symbolic link, `uv.lock`, `poetry.lock` and `package-lock.json`,
  `api.Dockerfile`, `Containerfile.dev`, `.mjs`, `.cjs`, `.mts` and `.cts`, the first line of a file with a byte order
  mark, and files under git's `mnemonicPrefix`, `noprefix` and external diff settings.
- What the AI reviewer is sent: passwords under a quoted key are masked, credentials are masked before a file is cut, the
  lines of a changed `.env` are left out, and `.git/config` and links to credentials files are refused.
- What it answers: a malformed answer or a dropped connection no longer loses the review, a verdict for an id it was not
  sent is ignored (-1 dismissed the last finding), and its own findings obey `acr:ignore`, `disable` and
  `--min-severity`.
- Fails closed: `acr:ignore` with an unreadable date or an open bracket; a scanner that fails, or prints something other
  than JSON, is reported as failed, not clean; a mistyped `--root`, an empty `--base`, an unknown scanner name and
  `.acr.yml` values of the wrong type are refused. `scanners: []` runs none; it ran all.
- One finding on a line outside the diff made GitHub refuse every inline comment; it is placed on a changed line. SARIF
  paths are escaped as URIs. `baseline --prune` keeps the entries of a scanner that did not run. Findings after a form
  feed or a lone carriage return keep their line.
- Kubernetes: a field of the wrong type no longer stops every structural rule. `ACR-K8S-003` sees `hostPath` as a
  volume's first key and not a kind cluster's `extraMounts`; the Pod Security rules read flow style, quoted keys and
  `True`; `ACR-K8S-005`, `-011` and `-018` leave placeholders and SOPS values alone; `ACR-K8S-017` reports
  `loadBalancerSourceRanges: [0.0.0.0/0]`.
- Dockerfile: `ACR-DOCKER-002` crashed on a `:nonroot` final stage; `FROM` and `USER` are not read inside a `RUN`;
  `ACR-DOCKER-005`, `-006`, `-009`, `-010`, `-012` and `-013` read lists written one item to a line and lose false reports.
- Terraform: a brace in a comment or string hid the rest of the file; `ACR-TF-001` reads every entry of a list, IPv6 and
  GCP port ranges, and does not report deny rules; `ACR-TF-004` and `-009` read each policy statement by itself.
- Compose: `ACR-COMPOSE-002`, `-003` and `-004` read lists, ranges, the long port syntax and variables with defaults, and
  leave images the service builds itself alone.
- GitHub Actions: `ACR-GHA-001`, `-009` and `-019` missed triggers written as a multi-line list, and `ACR-GHA-014` missed
  `printenv | sort | curl`; `ACR-GHA-005`, `-017`, `-020` and `-022` report the right command on the right line.
- Secrets: `ACR-SEC-002` reads quoted keys, type annotations and `:=`, and took seconds on a very long line. A header with
  no key in it and AWS's documentation key are not reported. Findings no longer print a token held in a URL.
- MCP, plugins and skills: settings with comments are read, literal `Authorization` headers and `cmd /c npx` are found,
  `localhost.example.com` is not this machine, and `curl | sudo bash` and hidden Unicode tag characters are found.
- Application and AI code: `ACR-APP-002`, `-003`, `-004` and `-026` and `ACR-AI-004`, `-007` and `-019` lose false reports
  (a `SafeLoader` on a later line, `weights_only=True`, a chat role read as an authorisation check, the word "prompt" in a
  log message). `ACR-DEP-004` and `-005` judge each git package by its own hash and ref.
- Dockerfiles and workflows: a download piped to `/bin/bash` or `/usr/bin/env bash` is reported (`ACR-DOCKER-003`,
  `ACR-GHA-012`). `kubectl apply -k` or `sort -k` after a curl is not curl told to skip TLS checks, while
  `--insecure` on a line of its own and `strict-ssl=false` are reported (`ACR-DOCKER-008`, `ACR-GHA-021`).
- `ACR-DOCKER-009` no longer reports `COPY .env.example .env` or `COPY known_hosts /root/.ssh/`, where the name is
  the destination. `ACR-DOCKER-004` accepts `ADD --checksum=`, which is the fix it asks for.
- Terraform: a comment after the code, or a variable's description that spells a setting out, sets nothing (eleven
  rules reported them). `ACR-TF-001` reads ports written as numbers (`ports = [22]`). `ACR-TF-006` takes
  `?depth=1&ref=v1.2.0` as pinned and ignores a commented-out source or version. `ACR-TF-005` is quiet on an EKS
  endpoint open only to the networks in `public_access_cidrs`.
- Compose: `privileged: True` and `privileged: "true"` are read (`ACR-COMPOSE-001`), and so are volumes written as a
  list on one line (`ACR-COMPOSE-002`).
- Kubernetes: a Secret's or ConfigMap's password with a `<` in it is a committed value, not a placeholder, and
  `redis://:password@host` is a credential (`ACR-K8S-011`, `ACR-K8S-018`).
- Dependencies: `ACR-DEP-005` reads `requirements/dev.txt`. For `ACR-DEP-002` the host is what follows
  `user:password@`: `http://localhost:80@pypi.example` passed as local.
- Application code: `ACR-APP-001` reads SQL strings with a quote or percent sign in them and calls over several
  lines. `ACR-APP-002` finds `shell=True` on a later line of the call and `subprocess` under an alias. `ACR-APP-007`
  accepts `hashlib.md5(data, usedforsecurity=False)`.
- AI code: `ACR-AI-001` reads triple-quoted prompts and messages with one key per line. `ACR-AI-008` wants a
  credential put into or stated in the prompt; one that only mentions passwords was reported at high.
  `langchain_openai`, `autogen_agentchat`, `from google import genai` and `google.generativeai` count as AI imports.
- Workflows: for an `actions/setup-go` pinned to a commit, `ACR-GHA-020` read the sha's leading digits as the
  version. `ACR-GHA-014` reads a curl continued over several lines.
- `--fail-on never`: the Markdown report and the PR review said "Changes requested" while the exit code, JSON and
  JUnit said passed.
- Before the AI review, the password in `scheme://user:password@host`, the token after `Authorization: Bearer` and
  unquoted secrets (`ENV DB_PASSWORD=...`, `password: value`) are masked; they reached the model.
- `scripts/check_secrets.py` reads file names outside ASCII and with spaces, and scans the text diff when git has
  `diff.external` or a `-diff` attribute set.
- README: the demo reports 146 findings across 26 files, not 88 across 17; a test holds the totals now.

#### Review round of 27 December

94 defects, each with a test. Two change what an existing setup does and come first.

- **The action's `fail-on` input is empty by default.** The gate then follows `fail_on` in `.acr.yml`, and `high`
  when that says nothing. A pull request can edit `.acr.yml`, so set the input in the workflow where the author is
  not trusted.
- **Refused:** `ACR_SCANNER_WORKERS=0`, and a mistyped or empty `ACR_SCANNER_TIMEOUT`, which ended in a traceback.
  The sweep refuses a folder that is missing or shares another's name.
- The action ran a `pip.py` or `json.py` from the pull request, beside the API keys. It no longer does, and it keeps
  acr's exit code when a run stops before its reports. A file named like an option (`--config=x.py`) is passed to
  scanners as a file.
- The AI reviewer is not sent the diff of files left out of the review, and what its `read_file` returns is bounded.
  `ACR_AI=none` runs none. An OpenAI-compatible model is told the schema of its answer, and JSON with words around
  it is read.
- A connection dropped while GitHub or the model answers is retried, except when it was a review being posted, which
  could have posted it twice.
- Reports: a control character no longer breaks the JUnit file, a `|` in a file name the summary's table, or the
  same line twice GitLab's Code Quality list. A finding from the AI reviewer has its own SARIF title. Files with a
  Unicode line separator in their name are reviewed. `disable` and `severity` take rule ids in any case.
- Large files: a 1 MB file of calls that never close is read in seconds; 40 KB took four. The secret scan took 13
  s for a line of 30,000 letters.
- What is reviewed: `dockerfile` and `makefile` in lower case, `requirements/*.in` and `dev-requirements.txt`, a
  `skills/` folder at the root, and a chart's template without `{{ }}`, which also gets the manifest rules.
- Workflows: `ACR-GHA-001` sees the pull request's code behind a condition or `format()`; `ACR-GHA-002` and `-015`
  go by what an expression prints, so `toJSON(title)` is reported and `title == 'x'` is not. A script is read to its
  last line. `ACR-GHA-004`, `-007`, `-008`, `-009` and `-016` read one-line, quoted and multi-line forms.
  `ACR-GHA-014` leaves `localhost` and `x:TOKEN@github.com` alone.
- Dockerfiles: `ACR-DOCKER-006` wants the cleanup in the final image, not in a build stage or a comment.
  `ACR-DOCKER-012` reads `npm install pnpm -g` and `"torch >= 2.0"`, `ACR-DOCKER-013` a password on a continuation
  line. `ACR-DOCKER-002` knows `nonroot-arm64`, and `ACR-DOCKER-005` leaves `TOKEN_ALGORITHM` and the like.
- Dependencies: `ACR-DEP-002` and `-003` read options after another one on the line, `ACR-DEP-007` a container's
  `env`. `ACR-DEP-006` asks for no cooldown when only security updates are on.
- Secrets: `ghp_xxxxxxxx` in an example is not a leaked token, and a Google key that ends in a hyphen is one.
  `scripts/check_secrets.py` reads lines that begin with `++`, files that are not UTF-8 to their end, and a real
  value after a placeholder; it names the right file.
- Kubernetes: the objects in a `kind: List` and a `ReplicationController` are read. `ACR-K8S-005` reads images in
  flow style and below `image: >-`. A memory limit on the pod covers its containers, and a Windows pod is not asked
  to drop Linux capabilities. `ACR-K8S-018` judges each URL by itself and leaves paths and endpoints alone.
- Terraform: `ACR-TF-001` reads `dynamic "ingress"` blocks and rules written as a list of objects, and not
  `egress_cidr_blocks`. `ACR-TF-003` knows Google's and CloudFront's names for old TLS versions. `?ref=main` pins
  nothing (`ACR-TF-006`). A GKE cluster is not a database (`ACR-TF-007`), and an AKS API server open to listed
  ranges is quiet (`ACR-TF-005`).
- Application code: a call is read whole, past nested calls and brackets in strings (`ACR-APP-006`, `-008`, `-015`,
  `-025`), and one shown in a docstring is not a call. `ACR-APP-004` finds `pickle` under another name,
  `yaml.load_all` and `shelve.open`; `ACR-APP-005` `verify_ssl=False`; `ACR-APP-010` a token joined over several
  lines; `ACR-APP-001` SQL inside `text()`; `ACR-APP-018` a class-based view.
- Quiet now: `skip_verify=False` (`ACR-APP-005`), a count of tokens (`-010`), a dict named `requests` (`-021`),
  pandas' `str.extractall` (`-022`) and `os.umask(0o177)` (`-025`).
- AI code and MCP: `ACR-AI-012` reads `TRUST_REMOTE_CODE` in a pod's `env`, `ACR-AI-013` `share=True` on a later
  line. `ACR-MCP-002` finds a credential among a server's arguments, `ACR-MCP-003` counts `~/`, `/home/` and `/root`
  as broad, and `ACR-SKILL-004` reads `allowed-tools` written with spaces.

#### Review round of 28 December

- **A baseline counts the copies of a line.** Lines with the same text in one file share a fingerprint, so once one
  `privileged: true` was accepted, every later copy in that file was hidden. Entries now have a `count`, and one copy
  more is a new finding. A baseline written before covers every copy until `acr baseline` is run again.
- `acr baseline --check` and `--prune` refuse a file that is not a baseline with exit 2; `--check` passed on one cut
  short by a merge. A review names such a file, and skips one bad entry instead of dropping all the others.
- `Dockerfile-dev`, `Dockerfile_custom` and `Containerfile-gpu` are reviewed as Dockerfiles.
- `pip --no-cache-dir install` is read like `pip install` (`ACR-DOCKER-012`, `ACR-GHA-016`), and a template's
  `${{ NAME }}` is a variable, not a package. `ACR-APP-021` counts the timeout `urlopen` takes as its third argument.
- Masking before text goes to a model, and `ACR-SEC-002`: a long run of `token.token.` took seconds.
- `scripts/check_secrets.py` finds a credential under a name in quotes (`"password": "..."`).

#### Review round of 30 December

39 defects, each with a test. Over 56 repositories on disk the sweep reports 8,639 findings before and 8,628 after; every
finding that came or went was read.

- **`acr review --base A --head B` reads the files of commit B.** It read what was on disk, so a review of a branch that
  is not checked out passed without its new files being opened. Scanners and the AI reviewer's tools still read the disk,
  and a note says so when the two differ.
- **What the AI reviewer is sent:** a private key in base64 (a kubeconfig's `client-key-data`, a Secret's `tls.key`) is
  masked, as is a token that follows a written `\n`, `%3D` or an underscore, which `ACR-SEC-001` and
  `scripts/check_secrets.py` missed as well. `kubeconfig` files are refused.
- **The action removes files named like its reports before it runs.** A pull request could bring its own.
- **`--diff-file` refuses a patch it cannot review** with exit 2: one in UTF-16, an error page, or paths that are not
  under `--root`. Each passed as a change without findings.
- Symbolic links are not followed, so a link cannot bring a file from outside the repository into the review.
- A terminal or pipe that is not UTF-8, a Latin-1 byte in the diff and a file name outside UTF-8 no longer lose the
  review. An empty `ACR_EFFORT` or `ACR_SEMGREP_CONFIG` means the default.
- OpenAI's reasoning models are asked again with `max_completion_tokens` and without a temperature when they refuse the
  first request.
- A second copy of a commented line gets its own pull request comment. A finding that stands for several names every
  rule, not the first of each tool.
- The GitLab template follows `fail_on` and `min_severity` in `.acr.yml`. The examples install v0.12.0, not v0.5.0, and
  a test ties them to the version; Bitbucket's fetches the target branch, Azure's strips `refs/heads/`.
- Newly reported: `timeout=None` (`ACR-APP-021`), `SECRET_KEY = "..."` with a real value (`ACR-SEC-002`), a module at
  `>= 20.0` (`ACR-TF-006`), a requirement that is an `http://` URL and a `Pipfile.lock` with an http index or
  `verify_ssl: false` (`ACR-DEP-002`), `FROM golang AS golang` (`ACR-DOCKER-001`), `COPY .env*` (`ACR-DOCKER-009`), a
  loose package after `-r requirements.txt` (`ACR-DOCKER-012`), `{"trust_remote_code": True}` (`ACR-AI-004`),
  `--trust_remote_code` and Compose files (`ACR-AI-012`), and `$HOME/.ssh` for `~/.ssh` (`ACR-SKILL-002`, `ACR-AI-017`).
- Quiet now: PromQL in `.query(...)` (`ACR-APP-001`), a response stored as a SQL parameter (`ACR-AI-002`), an option
  named in a docstring or message (`ACR-AI-003`, `-004`), an empty Jupyter password with the token on (`ACR-AI-019`),
  MCP servers in a local directory (`ACR-MCP-001`), `Bearer $TOKEN` and `op://` (`ACR-MCP-002`), "never push without
  asking" (`ACR-SKILL-003`), `Read(**)`, which is the project (`ACR-AI-015`), a plugin at an exact npm version
  (`ACR-AI-016`), a Slack prefix before `your-bot-token` (`ACR-SEC-001`) and the values of uv's options (`ACR-DOCKER-012`).

#### Review round of 31 December

49 defects, each with a test. Over the same 56 repositories the sweep reports 8,628 findings before and 8,594 after.
One new report is wrong and known: `ACR-AI-005` reads a code sample that MLflow's UI keeps in a template string.

Behaviour that changes:

- **checkov is not run when `.checkov.yaml` brings external checks.** They are Python code, which checkov imports, so a
  pull request could run its own code in the review. The scanner is listed as failed, with the reason.
- **With `--root services/api`, paths in SARIF, GitLab reports and comments start at the repository's root.** GitHub put
  them on no file, or on another one of the same name.
- **`--diff-file` refuses the diff of a merge, and context and plain diffs,** with exit 2. Each passed without findings.
- The action follows `ai:` in `.acr.yml` when its own `ai` input is not set, and `ai: none` turns the reviewer off. It
  warns on a push, where it reviews nothing.
- Run `acr baseline` once more to accept a finding that was merged into a scanner's; it came back in every review.

Also:

- **What the AI reviewer is sent:** masked now are a password in a `value:` beside its `name:`, in a notebook or JSON
  inside a string, after `--password`, in `chpasswd` and `useradd -p`, every value of a Kubernetes Secret, and a
  credential that a scanner quotes in its message.
- trivy's findings are read when `trivy.yaml` sets an `output:`, and checkov's name the file by its path in the
  repository. `--staged` says when a scanner reads edits that are not staged. A copied file is reviewed whatever
  `diff.renames` is set to.
- Newly reported: `curl | sed | bash`, `source <(curl ...)`, `eval "$(curl ...)"` and a `|` at the end of a line
  (`ACR-DOCKER-003`, `ACR-GHA-012`), `pip3.12 install` (`ACR-DOCKER-012`, `ACR-GHA-016`), commands over several lines of
  a heredoc, SQL and shell commands in JavaScript templates over several lines and in Go after any context
  (`ACR-APP-001`, `-002`), `verify_mode = ssl.CERT_NONE` (`ACR-APP-005`), `origin: '*'` with credentials
  (`ACR-APP-009`), a request's file name joined to a directory (`ACR-APP-013`), Gemini in JavaScript and streamed or
  parsed calls (`ACR-AI-005`), `gh pr checkout` (`ACR-GHA-001`), `toJSON(github.event)` and fields named in brackets
  (`ACR-GHA-002`, `-005`), `uv tool run`, `pnpm dlx` and podman (`ACR-MCP-001`), a home directory written out
  (`ACR-MCP-003`), a cooldown for some packages only (`ACR-DEP-006`), quoted booleans in Terraform, `ClusterRoleList`,
  `from: []` (`ACR-K8S-019`), `/var/run` mounts and one-line long forms in Compose.
- Quiet now: code shown in a `/* ... */` comment, a data frame's `query` and a command line (`ACR-APP-001`), SQL split
  over literals and `IN ({placeholders})` (`ACR-APP-001`), `max_steps=-1` of a training run (`ACR-AI-009`), a limit in
  settings passed by name (`ACR-AI-005`), a model loaded from a directory (`ACR-AI-004`), `diff install.sh <(curl ...)`
  (`ACR-DOCKER-003`) and a Secret whose value is only `$(DB_PASSWORD)` (`ACR-K8S-011`, `-018`).

#### Review round of 1 January

A pull request that made the review hang:

- Files are read whatever is in them, up to 1 MB, and several rules had patterns or loops whose time grew with the square or
  the cube of the input: one 9 KB line took `ACR-SKILL-002` 24 seconds, a 430 KB lock file `ACR-DEP-004` 20. They are
  linear now, as is telling what kind of file it is, which took 19 seconds on 100,000 empty lines.
  Also repaired: `ACR-DOCKER-010`, `ACR-GHA-015`, `ACR-AI-009`, `ACR-APP-021`, `ACR-COMPOSE-003` and `004`, the
  Terraform rules 001, 004 and 009, and Dockerfile heredocs that never end.

Masking, before a file or a diff goes to the model:

- Passwords in XML elements and attributes, after `mysql -p`, `curl -u`, `docker login -p`, `sshpass -p` and `redis-cli
  -a`, in `b""`, `r""`, `f""` and triple-quoted strings, and as the default of `os.getenv("PW", "...")` and its kin.
- Quoted passwords with a space or the other kind of quote in them, a value that ends where its string does
  (`"X-Api-Key: VALUE"`), and `Authorization: token VALUE`.
- `prod.env`, `.envrc`, `*.tfvars.json`, `.pgpass`, `.my.cnf`, `.htpasswd`, `.dockercfg` and `id_dsa` are never read.

Reviews and reports:

- An accepted finding in the baseline no longer hides a new, less severe one on its line.
- On `pull_request_target`, where the checkout is the base branch, the action warns that nothing was reviewed and posts
  no review.
- An empty `--diff-file` is refused with exit 2. `acr review` works in a repository that has no commit yet.
- A scanner that failed is named on stderr also with `--format github` and `gitlab`, and by `acr baseline`.
- With `--all` the Markdown and JUnit reports no longer speak of changed lines. An AI finding whose line is written as
  text is kept.

Rules that find more:

- `ACR-DOCKER-001` reads the defaults of `ARG`, `ACR-COMPOSE-003` those of `${TAG:-latest}`; `ACR-DOCKER-004` and `011`
  read the JSON, quoted, continued and `ONBUILD` forms; `ACR-K8S-004` and `ACR-COMPOSE-005` lists behind a YAML anchor.
- `ACR-APP-007` reads `hashlib.new("md5")` and names imported from hashlib; `ACR-AI-003` and `007` calls over several
  lines; `ACR-AI-011` `Bash(curl*)` and `/usr/bin/curl`; `ACR-GHA-008` `inherit` in quotes.

Rules that report less:

- `ACR-AI-005` leaves sample code in a JavaScript string alone, `ACR-AI-006` an error message that names the flag, and
  tests.

#### Review round of 2 January

Behaviour to know about before updating:

- `acr review --all --base REF` is refused with exit 2. It reviewed every file and ignored the range.
- `acr baseline --check` and `--prune` exit 2 when the baseline that was named is not there. `--check` passed, and `--prune`
  wrote an empty file.
- The pre-commit hook passes `--ai none` and follows `fail_on` of `.acr.yml`, else `high`. With `ai:` set in that file every
  commit called the model, although the README says that the hook is fast and offline.

Masking, before a file or a diff goes to the model:

- Quoted values of `private_key`, `passphrase` and `pwd`, and passwords between backticks.
- The password of an account in SQL (`IDENTIFIED BY '...'`, `WITH PASSWORD '...'`), `requirepass` and `masterauth` of Redis,
  and a password handed to a setter (`set_password("...")`, `WithAPIKey("...")`).

Reviews and reports:

- An error that a model endpoint sends with status 200 is the reason given, and a tool call whose arguments are an object
  is run.
- The AI reviewer's search works under git's `grep.fullName` with `--root` in a subdirectory, and a new file with a page
  break in it keeps its line numbers.
- `--pr` of another pull request no longer sends the head commit of the event's own.
- `await import("openai")` marks a file as AI code.

Speed, on input made to be slow: `ACR-APP-005` and `010` took 21 and 35 seconds, `ACR-GHA-002` up to 64, `ACR-K8S-005` 18,
`ACR-DOCKER-008`, `ACR-GHA-021` and the Terraform rules 005, 007, 011 and 013 a few each. All are under 3 now.

Rules that find more:

- `ACR-APP-001` Prisma's two `RawUnsafe` calls; `002` `promisify(exec)`, `getoutput`, `create_subprocess_shell` and Go's
  `bash -lc`; `005` aiohttp's `ssl=False` and Node's switch in an object or an env; `007` `createHash("MD5")`.
- `ACR-APP-006`, `015` and `018` settings made on a Flask application; `009` a named list of origins, the two headers in
  JavaScript and Python, and Flask-CORS's default with credentials.
- `ACR-APP-012`, `013` and `016` `self.request.GET` and `req.query["x"]`; `013` also `fs.promises`, calls that write, and
  Go's `r.URL.Path`; `014` `cfg.MinVersion = tls.VersionTLS10`.
- `ACR-AI-001` and `008` the `developer` role and `system_instruction`; `001` also `systemPrompt`, LangChain's
  `("system", ...)`, and values added with `+` or `.format`; `ACR-AI-009` endless loops in JavaScript agents.
- `ACR-DOCKER-002` `USER "root"`; `011` images mounted into a `RUN`; `ACR-K8S-019` a peer that leaves nobody out.

Rules that no longer report correct code:

- `ACR-APP-001` PromQL's `offset`, InfluxDB's Flux and a Go web framework's `c.Query`; `004` a loader made from
  `SafeLoader`; `009` and `018` tests. `*.test.ts`, `*.spec.ts` and `__tests__` are known as tests.
- `ACR-DOCKER-002` a base image named by an `ARG`; `004` a git repository at a commit; `012` `pip install -Ur FILE`.

Over 56 repositories the findings went from 9,326 to 9,316: 6 new, all read, and 16 gone, 9 of those in tests and 6 about
loaders that are safe.

## [0.12.0] - 2026-12-15

23 new rules and five widened ones, 128 to 151. The Kubernetes rules now cover every control of the Pod Security
baseline profile. Each rule was swept over the 53 repositories checked out on the author's machine (KServe, KAI,
Argo CD, MLflow, flytekit, llm-d, Kthena, odh, Datadog integrations and others) before it shipped; the counts below
are from that sweep.

### Added

- Kubernetes, Pod Security baseline:
  - `ACR-K8S-022` sysctls outside the safe set.
  - `ACR-K8S-023` SELinux type, user or role overrides.
  - `ACR-K8S-024` Windows HostProcess containers.
  - `ACR-K8S-025` probe and lifecycle-hook hosts.

  The README maps each of the twelve baseline controls to its rule, and a test checks the table.
- Kubernetes, more:
  - `ACR-K8S-026` bindings to `system:anonymous`, `system:unauthenticated` or `system:authenticated` (2 real hits in
    llm-d-benchmark: a `pods/exec` Role for every authenticated user).
  - `ACR-K8S-027` Service `externalIPs` (CVE-2020-8554).
  - `ACR-K8S-028` non-expiring service account token Secrets.
  - `ACR-K8S-029` anonymous or `AlwaysAllow` kubelet and API server settings.
- Compose: `ACR-COMPOSE-005` dangerous `cap_add`, `ACR-COMPOSE-006` seccomp, AppArmor, SELinux or `/proc` masks
  turned off in `security_opt`.
- GitHub Actions:
  - `ACR-GHA-019` a privileged workflow that trusts a bot by `github.actor`.
  - `ACR-GHA-020` a release workflow that restores a shared cache (29 hits in 11 repositories).
  - `ACR-GHA-021` TLS or signature checks off in a step.
  - `ACR-GHA-022` a `workflow_run` job that unpacks the triggering run's artifact over its checkout.
- Containers and code:
  - `ACR-DOCKER-013` passwords set during the build.
  - `ACR-APP-027` DES, 3DES, RC4, Blowfish or ECB in Python, JavaScript and Go.
- Infrastructure: `ACR-TF-015` `aws_iam_access_key`, `ACR-TF-016` a VM on the Compute Engine default account with the
  cloud-platform scope.
- AI infrastructure:
  - `ACR-AI-018` `OLLAMA_ORIGINS=*`.
  - `ACR-AI-019` Jupyter with an empty token or password (1 real hit, flytekit's flyteinteractive plugin).
  - `ACR-AI-020` `RAY_AUTH_MODE=disabled`.
- Dependencies:
  - `ACR-DEP-007` uv's `unsafe-best-match` and `unsafe-first-match` index strategies (9 hits: KServe, openpipe-art,
    xinference).
  - `ACR-DEP-008` Dependabot's `insecure-external-code-execution: allow`.
- A `python-project` file kind for `pyproject.toml` and `uv.toml`.
- The demo app has an example of each new rule, and `test_examples` requires them.

### Changed

- `ACR-K8S-004` reports every capability outside the baseline set, not six by name. Medium for most, low for the
  RDMA pair `IPC_LOCK` and `SYS_RAWIO` (274 lines in KServe and llm-d-benchmark), high for the escape set as before.
- `ACR-GHA-001` counts a checkout of `merge_commit_sha` or of the fork's repository as PR code.
- `ACR-GHA-002` reads the `script:` of `actions/github-script` steps too.
- `ACR-MCP-003` reports a containerised server given the Docker socket or the host's PID, network or IPC namespace.
- `ACR-DOCKER-008` (and the new GHA-021) match `git -c http.sslVerify=false`.

### Fixed

- A job named `run`, or `defaults: run:`, made the workflow rules treat the job body as a script: MLflow's
  `COMMENT_BODY: ${{ github.event.comment.body }}` env value was reported by ACR-GHA-002.
- The README status table said 109 rules and the Action's live run was pending; both now come from the code or are
  true, and a test holds the counts.

## [0.11.3] - 2026-12-04

A patch release: one false positive in ACR-SEC-002 fixed.

### Fixed

- ACR-SEC-002 took a field of a secret's reference, reached by a dot, for the secret: a Go test that set
  `Spec.SecretStoreRef.Name` to a store's name was reported as a hardcoded password. Names that end in a
  reference's field (`.Name`, `.Kind`, `.Ref`) are skipped after a dot as they were after `_` or a letter; a
  credential-shaped value under a dotted name is still reported. Found by kube-diagnose's review.

## [0.11.2] - 2026-12-03

A patch release for the container image, which the action runs: it is built on Python 3.15.1 instead of 3.12, pinned
by digest.

### Changed

- The container image is built on `python:3.15-slim` (3.15.1, built 2026-10-21, 19 days old) instead of 3.12. The
  pinned digest is the 3.15.1 build; the 3.15.2 build of 2026-11-05 is adoptable from 2026-11-19.

## [0.11.1] - 2026-11-04

### Fixed

- `ACR-APP-003` no longer reports a Python `eval` or `exec` the file imports, defines or assigns itself (such as
  `from inspect_ai import eval`), or one shown inside a string, a docstring or an f-string. On Inspect AI that took the
  rule from 1,124 findings to 8; seven call the builtin and one is a JavaScript template string.

## [0.11.0] - 2026-11-03

A new supply-chain rule and a false-positive pass over seven more Go and Kubernetes projects (KubeRay, Kueue, Kubeflow
Trainer, Volcano, KAI Scheduler, llm-d, production-stack): 1,984 findings before, 1,942 after: 35 CRD schema
fields read as pod volumes, five on minified or vendored code, and two the authors had already reviewed with a
`//nolint:gosec` comment. Nothing new appeared. What the sweep left is mostly deployment hygiene those projects have
not adopted (unpinned actions, `secrets: inherit`, containers that run as root), which is what the rules are for.

### Added
- ACR-DEP-006 (low): a Dependabot update whose shortest wait after a release is under seven days, whether it has no
  `cooldown`, a short `default-days`, or a short `semver-*-days`. Without `default-days` Dependabot waits three days,
  and the default stops mattering once all three semver levels are set; both are read. A release that is compromised
  is usually found and withdrawn within days. Security updates ignore the cooldown. `.github/dependabot.yml` is a
  file kind of its own (`dependabot`). The rule flags every update in Kueue (5), KAI Scheduler (6) and Trainer (17).
- `acr review --all` reviews a directory that is not a git repository, such as an unpacked release: it walks the tree,
  leaves out `.git`, `node_modules`, `__pycache__` and virtual environments, and never follows a symbolic link. The
  other modes now say `is not a git repository; use --all` instead of showing a git command line.

### Changed
- `//nolint:gosec`, `// #nosec` and `# nosec` count as a reviewed decision for the rules those tools also check (eleven
  and fourteen application rules); a bare `//nolint` or another linter does not.
- `third_party/` is left out by default beside `vendor/` and `node_modules/`, and a file with a line over 20,000
  characters (a minified bundle) is reported as skipped. KubeRay's swagger-ui bundles produced four findings.
- Kubernetes rules skip CustomResourceDefinition documents, decided per document so a bundle that holds CRDs next to
  workloads keeps its findings on the workloads. A CRD's schema names `hostPath` without being a pod: 35 findings.

## [0.10.0] - 2026-11-02

Go parity, second round: the weak-hash, deprecated-TLS, JWT, CORS and cookie rules now read Go, each swept over nine Go
repositories before shipping and each leaving alone what those repositories showed to be legitimate (a `tls.Config`
without `MinVersion` on Go 1.22+, a token parsed to inspect its own claims).

### Fixed
- ACR-DOCKER-012 no longer reports `pip install ".[extra]"`: a local path with an extra, quoted or not, is the image's
  own code, pinned by the build context.

### Changed
- ACR-APP-007 (weak hash) and ACR-APP-014 (deprecated TLS version) cover Go: `md5`/`sha1` `New` and `Sum`, and a
  `MinVersion` of SSL 3.0, TLS 1.0 or 1.1. A `tls.Config` without `MinVersion` is not reported: Go has defaulted to
  TLS 1.2 since 1.22. Go tests are skipped; they hash fixtures and pin old versions to test their rejection. Swept
  over Argo CD, KServe, KAI, etcd-operator, llm-d and Tesla's two repositories: four and one findings.
- ACR-APP-008 (JWT accepted unverified) and ACR-APP-009 (CORS wildcard with credentials) cover Go: golang-jwt's
  `UnsafeAllowNoneSignatureType` and `SigningMethodNone` outside tests; rs/cors `AllowedOrigins: {"*"}` or
  gin-contrib `AllowAllOrigins: true` beside `AllowCredentials: true`, and the two headers written by hand.
  `ParseUnverified` is deliberately not reported: a sweep found Argo CD using it seventeen times to read a verified
  token's own claims, which is inspection, not acceptance.
- ACR-APP-015 (session cookie without Secure or HttpOnly) covers Go: an `http.Cookie` literal named like a session,
  auth, token, sid or jwt cookie that does not set both flags to true (Go's zero values are false). Tests are skipped.

## [0.9.0] - 2026-11-02

Measured with `scripts/sweep.py` over Argo CD, Kubeflow Pipelines, KServe, MLflow and flytekit, the built-in rules'
findings went from 4,654 to 2,315 since 0.8.1; every removed finding was a test input, a fixture, the name of a secret,
or a pull request's own base branch. What a rule still reports in those repositories is what it is for.

### Added
- `scripts/sweep.py` runs the built-in rules over whole repositories and prints findings per rule and repository, a
  sample of the lines behind each rule, and with `--before` how the counts moved since the last sweep. CONTRIBUTING
  asks for a sweep before a rule ships.

### Changed
- ACR-K8S-005, 007, 009 and 021 (image tags, limits, non-root, restricted-profile gaps) skip manifests under
  `testdata/` and `fixtures/`: inputs a project's tests read, never applied to a cluster. Argo CD alone carried
  600 such findings. Manifests under `examples/`, `test/e2e/` and the like are still read. ACR-K8S-010 and 020 (RBAC
  wildcards and escalation paths) skip the same directories: a ClusterRole fixture is never bound.
- ACR-AI-004, 005 and 010 (unpinned model loads, LLM calls without a token limit, agents run unsandboxed) skip test
  modules, which load small public models, call mocked clients and assert that the dangerous flag is absent.
  MLflow's findings for the three went from 186 to 61.
- ACR-GHA-002 (untrusted event data in a run step) no longer reports `github.event.pull_request.base.ref` or
  `base.sha`: the base branch is one of the repository's own, chosen from a list. The head ref is still reported.

## [0.8.1] - 2026-10-31

A false-positive release. The built-in rules were swept over fifteen repositories (Argo CD, Kubeflow Pipelines,
KServe, MLflow, flytekit, KAI Scheduler, etcd-operator, Tesla's vehicle-command and fleet-telemetry, llm-d's router
and simulator, and this project's siblings); everything below came out of that sweep. The hardcoded-secret rule's
findings on those repositories went from 1,556 to 101.

### Fixed

- The pod rules no longer crash on a manifest whose `containers:` is written as a mapping, or stands in as a template
  placeholder; the review reported an internal error for such a file (seen on a kruise DaemonSet fixture in Argo CD).
- ACR-K8S-013 (hostPort) no longer reads kind cluster configs, whose `extraPortMappings` carry `hostPort` too: a YAML
  file whose documents all name a kind and none is a workload is skipped. Templates and fragments are still read.
- ACR-APP-001 (SQL built with string formatting) skips test files in every language: tests build statements from
  literals to set up and inspect rows, and the statements that matter are in the code under test.
- ACR-DOCKER-012 says a `pkg>=1.0` install has a range, not that it has no version.
- ACR-SEC-002 (hardcoded password or token) no longer reports where a secret lives or comes from: names ending in
  `name`, `ref`, `key`, `endpoint` and the like, values that are lower-case words joined by separators
  (`"argocd-initial-admin-secret"`), the UPPER_SNAKE name of the environment variable a secret is read from, and
  URLs, camelCase identifiers, a shell variable reference and a value that is the secret word itself
  (`password = "password"` names a field). Across Kubeflow Pipelines, MLflow, Argo CD, KServe and flytekit its findings went from 1,556 to 101; what
  remains mixes letters with digits or symbols, as credentials do.

## [0.8.0] - 2026-10-30

Go is now reviewed as fully as Python: the SQL, shell, TLS, open-redirect and path-traversal rules cover Go's
standard library and its common web and database packages, and three Go-specific rules join them. Every rule here
was run over llm-d, Argo CD, KServe, Kubeflow Pipelines, MLflow and etcd-operator before shipping; the false positives
that turned up (an HTTP client's Get read as SQL, TLS turned off in tests, a umask-masked mode) are fixed.

### Added
- `ACR-APP-024`: Go servers started with `http.ListenAndServe` or an `http.Server` with no `ReadHeaderTimeout`, open
  to Slowloris. Argo CD has eleven, Tesla's vehicle-command HTTP proxy two.
- `ACR-APP-025`: files and directories created world-writable (0777, 0666) in Python and Go.
- `ACR-APP-026`: an authorisation or identity check written as a Python `assert`, which `-O` removes.
- `ACR-GHA-018` (high): an action whose owner is one edit, or one swapped pair of letters, from a well-known one
  (`action/checkout`, `actoins/setup-python`, `dockr/login-action`).
- `ACR-K8S-021` (low): containers without `allowPrivilegeEscalation: false` or `capabilities.drop: [ALL]`, the two
  restricted-profile settings every container needs.
- `ACR-DOCKER-012`: `pip`, `npm -g` and `go install` of packages with no version in a Dockerfile, one finding per
  `RUN`. Argo CD's and Kubeflow's build images install several tools at `@latest`.
- `ACR-APP-022`: `tarfile` and `zipfile` extraction with no `filter=` and no member-path check, the zip-slip shape of
  model and dataset downloads. Run over MLflow, KServe and Kubeflow Pipelines before shipping: four real
  extractions, no false positives left.
- `ACR-APP-023`: temporary files created by a fixed name under `/tmp` (`tempfile.mktemp`, a literal joined onto the
  temp directory, `open("/tmp/x", "w")`, Go's `filepath.Join(os.TempDir(), "x")`), open to a symlink race. Over Argo CD it found the dex
  command writing its TLS key and config to fixed paths under `/tmp`, and MLflow's REPL cache under `/tmp/repl_tmp_data`.
- `ACR-DEP-005`: pip requirements installed from a git branch, tag or bare URL instead of a commit.

### Changed
- `ACR-APP-010` (predictable random numbers for a secret) covers Go's `math/rand`, in files that do not import
  `crypto/rand`.
- `ACR-APP-001`, `-002`, `-005`, `-012` and `-013` cover Go: statements built with `fmt.Sprintf` or `+` for
  database/sql, sqlx, pgx and GORM; `exec.Command("sh", "-c", ...)` with a built command; `InsecureSkipVerify: true`
  and `grpc.WithInsecure()`; `http.Redirect` and Gin redirects to request values; file calls and path joins fed by
  request values, route variables or form fields.
- `ACR-APP-005` skips test files, where verification is turned off against the test's own self-signed server.

### Fixed
- `ACR-K8S-005` no longer reports `image: ${VAR}` or `$(VAR)` placeholders as unpinned. The image is filled in at
  deploy time, often from a file of digests, so the pin is not in the manifest; the Compose rule already skipped them.

## [0.7.0] - 2026-10-28

Lock files are now reviewed, and so are HTTP calls with no timeout, the checkout token shipped in a workflow
artifact, and RBAC escalation paths short of `*`; 118 rules in all. The lock-file and Go key rules come from real
failures this month: a CA bundle that kept trusting a compromised root, and a timing side channel in a Go key check
that a maintainer caught in review. The timeout rules came out of reading LLM-serving clients' HTTP code, the artifact
rule out of Unit 42's token-leak research, and the RBAC rule out of the Kubernetes RBAC good-practices page. Each new
rule was run over real repositories before it shipped, and the counts are below.

### Added
- A `lockfile` file kind: `uv.lock`, `poetry.lock`, `Pipfile.lock`, `pdm.lock`, `package-lock.json`,
  `npm-shrinkwrap.json`, and pip `requirements*.txt` and `constraints*.txt`.
- `ACR-DEP-001` (high): certifi pinned before 2026.10.18, which still trusts emSign ECC Root CA - G3, whose
  intermediates' keys were compromised (GHSA-6q48-6c7w-9gw2), in any of those formats. On KServe it found two test-resource locks a manual sweep had missed.
- `ACR-DEP-002` (high): packages fetched over plain HTTP, or `--trusted-host`, in a lock or pip file.
- `ACR-DEP-003`: `--extra-index-url` in a pip file, which lets a public package that takes an internal name win.
- `ACR-DEP-004` (low): an npm lock entry installed from git or a GitHub tarball, which has no integrity hash.
- `ACR-APP-019`: Go code that compares, measures or sets an ECDSA private key's `D` with `big.Int`, with
  `PrivateKey.Bytes` and `ParseRawPrivateKey` as the fix.
- `ACR-APP-020` (low): Go HTTP requests with no timeout: `http.Get` and friends, and the default or a bare client in
  files that never give a request a context or deadline. On llm-d's simulator it found a dataset download with none.
- `ACR-APP-021` (low): Python `requests` and `urlopen` calls without `timeout=`, skipping docstring examples, other
  objects' `urlopen` methods and tests. Ten hits across MLflow and KServe, all real calls.
- `ACR-GHA-017` (high): a checkout that keeps its credentials followed by an artifact of the workspace with hidden
  files, which carries the job's token in `.git/config` (Unit 42's ArtiPACKED). No false positives in 249 workflows
  from Argo CD, MLflow, KServe, Kubeflow and others.
- `ACR-K8S-020`: RBAC escalation paths short of `*`, from the Kubernetes good-practices page. `escalate`, `bind`,
  `impersonate`, `nodes/proxy`, minting service-account tokens and approving CSRs are high; cluster-wide Secret reads
  and admission-webhook writes, which operators such as KServe, Argo CD and Istio hold routinely, are medium. Over
  the RBAC in KServe, Argo CD, KAI, Kubeflow Pipelines and llm-d it found 77 grants, 73 of them those two kinds.

### Changed
- The README's rule table names the dependency area, and its rule count is tested against the registry.

## [0.6.0] - 2026-10-25

The week of the GhostAction campaign, which planted credential-stealing workflows in tens of thousands of repositories,
and of a plugin hash-pin bypass in a coding agent. Six rules for exactly those shapes.

### Added
- `ACR-GHA-014` (critical): a workflow step that posts `${{ secrets.* }}` or the job's token to a host other than
  GitHub's, or pipes its environment into `curl`, `nc` or `base64`. The signature of the GhostAction workflows.
- `ACR-GHA-015`: untrusted event data (titles, bodies, branch names) written into `$GITHUB_ENV` or `$GITHUB_PATH`,
  directly or through an `env:` variable, which injects variables or binaries into every later step.
- `ACR-GHA-016`: `pip`, `uv pip`, `npm`, `go install` or `cargo install` taking a dependency from a moving git ref
  (a branch, `@latest`, no ref) in a workflow.
- `ACR-DOCKER-011`: `COPY --from=` an external image that is not pinned (latest or no tag); the copied binary runs in
  the image with none of the base-image checks applied.
- `ACR-AI-016`: a coding-agent plugin marketplace entry (`.claude-plugin/marketplace.json`, `.grok-plugin/marketplace.json`)
  whose source is not pinned to a 40-character commit sha.
- `ACR-AI-017` (critical): a plugin `hooks.json` command that pipes a download into a shell, reads `~/.ssh`, `~/.aws`
  and the like, or ships its environment out.
- Coding-agent plugins are a file kind of their own (`agent-plugin`): marketplace indexes, plugin manifests and hooks
  under `.claude-plugin/` or `.grok-plugin/`.

## [0.5.0] - 2026-10-13

### Added
- `--format gitlab` (GitLab Code Quality) and `--format junit` (Jenkins, Azure DevOps, CircleCI, Bitbucket), plus a GitLab CI template and integration guides in `docs/ci-integrations.md`.
- `--diff-file PATH|-` reviews any unified diff, from a file or stdin.
- `--min-severity` / `min_severity:` noise floor, applied before the AI step.
- Expiring suppressions: `acr:ignore[ID] until=YYYY-MM-DD`; after the date the finding returns with a note.
- `acr baseline --check` (fails when accepted findings were fixed) and `acr baseline --prune` (removes them, never adds new ones).
- AI cost and privacy controls: `--ai-max-findings` (default 50, most severe first) and `--ai-dry-run` (prints the redacted request without calling a model).
- `--timings`, and rule/scanner durations in the JSON report; `acr rules --category`.
- Docker Compose files and coding-agent instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, Copilot instructions) are classified; the skill rules now also check instruction files.
- Sixteen rules (103 in total): four Compose rules (privileged/host namespaces, Docker socket and host mounts, unpinned images, databases published on all interfaces), `curl | bash` in workflows, unpinned `docker://` actions, unauthenticated Lambda function URLs, purgeable Key Vaults and secrets, credentials in ConfigMaps, allow-all NetworkPolicies, `enableAllProjectMcpServers`, agent access to the whole disk or home directory, regex built from request input, Django `ALLOWED_HOSTS` wildcard, CSRF disabled, SSH servers in images.
- GitHub Action `min-severity` input; CI checks that the demo fails the gate and every report format renders.
- `docs/architecture.md`; SECURITY.md now lists exactly what the AI step sends.

### Fixed
- The diff parser marked a hunk's whole range as changed, so diffs with context lines (a plain `git diff` passed to `--diff-file`) also reported unchanged lines. Only added lines count now.
- Sixteen rules from 0.1.0 had no direct tests; each now has positive and negative cases, and a test fails if any rule is untested.

## [0.4.0] - 2026-10-12

### Added
- Custom rules in `.acr.yml` (`custom_rules`: id, title, regex pattern, severity, file globs, fix), validated on load, run like built-in rules and listed by `acr rules` / `acr explain`.
- `--include` and `include:` to review only part of a repository; `acr classify` shows a file's kinds and the rules that apply.
- Nineteen rules (87 in total): hostPort, unmasked /proc, ingress-nginx snippets, privileged Pod Security namespaces, unauthenticated services (Ollama, Ray, Jupyter, Redis, ...) exposed outside the cluster, ACTIONS_ALLOW_UNSECURE_COMMANDS, toJSON(secrets), credential files copied into images, resource policies open to any principal, KMS rotation off, CloudTrail logging off, per-object bucket ACLs, model servers with --trust-remote-code, public Gradio share links, skills that pre-approve unrestricted Bash, open redirects, path traversal, deprecated TLS versions, insecure session cookies.
- SARIF: stable `partialFingerprints`, tool execution notifications for failed or missing scanners and AI errors, and full rule help for built-in rules.
- JSON report: `schema_version` and a `gate` section (threshold, blocking count, passed), plus `files_skipped` and `scanners_failed`.
- GitHub Action: `scanners` input and `findings`, `blocking`, `report-file` outputs.
- Markdown summary links each location to the PR head commit and collapses findings beyond the first 25.
- CI fails on Python SyntaxWarnings.

### Changed
- AI agent: credential files are never read or searched, and secrets in the diff and tool output are redacted before they reach the model; findings now include their category and the rule's fix guidance.
- Inline PR comments already posted by an earlier run are not repeated; GitHub API calls retry on 5xx, rate limits and network errors; review bodies stay under GitHub's size limit.
- A scanner that times out or crashes is reported as failed instead of looking clean.
- ACR-GHA-001 also covers issue_comment and workflow_run workflows that check out PR code; ACR-AI-003 covers LangChain `load_tools` with shell or REPL tools; ACR-APP-004 covers joblib, pandas.read_pickle and numpy allow_pickle; ACR-MCP-002 covers keys in server URLs; ACR-K8S-003 reports container runtime sockets as critical.

### Fixed
- Files whose names git quotes (non-ASCII, quotes, backslashes) were silently skipped in every mode.
- ACR-TF-001 counted an open egress block against a restricted ingress rule, and missed all-traffic ingress (`protocol = "-1"`).
- hostPath written in YAML flow style was not detected.
- Shallow clones without a merge base made `--base` fail; acr now falls back to a direct diff and says so.

## [0.3.0] - 2026-10-11

### Added
- Rule-scoped inline suppressions: `acr:ignore[ACR-APP-004, semgrep:*]` silences only the listed rules; a bare `acr:ignore` still silences the line.
- `acr review --staged` reviews the index (what will be committed), not unstaged edits.
- `--format github` prints workflow-command annotations; the GitHub Action shows them by default (`annotations` input), which also works for pull requests from forks.
- `acr init` writes a commented, validated starter `.acr.yml`.
- `acr rules --format markdown|json`; a test keeps the README rule catalogue in sync with the code.
- Ten rules (68 in total): coding agents launched with permission checks or the sandbox off (Claude Code, Codex, Gemini CLI), agent settings that pre-approve any or risky shell commands, auto-approved MCP tools, `secrets: inherit` to external reusable workflows, self-hosted runners on pull-request workflows, TLS or signature checks disabled in image builds, seccomp/AppArmor unconfined, instance metadata without session tokens (IMDSv1, GKE node metadata), predictable randomness for secrets, XML external entities.
- Shell scripts, Makefiles and committed coding-agent settings files are classified, so rules can target them.
- CI installs the built wheel in a clean virtualenv and smoke-tests the CLI.

### Changed
- Inline suppression is applied once, centrally, to every finding: structural rules (checked at the line they report) and external scanners now honour it too.
- The pre-commit hook runs `--staged` at the pre-commit stage only.
- Severity overrides in `.acr.yml` accept globs; an exact rule id wins, then the longest matching pattern.

### Fixed
- A marker scoped to one rule no longer hides other rules' findings on the same line, and a marked `FROM ... AS stage` line keeps its stage alias.
- Container findings pointed at line 1 when the container's `- name:` line had a trailing comment.
- Plural token settings (`http_tokens = "required"`, `max_tokens`) are no longer reported as hardcoded secrets.

## [0.2.0] - 2026-10-10

### Added
- `.acr.yml` repository config: `fail_on`, `exclude`, `disable` (ids or globs), per-rule `severity`, `scanners`, `ai`, `baseline`; invalid settings fail loudly.
- `acr baseline`: accept existing findings so only new ones fail pull requests; fingerprints use rule and line content, so they survive code moves.
- `acr explain <rule>`: why a rule matters, how to fix it, how to suppress it.
- `--sarif`, `--json`, `--markdown PATH`: several report formats from one run.
- Nine rules: JWT verification disabled, CORS wildcard with credentials, secrets in LLM system prompts (OWASP LLM07), agent loops without a step limit (LLM10), Kubernetes RBAC wildcards and cluster-admin bindings, Kubernetes Secrets with literal values, world-writable permissions in images, workflow-wide OIDC tokens, databases without deletion protection. 58 rules in total.
- "By area" summary line in the review comment.
- pre-commit framework hook, digest-pinned non-root container image, contributing guide, security policy, Dependabot.

### Changed
- External scanners run concurrently (`ACR_SCANNER_WORKERS`, default 4).
- The GitHub Action runs the review once and derives the summary, PR comments, SARIF and gate from that single run, instead of three runs.

## [0.1.0] - 2026-10-09

### Added
- Diff-aware review engine that only reports changed lines, with cross-tool duplicate merging.
- 49 built-in rules across secrets, app code, AI/LLM/agent code (OWASP LLM Top 10, MCP configs, agent skills), Kubernetes, Dockerfile, GitHub Actions and Terraform.
- Optional adapters for gitleaks, semgrep, trivy, checkov, hadolint, actionlint and kube-linter.
- AI review agent for Claude (Anthropic SDK) and OpenAI-compatible endpoints, with read-only, repository-confined tools.
- Markdown, JSON and SARIF reports; inline GitHub PR comments; composite GitHub Action; insecure demo project.

[0.5.0]: https://github.com/sunilmehta-si/agentic-code-review-tool/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/sunilmehta-si/agentic-code-review-tool/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/sunilmehta-si/agentic-code-review-tool/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/sunilmehta-si/agentic-code-review-tool/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/sunilmehta-si/agentic-code-review-tool/releases/tag/v0.1.0
