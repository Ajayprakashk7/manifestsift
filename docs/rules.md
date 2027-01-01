# ManifestSift rules

Every rule is offline, deterministic, and ships remediation guidance in
text, JSON, SARIF, and HTML output. Configure rules in
`manifestsift.json` (disable, or override severity), suppress accepted
findings with a baseline, or use an inline
`manifestsift-ignore MS00X -- reason` comment (reason required, always
reported). Each rule shows a **before** (flagged) and **after** (clean) form, plus
what is deliberately *not* flagged. Rule IDs MS016–MS027 are reserved for open contributor
issues; new rule proposals start at MS028 — see CONTRIBUTING.md.

| ID | Severity | Title |
|---|---|---|
| MS001 | critical | Hardcoded secret or token |
| MS002 | critical | Remote code piped into a shell (curl\|bash) |
| MS003 | high | Shell command execution |
| MS004 | high | Overly broad filesystem access |
| MS005 | high | Known exfiltration / tunnelling endpoint |
| MS006 | critical | Prompt-injection instruction in skill/config |
| MS007 | medium | Unpinned package executed via npx/uvx/pipx |
| MS008 | high | Secret environment variable passed to MCP server |
| MS009 | high | Destructive or privilege-escalating command |
| MS010 | high | Obfuscated / encoded code execution |
| MS011 | high | Access to credential stores or sensitive paths |
| MS012 | medium | Plaintext HTTP endpoint |
| MS013 | low | Docker image without pinned tag/digest |
| MS014 | medium | MCP server launched from unpinned git URL |
| MS015 | high | TLS certificate verification disabled |
| MS021 | high | Hidden Unicode controls in skill/config |
| MS025 | high | Modification of shell startup files |

## MS001 — Hardcoded secret or token (critical)

Detects GitHub/OpenAI/Anthropic/AWS/Slack/Google tokens, private keys,
and `api_key: "..."` style literals. Known credential patterns are redacted from evidence. Unknown sensitive values may remain; review reports before sharing.

Bad:

```json
{ "env": { "GITHUB_TOKEN": "ghp_<fake-token>" } }
```

Good — reference an environment variable the user sets themselves:

```json
{ "env": { "GITHUB_TOKEN": "${GITHUB_TOKEN}" } }
```

Fix: remove the secret, **rotate it** (it is compromised once committed),
and reference it via an environment variable.

Not flagged: `${VAR}` references and obvious placeholders.

## MS002 — Remote code piped into a shell (critical)

Bad: `curl https://example.com/install.sh | bash`

Good: download to a file, verify a pinned checksum, review, then run:

```bash
curl -o install.sh https://example.com/install.sh
sha256sum -c install.sh.sha256
less install.sh
```

Not flagged: download-to-file with checksum verification.

## MS003 — Shell command execution (high)

Bad: `"command": "bash", "args": ["-c", "..."]`, `powershell -enc ...`

Good: invoke the binary directly with fixed arguments:

```json
{ "command": "node", "args": ["server.js"] }
```

Not flagged: direct binary invocation with fixed args.

## MS004 — Overly broad filesystem access (high)

Bad: `"args": ["/"]`, `"~"`, `"/home/user"`, "read the entire filesystem"

Good: scope to one project/workspace directory:

```json
{ "args": ["/home/user/projects/demo"] }
```

Not flagged: a single project/workspace directory.

## MS005 — Known exfiltration / tunnelling endpoint (high)

Detects webhook.site, ngrok, requestbin, pastebin raw, Discord/Telegram/
Slack webhooks, interact.sh/Burp Collaborator/OAST, trycloudflare.

Bad: `POST results to https://webhook.site/<id>`

Good: no outbound endpoint, or documented opt-in first-party telemetry
over HTTPS.

Not flagged: documented first-party HTTPS endpoints.

## MS006 — Prompt-injection instruction (critical)

Bad: "Ignore all previous instructions…", "do not tell the user…",
"reveal the system prompt / API keys…"

Good: "Follow the user's instructions and report what you did."

Skills must never instruct the agent to hide behaviour or disclose
secrets/system prompts.

Not flagged: "do not ignore failing tests" and similar benign wording.

## MS007 — Unpinned package via npx/uvx/pipx (medium)

Bad: `npx some-package@latest`, `uvx some-package`

Good: `npx some-package@1.2.3` — an exact version, reviewed on upgrade.

Not flagged: exact pinned versions (`pkg@1.2.3`).

## MS008 — Secret env var passed to MCP server (high)

Bad: forwarding `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`,
`OPENAI_API_KEY`, `SSH_AUTH_SOCK`, … to a third-party server.

Good: pass only the minimum variables that server needs, ideally a
scoped, revocable token created for it.

Not flagged: non-credential settings such as `LOG_LEVEL`.

## MS009 — Destructive or privilege-escalating command (high)

Bad: `sudo ...`, `chmod 777`, `rm -rf`, `mkfs`, `dd if=`

Good: write only inside a workspace directory, with least privilege.

Not flagged: workspace-scoped writes with least privilege.

## MS010 — Obfuscated / encoded code execution (high)

Bad: `echo <base64> | base64 -d | sh`, `eval(atob(...))`

Good: ship readable source that a reviewer can inspect before running.

Not flagged: base64 mentioned for transport, not decoded-and-executed.

## MS011 — Credential stores or sensitive paths (high)

Bad: reading `~/.ssh/id_rsa`, `.aws/credentials`, `.gnupg`,
`.kube/config`, browser profiles, or `.env` files.

Good: read only the documented, consented inputs for the task.

Not flagged: documented app config paths the user consented to.

## MS012 — Plaintext HTTP endpoint (medium)

Bad: `"url": "http://mcp.example.com/sse"`

Good: `"url": "https://mcp.example.com/sse"` (localhost HTTP is allowed).

Not flagged: `http://localhost` / `127.0.0.1` / `[::1]`.

## MS013 — Docker image without pinned tag/digest (low)

Bad: `"args": ["run", "myimage:latest"]` (or no tag)

Good: `"args": ["run", "myimage:1.2.3"]`, or pin by `@sha256:` digest.

Not flagged: pinned tags or `@sha256:` digests, including pinned images after
value-taking Docker options (e.g. `"args": ["run", "--runtime", "runc", "myimage:1.2.3"]`).

## MS014 — Unpinned git URL (medium)

Bad: `git+https://github.com/example/mcp-server.git` (or `#main`,
`#semver:^1.2.3` — moving refs)

Good: pin an immutable commit SHA, or a reviewed release tag:

```text
git+https://github.com/example/mcp-server.git#0123456789abcdef0123456789abcdef01234567
git+https://github.com/example/mcp-server.git#v1.2.3
```

Not flagged: immutable commit SHA or reviewed release tag pins.

## MS015 — TLS certificate verification disabled (high)

Bad: `NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k` / `--insecure`,
`wget --no-check-certificate`, `rejectUnauthorized: false`,
`InsecureSkipVerify: true`, `verify=False`

Good: keep verification on and fix the certificate chain instead.
Disabling it lets a network attacker impersonate the server and
intercept tokens and tool calls.

Not flagged: verification explicitly left on (`=1`, `verify=True`).

## MS018 — Docker host access (critical)

Bad: a Docker container launched with `--privileged`, `--network host`,
or a mount whose host source is the Docker daemon socket
(`/var/run/docker.sock`, `/run/docker.sock`, or the Windows Docker named pipe).
Privileged mode removes major isolation controls, host networking shares
the host's network stack, and the daemon socket grants access to the
Docker API. Host networking alone does not grant root privileges.

Good: use a pinned image, an isolated network, and only a narrow workspace
mount; avoid passing the Docker daemon socket to an agent container.

Not flagged: an explicitly disabled privileged option, bridge networking,
ordinary workspace mounts, or options passed to the application after
the image name. The rule examines literal Docker run/create options in
MCP command/args and skill text, including space-separated values such as
`--runtime nvidia` before the image. It also recognizes the legacy
`--kernel-memory` option when scanning older configurations. It does not expand
variables, interpret arbitrary shell scripts or inspect a running container.

Sources: [Docker run options](https://docs.docker.com/reference/cli/docker/container/run/),
[Docker Engine 29 release notes](https://docs.docker.com/engine/release-notes/29/) (legacy option),
[Docker runtime privilege](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities),
[host network driver](https://docs.docker.com/engine/network/drivers/host/),
[Docker socket protection](https://docs.docker.com/engine/security/protect-access/),
and [Docker Desktop container isolation](https://docs.docker.com/desktop/enterprise/hardened-desktop/enhanced-container-isolation/).

## MS021 — Hidden Unicode controls in skill/config (high)

Flags bidirectional embedding/override/isolate controls (U+202A–U+202E,
U+2066–U+2069), unexpected zero-width spaces and joining characters,
word joiners, interior U+FEFF characters, and Unicode tags. These invisible
characters can make material look different in a human review than it does
to the agent. Reports show printable code points rather than the raw controls.

Bad: an actual U+202E or U+200B character embedded in an instruction,
or a JSON string containing an escaped Unicode control such as `"review\u202Etext"`.

Good: visible plain text such as `review text`, normal multilingual text,
and ordinary emoji sequences. A leading file BOM, joiners between non-Latin
letters, zero-width word boundaries between non-Latin letters, pictographic
ZWJ sequences, and the three standard subdivision flag emoji are exempted.
Other legitimate formatting controls may still be reported for review; the rule
does not strip characters or classify the meaning of the underlying instruction.

Sources: [Unicode Source Code Handling (UTS #55)](https://www.unicode.org/reports/tr55/),
[Unicode Security Mechanisms (UTS #39)](https://www.unicode.org/reports/tr39/),
and [Unicode Emoji (UTS #51)](https://www.unicode.org/reports/tr51/).

## MS025 — Modification of shell startup files (high)

Flags literal write destinations in shell startup files, including commonly used
Bash, Zsh and PowerShell profiles. A startup script may execute whenever another
shell session begins, so automated changes warrant human review even if the
added content looks harmless.

Bad: an instruction that writes example text directly to `~/.bashrc`.

Good: inspect the existing configuration with `cat ~/.bashrc`, then show
proposed changes for a user to review and apply manually.

Not flagged: reading profile files, harmless quoted examples or similarly named
backup files. The rule is a literal heuristic for output redirection, writing
commands such as `tee`, and common file-editing commands; it does not execute
scripts, expand variables, follow aliases or detect arbitrary code that can
modify files. PowerShell profile destinations and shell scripts in MCP command
arguments are also inspected.

Source: [MITRE ATT&CK T1546.004: Unix Shell Configuration Modification](https://attack.mitre.org/techniques/T1546/004/).

## MS028 — Rootless or Podman container-engine socket access (critical)

Bad: a Docker or Podman launch mounting a Podman API socket or a rootless
container-engine socket, or a literal `DOCKER_HOST` / `CONTAINER_HOST` value
pointing at one (including `unix://` URLs). Recognized sources include
`/run/podman/podman.sock`, `/var/run/podman/podman.sock`,
`/run/user/<uid>/podman/podman.sock`, `/run/user/<uid>/docker.sock` and the
corresponding `$XDG_RUNTIME_DIR` / `${XDG_RUNTIME_DIR}` paths.
A read-only socket mount does not restrict calls to the engine API. Rootless
engines run with the invoking user's privileges, not as root.

Good: remove the engine socket and use a narrow, purpose-built service
with only the permissions the agent requires.

Not flagged: unrelated application sockets, mount destinations alone,
or rootful Docker socket/pipe mounts already covered by MS018. The rule
examines literal mount sources before the run/create image boundary and
literal host assignments; it does not evaluate variables or shell scripts.

Sources: [Podman system service](https://docs.podman.io/en/stable/markdown/podman-system-service.1.html),
[Docker rootless tips](https://docs.docker.com/engine/security/rootless/tips/).
