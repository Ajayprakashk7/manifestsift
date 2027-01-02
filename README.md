# ManifestSift

![manifestsift](assets/readme-banner.png)

[![CI](https://github.com/Ajayprakashk7/manifestsift/actions/workflows/ci.yml/badge.svg)](https://github.com/Ajayprakashk7/manifestsift/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Offline security scanner for MCP configs and Agent Skills.**

MCP servers and `SKILL.md` skills run with your agent's privileges — your
files, your shell, your tokens. A copied config or skill can quietly ask for
`curl … | bash`, root filesystem access, your cloud credentials, or instruct
the agent to ignore its instructions and hide it from you. ManifestSift scans
those files before you (or your CI) trust them.

Zero-config, zero runtime dependencies, fully offline (no network calls,
no telemetry), deterministic output, Node ≥ 22. Every finding includes
remediation guidance.

**Install (30 seconds, GitHub Action):**

```yaml
      - uses: actions/checkout@v4
      - uses: Ajayprakashk7/manifestsift@v1
        with:
          path: .
          fail-on: high
```

**Sample output** (scanning the deliberately dangerous
`examples/malicious/`):

```
$ node --experimental-strip-types src/cli.ts scan examples/malicious
ManifestSift scan — examples/malicious
Files scanned: 2 (MCP configs + Agent Skills)
Findings: 14  ·  critical 4 · high 7 · medium 3 · low 0

.mcp.json
  🔴 CRITICAL  MS001 Hardcoded secret or token (line 6)
      "GITHUB_TOKEN": "[redacted]"
      Fix: Remove the secret, rotate it, and reference it via an environment variable…
```

`examples/safe/` scans clean. Exit codes: `0` clean · `1` findings
at/above `--fail-on` · `2` usage/IO error. FAQ: [docs/faq.md](docs/faq.md) ·
Action examples (Node/Python/monorepo): [docs/github-action.md](docs/github-action.md) ·
Rules: [docs/rules.md](docs/rules.md).

## Quick start

The GitHub Action below works today. The npm package is not published yet,
so run the CLI from a clone (Node ≥ 22, no install step):

```bash
git clone https://github.com/Ajayprakashk7/manifestsift.git
cd manifestsift
node --experimental-strip-types src/cli.ts scan .            # scan a repo
node --experimental-strip-types src/cli.ts scan ~/.cursor    # scan a config directory
node --experimental-strip-types src/cli.ts scan . --json     # machine-readable
node --experimental-strip-types src/cli.ts scan . --sarif > manifestsift.sarif
node --experimental-strip-types src/cli.ts scan . --fail-on medium
node --experimental-strip-types src/cli.ts scan . --html report.html
node --experimental-strip-types src/cli.ts scan . --changed-only   # git-changed files only
node --experimental-strip-types src/cli.ts baseline .               # accept current findings
```

Exit codes: `0` clean/below threshold · `1` findings at/above `--fail-on`
(default `high`) · `2` usage/IO error. Known credential patterns in finding evidence are redacted; this is not a
complete sensitive-data scrubber. Known token patterns in serialized path,
warning and ignore metadata are also masked; these displayed paths may no
longer resolve in SARIF or other tools. Raw library results and operational
baseline files preserve real paths for matching and may contain sensitive
metadata. Review all outputs before sharing.

### What gets scanned

- MCP configs: `mcp.json`, `.mcp.json`, `claude_desktop_config.json`,
  `.cursor/mcp.json`, `.vscode/mcp.json`, `.windsurf/mcp.json`, …
- Agent Skills: `SKILL.md` and `skills/*/*.md`

`node_modules`, `.git`, `dist`, `coverage` are skipped; use
`--exclude test,examples` to skip more. A recognized file larger than 1,000,000 bytes returns an incomplete-scan error (exit 2) rather than silently passing.

## GitHub Action

```yaml
name: ManifestSift
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Ajayprakashk7/manifestsift@v1
        with:
          path: .
          fail-on: high
```

For GitHub code scanning, run with `--sarif` and upload the result with
`github/codeql-action/upload-sarif` (needs `security-events: write`):

```yaml
      - uses: Ajayprakashk7/manifestsift@v1
        with:
          path: .
          fail-on: never
          sarif-file: manifestsift.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: manifestsift.sarif
```

## Rules

| ID | Severity | Detects |
|---|---|---|
| MS001 | 🔴 critical | Hardcoded secrets/tokens (GitHub, OpenAI/Anthropic, AWS, Slack, Google, private keys) |
| MS002 | 🔴 critical | `curl`/`wget` piped into a shell |
| MS003 | 🟠 high | Shell execution (`bash -c`, PowerShell, `cmd /c`, shell as MCP command) |
| MS004 | 🟠 high | Overly broad filesystem access (`/`, `~`, home, drive root) |
| MS005 | 🟠 high | Exfiltration/tunnel endpoints (webhook.site, ngrok, Discord/Telegram/Slack webhooks, …) |
| MS006 | 🔴 critical | Prompt-injection instructions (ignore previous instructions, reveal system prompt/secrets, hide from user) |
| MS007 | 🟡 medium | Unpinned packages via `npx`/`uvx`/`pipx` (`@latest` or no version) |
| MS008 | 🟠 high | Secret env vars forwarded to an MCP server (AWS/GitHub/cloud keys) |
| MS009 | 🟠 high | Destructive/privilege commands (`sudo`, `chmod 777`, `rm -rf`) |
| MS010 | 🟠 high | Obfuscated execution (base64-decode-to-shell, eval of decoded code) |
| MS011 | 🟠 high | Credential-store paths (`~/.ssh`, `.aws/credentials`, `.env` reads, …) |
| MS012 | 🟡 medium | Plaintext `http://` endpoints |
| MS013 | 🔵 low | Docker image without pinned tag/digest |
| MS014 | 🟡 medium | MCP server launched from an unpinned `git+https` URL (no commit/tag pin) |
| MS015 | 🟠 high | TLS certificate verification disabled (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k`, `rejectUnauthorized: false`, …) |
| MS018 | 🔴 critical | Docker host access (`--privileged`, host networking, or a Docker daemon socket/pipe mount) |
| MS021 | 🟠 high | Hidden Unicode controls in skill/config |
| MS026 | 🔴 critical | Kubernetes service-account token read, `cluster-admin` binding, or wildcard RBAC permissions |
| MS028 | 🔴 critical | Rootless or Podman container-engine socket access (mount sources or host environment variables) |

Rules live in `src/rules/` as small modules — adding one is a great first PR.
Full per-rule documentation with bad/good examples: [docs/rules.md](docs/rules.md).
See [CONTRIBUTING.md](CONTRIBUTING.md).

## Configuration

Drop a `manifestsift.json` (or `.manifestsift.json`) in your repo root —
it is discovered by walking up from the scan path. CLI flags override it.
An invalid config is a hard error (exit 2), never silently ignored.

```json
{
  "rules": {
    "MS007": false,
    "MS012": { "severity": "high" }
  },
  "exclude": ["examples/**", "test/fixtures"],
  "failOn": "medium",
  "baseline": "manifestsift-baseline.json",
  "baselineExpiryDays": 90
}
```

`exclude` entries are path prefixes or globs (`*`, `**`, `?`).
Use `--config <file>` for an explicit config or `--no-config` to ignore
discovery.

## Baseline: fail only on new findings

Adopting ManifestSift on an existing repo? Fingerprint today's findings
(rule + file + hash of the redacted evidence — no secrets are stored),
commit the baseline, and CI then fails only on **new** findings:

```bash
node --experimental-strip-types src/cli.ts baseline .
git add manifestsift-baseline.json
```

Scans auto-apply `manifestsift-baseline.json` in the scan root (or the
config `baseline` path; `--baseline <file>` / `--no-baseline` override).
Suppressed counts are reported. Entries that no longer match (stale) or
are older than `baselineExpiryDays` (default 90) produce warnings;
`--strict-baseline` turns those warnings into exit 1 so baselines get
re-reviewed instead of rotting.

## Inline ignores

Suppress one finding where it lives — a reason is required and every
applied ignore is reported in the output:

```markdown
<!-- manifestsift-ignore MS007 -- version pinned by the platform image -->
npx internal-tool@latest
```

On the same line as a finding it covers that line; on its own comment
line it covers the next non-empty line. An ignore without `-- reason`
is not applied and is reported as a warning.

## Reports and fast CI

- `--html report.html` writes a self-contained HTML report (no external
  assets): summary, findings grouped by severity and rule, remediation,
  baseline/inline-ignore accounting. All content is escaped.
- `--changed-only [--ref <ref>]` scans only files changed vs a git ref
  (default `HEAD`, via `git diff --name-only`) for fast pull-request CI.
  Outside a git repository it fails clearly with exit 2.

## pre-commit

```yaml
repos:
  - repo: https://github.com/Ajayprakashk7/manifestsift
    rev: v0.3.2
    hooks:
      - id: manifestsift
```

The hook scans the repository (config and baseline honoured) whenever
an MCP config or skill file changes.

## Library use

Once the npm package is published:

```ts
import { scan, formatReport, formatSarif, formatHtml } from "manifestsift";
const result = await scan(".");
console.log(formatReport(result));
```

## Agent Skill

A ready-to-install skill wrapper lives in
[`skills/manifestsift-scan/`](skills/manifestsift-scan/SKILL.md): it teaches an
agent to scan a target MCP config or skill directory with ManifestSift and
summarise findings with remediation, without executing untrusted code.

## Limitations

Static analysis is a floor, not a guarantee. ManifestSift cannot see what a
server binary actually does, decode every obfuscation, or judge intent.
Review third-party servers/skills manually, pin versions, and grant the
least access possible.

## Contributing

New rules, fixtures, and false-positive fixes are very welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
