# Changelog

## Unreleased
- MS028 (critical): detect rootless Docker and Podman API socket access through mount sources or literal host environment variables without duplicating MS018.

## 0.3.2 — 2026-12-30
- Security and privacy: improve redaction of supported credential shapes and sanitize displayed report metadata across text, JSON, SARIF and HTML; parser errors no longer repeat raw snippets. Raw library/baseline data and arbitrary sensitive values are not guaranteed share-safe.
- Incomplete scans fail explicitly when a supported target exceeds the configured size limit instead of returning a misleading clean result.
- Correct Git changed-only path normalization on macOS and preserve NUL-delimited filenames. Existing baselines may need review because sanitized evidence fingerprints can change.
- Added synthetic privacy and scan-coverage regressions. No new detection rules.

## 0.3.1 — 2026-12-30
- Docs: README first-screen flow (problem → install → sample output),
  GitHub Action examples for Node, Python, and monorepo setups
  (`docs/github-action.md`), and an FAQ (`docs/faq.md`).
- Rules reference: explicit before/after framing and "not flagged"
  false-positive notes for MS001–MS015 in `docs/rules.md`.
- Tests: clean-corpus false-positive fixture (localhost HTTP, pinned
  npx/uvx/git/docker launches, checksum-verified download, benign
  "do not ignore" wording) asserted to produce zero findings.
- MS013 fix: pinned Docker images are recognised when `command`/`args`
  span multiple JSON lines (previously false-flagged); the clean-corpus
  fixture caught this.
- No other rule behaviour changes; MS016–MS027 remain reserved for
  contributor issues.

## 0.3.0 — 2026-12-30
- Config file: `manifestsift.json` / `.manifestsift.json` discovery
  (walk up from the scan path) with per-rule enable/disable and severity
  overrides, exclude globs (`*`, `**`, `?`), `failOn`, baseline path and
  expiry. CLI flags override config; invalid config exits 2 with a clear
  error. `--config` / `--no-config` added.
- Baseline: `manifestsift baseline [path]` fingerprints current findings
  (rule + file + hash of redacted evidence; no secrets stored) into
  `manifestsift-baseline.json`. Scans suppress baselined findings, report
  the suppressed count, and warn on stale entries and entries older than
  `baselineExpiryDays` (default 90); `--strict-baseline` fails on those
  warnings. `--baseline` / `--no-baseline` added.
- Inline ignores: `manifestsift-ignore MS00X -- reason` in skills/configs
  (same line, or comment line above). Reason required; applied ignores
  are always reported; reasonless ignores warn and do not apply.
- HTML report: `--html <file>` self-contained report grouped by severity
  and rule with remediation; all content escaped, no external assets.
- `docs/rules.md`: MS001–MS015 reference with bad/good examples and fixes;
  SARIF rules now link to it via `helpUri`.
- pre-commit support: `.pre-commit-hooks.yaml` (`id: manifestsift`).
- `--changed-only [--ref <ref>]`: scan only files changed vs a git ref
  for fast CI; clear exit-2 error outside a git repository.
- GitHub Action inputs: `config`, `baseline`, `strict-baseline`,
  `html-file`, `changed-only`, `ref`.
- Findings now carry a stable `fingerprint`; scan results report
  `suppressed`/`suppressedCount`, `ignored`, and `baselineWarnings`.
- MS016–MS027 remain reserved for open contributor issues (#5–#16);
  new rule proposals start at MS028.

## 0.2.0 — 2026-12-30
- MS014 (medium, by @roneemedhi): detect MCP servers launched from
  unpinned `git+https` URLs; MS007 no longer double-flags git specs.
- MS015 (high): detect disabled TLS certificate verification
  (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k`/`--insecure`,
  `wget --no-check-certificate`, `rejectUnauthorized: false`,
  `InsecureSkipVerify: true`, `verify=False`, …).
- README: honest install instructions — the npm package is not published
  yet, so the CLI runs from a clone (Node ≥ 22); GitHub Action unchanged.

## 0.1.0 — 2026-12-26
- First release: offline scanner for MCP configs and Agent Skills,
  13 rules (MS001–MS013), JSON + SARIF output, GitHub Action, MIT.
