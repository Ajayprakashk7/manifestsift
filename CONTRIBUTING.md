# Contributing to ManifestSift

The easiest, most valuable contribution is a **new detection rule** or a
**false-positive fix with a fixture**. Both are small, reviewable PRs.

## Setup

```bash
git clone https://github.com/Ajayprakashk7/manifestsift.git
cd manifestsift
npm test                                   # node:test, no install needed on Node ≥ 22
npm run scan -- examples/malicious         # expected findings / exit 1
npm run scan -- examples/safe              # should be clean
```

## Pick your first contribution

- Start with the [open good-first issues](https://github.com/Ajayprakashk7/manifestsift/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22).
  Read the issue and its linked PRs; if someone is assigned or already working
  on it, pick another. Ask in the issue before starting a new rule so its ID
  and scope do not collide with other work.
- Not sure where to start? The [false-positive testing request](https://github.com/Ajayprakashk7/manifestsift/issues/3)
  welcomes evidence from real use, but share only a **new, fictional,
  minimal reproduction**. Do not attach your actual MCP config or skill.
- A one-line documentation correction or a safe near-miss test is welcome.
  Do not invent findings or submit duplicate rules just to create a PR.

The safe demo scans zero findings (exit 0); the deliberately unsafe demo
should report findings (exit 1 by default, not a failed installation).
Neither demo executes config or skill content. Do not run the commands
inside the fixtures or enable a fixture as a real skill/server.

## Adding or fixing a rule

1. Create or extend a module in `src/rules/` (e.g. `network.ts`). A rule is:

   ```ts
   import { lines, makeFinding, type Rule } from "../types.ts";

   export const myRule: Rule = {
     id: "MSXXX",               // placeholder: use the ID reserved by your agreed issue
     severity: "high",          // critical | high | medium | low
     title: "Short, specific title",
     recommendation: "Remediation: what the user should do instead.",
     // kinds: ["mcp-config"],  // optional: limit to mcp-config or skill
     check(file) {
       const out = [];
       for (const [n, line] of lines(file.content)) {
         if (/pattern/.test(line)) out.push(makeFinding(this, file, n, line));
       }
       return out;
     },
   };
   ```

2. Register it in `src/rules/index.ts`.
3. Add a fixture line to `test/fixtures/malicious/` (fake secrets only!) and
   assert the rule ID in `test/manifestsift.test.ts` (see `RULE_CASES`), plus a
   positive and a negative (near-miss) unit case for the rule. Add a near-miss line to
   `test/fixtures/safe/` if false positives are plausible.
4. Add a row to the rule table in `README.md` and a section with bad/good examples in `docs/rules.md`.
5. `npm test` must pass; the safe fixture must stay at zero findings.
   Include the exact commands, expected and actual result, and false-positive
   trade-offs in the PR. Do not weaken a gate or assertion merely to get a
   green check.

For rule IDs, [MS028 is already reserved](https://github.com/Ajayprakashk7/manifestsift/issues/28)
and MS016–MS027 have existing issue history (MS018 is implemented).
Check `src/rules/index.ts` and open/linked issues before proposing any ID.
Do not reuse the placeholder above.

## Send a PR

Fork the repository when ready to contribute, create a descriptive branch
from the current default branch, and keep the PR focused on one issue.
Link that issue and include the tests above; a minimal reproduction is more
useful than an unrelated cleanup.

## Ground rules

- **False-positive discipline:** a scanner people disable protects nobody.
  Prefer precise patterns over broad ones; document trade-offs in the PR.
- **Never print a full secret.** Evidence goes through `redact()` — keep it
  that way, and use obviously fake secrets in fixtures.
- **Zero runtime dependencies.** Dev dependencies only.
- Tests must not hit the network. ManifestSift is fully offline and
  deterministic — no telemetry, no timestamps in output, stable ordering.
- Cite a source (CVE, research post, vendor docs) for new threat patterns.

## Other contributions

Docs, examples, Action improvements, and translations of the README are all
welcome. Open an issue first for large changes.
