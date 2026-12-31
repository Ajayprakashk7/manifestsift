import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { VERSION } from "../src/version.ts";
import { createBaseline } from "../src/baseline.ts";
import { formatSarif } from "../src/sarif.ts";
import { scan } from "../src/scanner.ts";
import { fileURLToPath } from "node:url";

test("release metadata stays aligned in the package, lockfile, baseline and SARIF", async () => {
  const pkg = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  const lock = JSON.parse(await readFile(new URL("../package-lock.json", import.meta.url), "utf8"));
  assert.equal(VERSION, pkg.version);
  assert.equal(lock.version, pkg.version);
  assert.equal(lock.packages[""].version, pkg.version);
  assert.equal(createBaseline([]).toolVersion, pkg.version);
  const fixture = fileURLToPath(new URL("fixtures/safe", import.meta.url));
  assert.equal(JSON.parse(formatSarif(await scan(fixture))).runs[0].tool.driver.version, pkg.version);
});
