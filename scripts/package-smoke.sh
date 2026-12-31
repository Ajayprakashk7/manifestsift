#!/usr/bin/env bash
# Run after npm run build. Install the real packed CLI without registry access.
set -euo pipefail
root="$(pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
version="$(node -p 'require("./package.json").version')"
npm pack --ignore-scripts --pack-destination "$tmp" >/dev/null
npm install --offline --ignore-scripts --no-audit --no-fund \
  --prefix "$tmp/install" "$tmp/manifestsift-$version.tgz" >/dev/null
cli="$tmp/install/node_modules/.bin/manifestsift"
cd "$tmp/install"
"$cli" scan "$root/examples/safe" --sarif > safe.sarif
status=0
"$cli" scan "$root/examples/malicious" --sarif > malicious.sarif || status=$?
test "$status" -eq 1
node --input-type=module - "$version" <<'JS'
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
const version = process.argv[2];
const safe = JSON.parse(readFileSync('safe.sarif', 'utf8')).runs[0];
const malicious = JSON.parse(readFileSync('malicious.sarif', 'utf8')).runs[0];
assert.equal(safe.tool.driver.version, version);
assert.equal(malicious.tool.driver.version, version);
assert.equal(safe.results.length, 0);
assert.ok(malicious.results.length > 0);
const module = await import('manifestsift');
assert.equal(typeof module.scan, 'function');
console.log('Packed CLI/SARIF/library smoke passed.');
JS
