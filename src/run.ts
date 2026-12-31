import { access, stat, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { scan } from "./scanner.ts";
import { formatReport } from "./report.ts";
import { formatSarif } from "./sarif.ts";
import { formatHtml } from "./html.ts";
import { loadConfig, loadConfigFile, ConfigError, type LoadedConfig } from "./config.ts";
import { createBaseline, loadBaseline, BaselineError } from "./baseline.ts";
import { changedFiles, ChangedFilesError } from "./changed.ts";
import { SEVERITY_RANK, redactMetadata, type Severity } from "./types.ts";
import { sanitizeReportMetadata } from "./report-metadata.ts";

export const HELP = `manifestsift — Offline security scanner for MCP configs and Agent Skills

Usage:
  manifestsift scan [path] [options]
  manifestsift baseline [path] [--out <file>] [options]

Arguments:
  path            Directory or file to scan (default: current directory)

Scan options:
  --json          Machine-readable JSON output
  --sarif         SARIF 2.1.0 output for GitHub code scanning
  --html <file>   Also write a self-contained HTML report to <file>
  --fail-on       Exit 1 when a finding at/above this severity exists:
                  critical | high | medium | low | never  (default: high,
                  or "failOn" from manifestsift.json)
  --exclude       Comma-separated paths/prefixes/globs to skip (repeatable)
  --config <file> Use this config file instead of discovering
                  manifestsift.json / .manifestsift.json (walked up from path)
  --no-config     Ignore any discovered config file
  --baseline <f>  Suppress findings fingerprinted in this baseline file
                  (default: manifestsift-baseline.json in the scan root,
                  or "baseline" from the config, when present)
  --no-baseline   Do not apply any baseline
  --strict-baseline
                  Exit 1 when the baseline has stale or expired entries
  --changed-only  Scan only files changed vs a git ref (fast CI)
  --ref <ref>     Git ref for --changed-only (default: HEAD)
  -h, --help      Show this help

Baseline options:
  --out <file>    Where to write the baseline
                  (default: manifestsift-baseline.json in the scan root)

Config (manifestsift.json):
  { "rules": { "MS007": false, "MS012": { "severity": "high" } },
    "exclude": ["examples/**"], "failOn": "medium",
    "baseline": "manifestsift-baseline.json", "baselineExpiryDays": 90 }

Inline ignore (reason required, always reported):
  manifestsift-ignore MS007 -- why this is safe here

Fully offline: no network calls, no telemetry, zero runtime dependencies.
Exit codes: 0 = clean / below threshold · 1 = findings at/above threshold
(or strict-baseline failure) · 2 = usage, config, or IO error
`;

const FAIL_ON = ["critical", "high", "medium", "low", "never"];
export const BASELINE_NAME = "manifestsift-baseline.json";

interface ParsedArgs {
  command: string;
  path?: string;
  json: boolean;
  sarif: boolean;
  html?: string;
  failOn?: string;
  excludes: string[];
  configPath?: string;
  noConfig: boolean;
  baselinePath?: string;
  noBaseline: boolean;
  strictBaseline: boolean;
  changedOnly: boolean;
  ref: string;
  out?: string;
}

function parseArgs(args: string[]): ParsedArgs | { error: string } {
  const parsed: ParsedArgs = {
    command: args[0], json: false, sarif: false, excludes: [],
    noConfig: false, noBaseline: false, strictBaseline: false,
    changedOnly: false, ref: "HEAD",
  };
  const valueFlags = new Set([
    "--fail-on", "--exclude", "--html", "--config", "--baseline", "--ref", "--out",
  ]);
  const rest = args.slice(1);
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--json") parsed.json = true;
    else if (arg === "--sarif") parsed.sarif = true;
    else if (arg === "--no-config") parsed.noConfig = true;
    else if (arg === "--no-baseline") parsed.noBaseline = true;
    else if (arg === "--strict-baseline") parsed.strictBaseline = true;
    else if (arg === "--changed-only") parsed.changedOnly = true;
    else if (valueFlags.has(arg)) {
      const value = rest[++i];
      if (value === undefined || value.startsWith("--")) {
        return { error: `Error: ${arg} requires a value` };
      }
      if (arg === "--fail-on") parsed.failOn = value;
      else if (arg === "--exclude") parsed.excludes.push(...value.split(",").map((s) => s.trim()).filter(Boolean));
      else if (arg === "--html") parsed.html = value;
      else if (arg === "--config") parsed.configPath = value;
      else if (arg === "--baseline") parsed.baselinePath = value;
      else if (arg === "--ref") parsed.ref = value;
      else if (arg === "--out") parsed.out = value;
    } else if (arg.startsWith("-")) {
      return { error: `Error: unknown option "${arg}"\n\n${HELP}` };
    } else if (parsed.path === undefined) {
      parsed.path = arg;
    } else {
      return { error: `Error: unexpected extra argument "${arg}" (scan one path at a time)` };
    }
  }
  return parsed;
}

async function exists(path: string): Promise<boolean> {
  try { await access(path); return true; } catch { return false; }
}

async function scanRootDir(path: string): Promise<string> {
  const abs = resolve(path);
  try {
    return (await stat(abs)).isDirectory() ? abs : dirname(abs);
  } catch {
    return abs;
  }
}

export async function run(
  argv: string[],
  rawIo: { log: (s: string) => void; error: (s: string) => void } = console,
): Promise<number> {
  const io = { log: (s: string) => rawIo.log(s), error: (s: string) => rawIo.error(redactMetadata(s)) };
  const args = argv.slice(2);
  if (args.includes("-h") || args.includes("--help")) { io.log(HELP); return 0; }
  if (args[0] !== "scan" && args[0] !== "baseline") { io.error(HELP); return 2; }

  const parsed = parseArgs(args);
  if ("error" in parsed) { io.error(parsed.error); return 2; }
  const path = parsed.path ?? ".";

  if (parsed.json && parsed.sarif) {
    io.error("Error: --json and --sarif are mutually exclusive; pick one output format");
    return 2;
  }
  if (parsed.failOn !== undefined && !FAIL_ON.includes(parsed.failOn)) {
    io.error(`Error: --fail-on must be critical|high|medium|low|never, got "${parsed.failOn}"`);
    return 2;
  }
  if (parsed.command === "baseline" && parsed.changedOnly) {
    io.error("Error: baseline creation requires a full scan. Remove --changed-only.");
    return 2;
  }
  if (parsed.command === "baseline" && (parsed.json || parsed.sarif || parsed.html)) {
    io.error("Error: baseline writes a baseline file; --json/--sarif/--html apply to scan");
    return 2;
  }

  try {
    let loaded: LoadedConfig | null = null;
    if (!parsed.noConfig) {
      loaded = parsed.configPath
        ? await loadConfigFile(parsed.configPath)
        : await loadConfig(path);
    }
    const config = loaded?.config;
    const rootDir = await scanRootDir(path);

    let onlyFiles: string[] | undefined;
    if (parsed.changedOnly) {
      onlyFiles = await changedFiles(path, parsed.ref);
    }

    if (parsed.command === "baseline") {
      const result = await scan(path, { excludes: parsed.excludes, config, onlyFiles });
      const outPath = parsed.out
        ?? (config?.baseline
          ? (isAbsolute(config.baseline) ? config.baseline : join(dirname(loaded!.path), config.baseline))
          : join(rootDir, BASELINE_NAME));
      const baseline = createBaseline(result.findings);
      await writeFile(outPath, `${JSON.stringify(baseline, null, 2)}\n`, "utf8");
      io.log(
        `Wrote ${redactMetadata(outPath)}: ${baseline.entries.length} finding(s) baselined `
        + `from ${result.filesScanned} file(s). Commit it; future scans suppress these `
        + `and fail only on new findings. Re-review entries within ${config?.baselineExpiryDays ?? 90} days.`,
      );
      return 0;
    }

    // Resolve baseline: CLI flag > config > auto-discovered in scan root.
    let baseline;
    if (!parsed.noBaseline) {
      let baselinePath: string | undefined;
      if (parsed.baselinePath) {
        baselinePath = parsed.baselinePath;
      } else if (config?.baseline) {
        baselinePath = isAbsolute(config.baseline)
          ? config.baseline
          : join(dirname(loaded!.path), config.baseline);
      } else if (await exists(join(rootDir, BASELINE_NAME))) {
        baselinePath = join(rootDir, BASELINE_NAME);
      }
      if (baselinePath) baseline = await loadBaseline(baselinePath);
    }

    const result = await scan(path, {
      excludes: parsed.excludes, config, baseline, onlyFiles,
    });

    if (parsed.html) {
      await writeFile(parsed.html, formatHtml(result), "utf8");
    }
    io.log(parsed.sarif ? formatSarif(result)
      : parsed.json ? JSON.stringify(sanitizeReportMetadata(result), null, 2)
      : formatReport(result));
    if (parsed.html && !parsed.json && !parsed.sarif) {
      io.log(`HTML report written to ${redactMetadata(parsed.html)}`);
    }

    if (parsed.strictBaseline && result.baselineWarnings.length > 0) return 1;
    const failOnRaw = parsed.failOn ?? config?.failOn ?? "high";
    if (failOnRaw === "never") return 0;
    const threshold = SEVERITY_RANK[failOnRaw as Severity];
    return result.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold) ? 1 : 0;
  } catch (err) {
    if (err instanceof ConfigError || err instanceof BaselineError || err instanceof ChangedFilesError) {
      io.error(`Error: ${err.message}`);
      return 2;
    }
    io.error(`Error: cannot scan "${path}": ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
}
