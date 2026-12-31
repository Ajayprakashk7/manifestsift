import { readdir, readFile, stat } from "node:fs/promises";
import { basename, join, relative, sep } from "node:path";
import type { FileKind, ScanFile, ScanResult, Severity } from "./types.ts";
import { rules } from "./rules/index.ts";
import { isExcluded } from "./glob.ts";
import { ruleEnabled, ruleSeverityOverride, type ManifestSiftConfig } from "./config.ts";
import { applyBaseline, type BaselineFile } from "./baseline.ts";
import { applyInlineIgnores } from "./ignore.ts";

const MCP_NAMES = new Set([
  "mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json",
  ".cursor/mcp.json", ".vscode/mcp.json", ".windsurf/mcp.json",
]);
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "coverage", ".next", "vendor"]);
const MAX_BYTES = 1_000_000;

export function classify(relPath: string): FileKind | null {
  const posix = relPath.split(sep).join("/");
  const base = basename(posix);
  if (MCP_NAMES.has(base) || MCP_NAMES.has(posix) || /(^|\/)\.(cursor|vscode|windsurf)\/mcp\.json$/.test(posix)) {
    return "mcp-config";
  }
  if (base === "SKILL.md" || /(^|\/)skills\/[^/]+\/[^/]+\.md$/.test(posix)) return "skill";
  return null;
}

export async function collectFiles(
  root: string, excludes: string[] = [], onlyFiles?: string[],
): Promise<ScanFile[]> {
  const out: ScanFile[] = [];
  const rootStat = await stat(root);
  const only = onlyFiles ? new Set(onlyFiles.map((p) => p.split(sep).join("/"))) : null;

  const consider = async (abs: string) => {
    const rel = relative(rootStat.isDirectory() ? root : join(root, ".."), abs).split(sep).join("/");
    const kind = classify(rel);
    if (!kind || isExcluded(rel, excludes)) return;
    if (only && !only.has(rel)) return;
    const info = await stat(abs);
    if (info.size > MAX_BYTES) throw new Error(`recognized file "${rel}" exceeds the ${MAX_BYTES}-byte scan limit; scan incomplete`);
    out.push({ path: rel, kind, content: await readFile(abs, "utf8") });
  };

  if (!rootStat.isDirectory()) {
    await consider(root);
    return out;
  }
  const walk = async (dir: string): Promise<void> => {
    const entries = (await readdir(dir, { withFileTypes: true }))
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        continue;
      } else if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) await walk(join(dir, entry.name));
      } else if (entry.isFile()) {
        await consider(join(dir, entry.name));
      }
    }
  };
  await walk(root);
  return out.sort((a, b) => a.path.localeCompare(b.path));
}

export interface ScanOptions {
  excludes?: string[];
  config?: ManifestSiftConfig;
  baseline?: BaselineFile;
  baselineExpiryDays?: number;
  onlyFiles?: string[];
  now?: Date;
}

export async function scan(root: string, opts: ScanOptions = {}): Promise<ScanResult> {
  const excludes = [...(opts.config?.exclude ?? []), ...(opts.excludes ?? [])];
  const files = await collectFiles(root, excludes, opts.onlyFiles);
  let findings = files.flatMap((file) =>
    rules
      .filter((rule) => ruleEnabled(opts.config, rule.id))
      .filter((rule) => !rule.kinds || rule.kinds.includes(file.kind))
      .flatMap((rule) => rule.check(file))
      .map((f) => {
        const override = ruleSeverityOverride(opts.config, f.ruleId);
        return override ? { ...f, severity: override } : f;
      }),
  ).sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.ruleId.localeCompare(b.ruleId));

  const warnings: string[] = [];
  for (const file of files) {
    if (file.kind !== "mcp-config") continue;
    try {
      JSON.parse(file.content);
    } catch {
      warnings.push(`${file.path}: not valid JSON — text-scanned anyway; fix the syntax so MCP clients can load it safely.`);
    }
  }

  const ignoreResult = applyInlineIgnores(files, findings);
  findings = ignoreResult.kept;
  warnings.push(...ignoreResult.warnings);

  let suppressed: ScanResult["suppressed"] = [];
  let baselineWarnings: string[] = [];
  if (opts.baseline) {
    // A partial scan cannot establish that an unseen finding is stale.
    const examined = new Set(files.map(file => file.path));
    const baseline = opts.onlyFiles === undefined ? opts.baseline : {
      ...opts.baseline,
      entries: opts.baseline.entries.filter(entry => examined.has(entry.file)),
    };
    const applied = applyBaseline(findings, baseline, {
      now: opts.now,
      expiryDays: opts.baselineExpiryDays ?? opts.config?.baselineExpiryDays,
    });
    findings = applied.kept;
    suppressed = applied.suppressed;
    baselineWarnings = applied.warnings;
  }

  const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) summary[f.severity]++;

  return {
    root, filesScanned: files.length, files: files.map((f) => f.path),
    findings, summary, warnings,
    suppressed, suppressedCount: suppressed.length,
    ignored: ignoreResult.ignored,
    baselineWarnings,
  };
}
