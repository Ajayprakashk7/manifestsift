import { lines, makeFinding, type Rule } from "../types.ts";

export const unpinnedPackage: Rule = {
  id: "MS007", severity: "medium", title: "Unpinned package executed via npx/uvx/pipx",
  recommendation: "Pin an exact version (e.g. package@1.2.3) so a compromised or breaking release cannot silently run with agent privileges.",
  check(file) {
    const out = [];
    // "npx", "-y", "some-package"  |  npx -y some-package@latest  |  uvx some-package
    const re = /\b(npx|uvx|pipx|bunx|pnpm\s+dlx|yarn\s+dlx)\b\s+(?:-y\s+|--yes\s+)?["']?(@?[a-zA-Z0-9._/-]+(?:@[a-zA-Z0-9._-]+)?)/g;
    // MCP configs split command/args: "command": "npx", "args": ["-y", "pkg@latest"]
    const argsRe = /["']-y["']\s*,\s*["'](@?[a-zA-Z0-9._/-]+(?:@[a-zA-Z0-9._-]+)?)["']/g;
    const latestRe = /["'](@?[a-zA-Z0-9._/-]+@latest)["']/g;
    for (const [n, line] of lines(file.content)) {
      const seen = new Set<string>();
      const matches = [...line.matchAll(re), ...line.matchAll(argsRe), ...line.matchAll(latestRe)]
        .filter((m) => { const k = m[2] ?? m[1]; if (seen.has(k)) return false; seen.add(k); return true; });
      for (const m of matches) {
        const pkg = m[2] ?? m[1];
        // git+https specs are covered by MS014, which can tell a pinned
        // commit/tag from an unpinned one. Do not double-flag them here.
        if (pkg === "git" && /git\+https:\/\//i.test(line.slice(m.index, m.index + 48))) continue;
        const version = pkg.startsWith("@")
          ? pkg.split("@")[2]           // @scope/name@version
          : pkg.split("@")[1];          // name@version
        const pinned = version && /^\d+\.\d+\.\d+/.test(version);
        if (!pinned) out.push(makeFinding(this, file, n, line));
      }
    }
    return out;
  },
};

// A ref counts as pinned only when it is recognisably a commit SHA or a
// full release tag. Branch names, HEAD, moving tags such as v1, and semver
// ranges are treated as unpinned because they can move under the operator.
const PINNED_REF = /^(?:[0-9a-f]{7,40}|v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)$/i;

function isPinnedGitUrl(raw: string): boolean {
  const url = raw.replace(/[.,;)\]}]+$/, "");
  const hash = url.indexOf("#");
  const fragment = hash >= 0 ? url.slice(hash + 1).split("&")[0] : "";
  if (/^semver:/i.test(fragment)) return PINNED_REF.test(fragment.slice("semver:".length).replace(/^=/, ""));
  if (/^commit=/i.test(fragment)) return /^[0-9a-f]{7,40}$/i.test(fragment.slice("commit=".length));
  if (PINNED_REF.test(fragment)) return true;
  // pip/uv style: git+https://host/repo.git@<ref>#egg=name
  const beforeFragment = hash >= 0 ? url.slice(0, hash) : url;
  try {
    const parsed = new URL(beforeFragment.split("?")[0].slice("git+".length));
    const at = parsed.pathname.lastIndexOf("@");
    if (at >= 0) return PINNED_REF.test(decodeURIComponent(parsed.pathname.slice(at + 1)));
  } catch {
    return false;
  }
  return false;
}

export const unpinnedGitUrl: Rule = {
  id: "MS014", severity: "medium", title: "MCP server launched from unpinned git URL",
  recommendation: "Pin the MCP server to an immutable commit SHA where possible, or a reviewed release tag at minimum, so upstream changes cannot silently run with agent privileges.",
  kinds: ["mcp-config"],
  check(file) {
    const out = [];
    const re = /git\+https:\/\/[^\s"'`<>]+/gi;
    for (const [n, line] of lines(file.content)) {
      const seen = new Set<string>();
      for (const m of line.matchAll(re)) {
        const url = m[0].replace(/[.,;)\]}]+$/, "");
        if (seen.has(url)) continue;
        seen.add(url);
        if (!isPinnedGitUrl(url)) {
          const evidence = line.replace(/(git\+https:\/\/)[^/@\s"']+@/gi, "$1[redacted]@");
          out.push(makeFinding(this, file, n, evidence));
        }
      }
    }
    return out;
  },
};

export const floatingDockerTag: Rule = {
  id: "MS013", severity: "low", title: "Docker image without pinned tag/digest",
  recommendation: "Pin MCP server images by version tag or digest, not :latest / implicit latest.",
  kinds: ["mcp-config"],
  check(file) {
    const out = [];
    for (const [n, line] of lines(file.content)) {
      if (/\bdocker\b/.test(line) && /["'][a-z0-9._/-]+(:latest)?["']/.test(line)
          && !/:[0-9]+\.[0-9]+/.test(line) && !/@sha256:/.test(line)
          && /\brun\b/.test(file.content)) {
        out.push(makeFinding(this, file, n, line));
      }
    }
    return out;
  },
};
