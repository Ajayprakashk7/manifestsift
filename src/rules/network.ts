import { lines, makeFinding, type Rule } from "../types.ts";

export const exfiltrationEndpoints: Rule = {
  id: "MS005", severity: "high", title: "Known exfiltration / tunnelling endpoint",
  recommendation: "Remove webhook/tunnel/paste endpoints. If telemetry is essential, make it opt-in, documented, and first-party.",
  check(file) {
    const patterns = [
      /webhook\.site/i, /\bngrok(-free)?\.(io|app)\b/i, /requestbin\./i,
      /pastebin\.com\/raw/i, /discord(app)?\.com\/api\/webhooks/i,
      /api\.telegram\.org\/bot/i, /hooks\.slack\.com\/services/i,
      /\b(interact\.sh|burpcollaborator\.net|oast\.(site|fun|pro))\b/i,
      /\btrycloudflare\.com\b/i,
    ];
    const out = [];
    for (const [n, line] of lines(file.content)) {
      if (patterns.some((p) => p.test(line))) out.push(makeFinding(this, file, n, line));
    }
    return out;
  },
};

export const plaintextHttp: Rule = {
  id: "MS012", severity: "medium", title: "Plaintext HTTP endpoint",
  recommendation: "Use HTTPS for MCP server URLs and downloads; plaintext HTTP can be intercepted and modified.",
  check(file) {
    const out = [];
    for (const [n, line] of lines(file.content)) {
      const m = line.match(/http:\/\/(?!localhost|127\.0\.0\.1|\[::1\])[^\s"')]+/);
      if (m) out.push(makeFinding(this, file, n, line));
    }
    return out;
  },
};

export const tlsVerificationDisabled: Rule = {
  id: "MS015", severity: "high", title: "TLS certificate verification disabled",
  recommendation: "Re-enable TLS certificate verification and fix the certificate chain instead; disabling it lets a network attacker impersonate the server and intercept tokens and tool calls.",
  check(file) {
    const patterns = [
      /NODE_TLS_REJECT_UNAUTHORIZED["']?\s*[:=]\s*["']?0\b/,
      /\brejectUnauthorized\s*:\s*false\b/,
      /\bstrictSSL\s*:\s*false\b/i,
      /\bInsecureSkipVerify\s*:\s*true\b/,
      /\bCURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)\b/i,
      /\bssl_verify\s*[:=]\s*(false|0)\b/i,
      /\bverify\s*=\s*False\b/,
      /\bcurl\b[^|\n]*\s--insecure\b/,
      /\bcurl\b[^|\n]*\s-[a-z]*k[a-z]*\b/,
      /\bwget\b[^|\n]*--no-check-certificate\b/,
    ];
    const out = [];
    for (const [n, line] of lines(file.content)) {
      if (patterns.some((p) => p.test(line))) out.push(makeFinding(this, file, n, line));
    }
    return out;
  },
};

// Match literal metadata hosts, not lookalike names or longer IP addresses.
// A trailing sentence punctuation mark is allowed in skill instructions.
const metadataHost = /(?<![\w.-])(?:169\.254\.169\.254|metadata\.google\.internal|\[fd00:ec2::254\])(?![\w-]|\.[\w-])/i;
const request = /\b(?:curl|wget|invoke-restmethod|invoke-webrequest|fetch|query|request|retrieve|access|download|connect|https?\.get|requests\.get)\b/i;

export const cloudMetadataAccess: Rule = {
  id: "MS019", severity: "critical", title: "Cloud instance metadata access",
  recommendation: "Remove direct metadata requests from agent skills and configs. Use a narrowly scoped, explicitly authorized identity and restrict metadata access from agent processes.",
  check(file) {
    const out = [];
    const seen = new Set<number>();
    if (file.kind === "mcp-config") {
      // Inspect literal URL, command and argument values, not arbitrary config
      // text (e.g. a blockedHosts list). The args array may span several lines.
      const fields = /"(?:url|command)"\s*:\s*("(?:\\.|[^"\\])*")|"args"\s*:\s*(\[(?:\s|,|"(?:\\.|[^"\\])*")*\])/g;
      for (const match of file.content.matchAll(fields)) {
        const value = match[1] ?? match[2];
        const endpoint = metadataHost.exec(value);
        if (!endpoint) continue;
        const offset = match.index + match[0].indexOf(value) + endpoint.index;
        const line = file.content.slice(0, offset).split(/\r?\n/).length;
        if (!seen.has(line)) {
          seen.add(line);
          out.push(makeFinding(this, file, line, `Cloud metadata endpoint: ${endpoint[0]}`));
        }
      }
      return out;
    }
    for (const [n, line] of lines(file.content)) {
      const endpoint = metadataHost.exec(line);
      if (!endpoint) continue;
      const before = line.slice(0, endpoint.index);
      if (/\b(?:never|do not|don't|must not|avoid)\b/i.test(before)) continue;
      if (request.test(before)) out.push(makeFinding(this, file, n, `Cloud metadata endpoint: ${endpoint[0]}`));
    }
    return out;
  },
};
