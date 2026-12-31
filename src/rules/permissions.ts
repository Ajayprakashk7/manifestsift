import { makeFinding, type Rule } from "../types.ts";

/** Literal JSON string tokens, including escaped quotes and Unicode escapes. */
const jsonString = /"(?:[^"\\\r\n]|\\.)*"/g;
const approvalKeys = new Set(["autoApprove", "alwaysAllow", "auto_approve", "always_allow"]);

// Match a flat JSON string array or a literal boolean true, not substrings
// of tool names, quoted descriptions, or nested expressions.
const approvalValue = /^\s*:\s*(true(?=\s*[,}\]]|\s*$)|\[\s*(?:"(?:[^"\\\r\n]|\\.)*"\s*(?:,\s*"(?:[^"\\\r\n]|\\.)*"\s*)*)?\])/;

export const wildcardToolApproval: Rule = {
  id: "MS017",
  severity: "high",
  title: "Wildcard or blanket automatic tool approval",
  recommendation: "Remove blanket auto-approval; allowlist only specific reviewed low-risk tools and keep confirmation for other actions.",
  kinds: ["mcp-config"],
  check(file) {
    if (file.kind !== "mcp-config") return [];
    const out = [];
    for (const token of file.content.matchAll(jsonString)) {
      let key: string;
      try {
        key = JSON.parse(token[0]);
      } catch {
        continue;
      }
      if (!approvalKeys.has(key)) continue;

      const valueMatch = file.content.slice(token.index + token[0].length).match(approvalValue);
      if (!valueMatch) continue;
      let value: unknown;
      try {
        value = JSON.parse(valueMatch[1]);
      } catch {
        continue;
      }
      if (value !== true && !(Array.isArray(value) && value.includes("*"))) continue;

      const line = file.content.slice(0, token.index).split("\n").length;
      // Never include unrelated tool names, credentials, or entire config lines.
      const evidence = `${JSON.stringify(key)}: ${value === true ? "true" : '["*"]'}`;
      out.push(makeFinding(this, file, line, evidence));
    }
    return out;
  },
};
