import { lines, makeFinding, type Rule } from "../types.ts";

const nonLatinLetter = (char: string): boolean => /[\p{Letter}\p{Mark}]/u.test(char) && !/\p{Script=Latin}/u.test(char) && char !== "";
// RGI subdivision flag emoji contain tags legitimately (England, Scotland, Wales).
const subdivisionFlags = /\u{1F3F4}\u{E0067}\u{E0062}(?:\u{E0065}\u{E006E}\u{E0067}|\u{E0073}\u{E0063}\u{E0074}|\u{E0077}\u{E006C}\u{E0073})\u{E007F}/gu;

function hiddenCodes(text: string, atFileStart: boolean): Set<string> {
  // Ignore a file's UTF-8 BOM, but not a zero-width no-break space inside text.
  if (atFileStart && text.startsWith("\uFEFF")) text = text.slice(1);
  const chars = Array.from(text.replace(subdivisionFlags, ""));
  const codes = new Set<string>();
  for (let i = 0; i < chars.length; i++) {
    const char = chars[i];
    if (/[\u202A-\u202E\u2066-\u2069\u2060\uFEFF\u{E0000}-\u{E007F}]/u.test(char)) {
      codes.add(char);
    } else if (/[\u200B-\u200D]/u.test(char)) {
      // Non-Latin scripts legitimately use word-break and joining controls.
      const before = chars[i - 1] ?? "";
      const after = chars[i + 1] ?? "";
      if (nonLatinLetter(before) && nonLatinLetter(after)) continue;
      // Ordinary pictographic ZWJ sequences are not hidden instruction text.
      if (char === "\u200D" &&
          /(?:\p{Extended_Pictographic}|\p{Emoji_Modifier})\uFE0F?$/u.test(chars.slice(Math.max(0, i - 2), i).join("")) &&
          /\p{Extended_Pictographic}/u.test(after)) continue;
      codes.add(char);
    }
  }
  return codes;
}

export const hiddenUnicode: Rule = {
  id: "MS021", severity: "high", title: "Hidden Unicode controls in skill/config",
  recommendation: "Review the reported line with Unicode controls made visible; remove unintended invisible text and bidirectional controls before trusting the manifest.",
  check(file) {
    const out = [];
    for (const [n, line] of lines(file.content)) {
      const codes = new Set<string>();
      const raw = file.kind === "mcp-config"
        // Inspect decoded strings once: mixed escaped/literal emoji can look
        // like a stray joiner in raw JSON even when the decoded text is safe.
        ? line.replace(/"(?:\\.|[^"\\])*"/g, (token) => {
            try {
              for (const char of hiddenCodes(JSON.parse(token), false)) codes.add(char);
              return " ";
            } catch { return token; } // Malformed text still gets scanned.
          })
        : line;
      for (const char of hiddenCodes(raw, n === 1)) codes.add(char);
      if (codes.size) {
        // Never copy invisible or bidi controls into the rendered evidence.
        const evidence = [...codes].map((char) => `U+${char.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`).join(", ");
        out.push(makeFinding(this, file, n, `Hidden Unicode controls: ${evidence}`));
      }
    }
    return out;
  },
};
