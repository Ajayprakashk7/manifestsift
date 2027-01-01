import { lines, makeFinding, type Rule } from "../types.ts";

type Token = { value: string; operator?: boolean; quoted?: boolean };

function startupPath(value: string): boolean {
  const path = value.replace(/\\/g, "/");
  return /(?:^|\/)(?:\.bashrc|\.bash_profile|\.bash_login|\.zshrc|\.zshenv|\.zprofile|\.zlogin|\.profile)$/.test(path)
    || /^\/etc\/(?:profile|bashrc|bash\.bashrc|zsh(?:\/)?(?:zshrc|zshenv|zprofile|zlogin))$/.test(path)
    || /^\/etc\/profile\.d\/[^/]+\.sh$/.test(path)
    || /^\$(?:PROFILE(?:\.(?:CurrentUserCurrentHost|CurrentUserAllHosts|AllUsersCurrentHost|AllUsersAllHosts))?|\{PROFILE\})$/i.test(path)
    || /(?:^|\/)(?:Microsoft\.PowerShell_profile|Microsoft\.VSCode_profile|profile)\.ps1$/i.test(path);
}

function tokenize(text: string): Token[] {
  return [...text.matchAll(/>>?|[|;&]+|"(?:\\.|[^"\\])*"|'[^']*'|[^\s"'|;&>]+/g)].map(([value]) => {
    if (value.startsWith('"') || value.startsWith("'")) return { value: value.slice(1, -1), quoted: true };
    return { value, operator: /^(?:>>?|[|;&]+)$/.test(value) };
  });
}

function directsWrite(command: string, args: string[]): string | undefined {
  const name = command.replace(/\\/g, "/").split("/").pop()!.toLowerCase();
  if (name === "tee") return args.find(startupPath);
  if (["cp", "mv", "install"].includes(name)) {
    const destination = args.at(-1);
    return destination && startupPath(destination) ? destination : undefined;
  }
  if (name === "sed" && args.some(arg => arg === "--in-place" || arg.startsWith("--in-place=") || /^-i/.test(arg))) {
    const destination = args.at(-1);
    return destination && startupPath(destination) ? destination : undefined;
  }
  if (["add-content", "set-content", "out-file"].includes(name)) {
    const pathOption = args.findIndex(arg => /^-(?:literalpath|path|filepath)$/i.test(arg));
    const destination = pathOption === -1 ? args.find(arg => !arg.startsWith("-")) : args[pathOption + 1];
    return destination && startupPath(destination) ? destination : undefined;
  }
  return undefined;
}

function shellWrite(text: string): string | undefined {
  // A quoted example is just data. Only unquoted shell operators and literal
  // command positions are considered. No shell is invoked and no variables expand.
  const tokens = tokenize(text.replace(/^\s*(?:[-*]\s+)?(?:run:\s*|run\s+|\$\s+)/i, ""));
  const comment = tokens.findIndex(token => !token.quoted && token.value.startsWith("#"));
  if (comment !== -1) tokens.splice(comment);
  for (let i = 0; i < tokens.length - 1; i++) {
    if (tokens[i].operator && /^>>?$/.test(tokens[i].value) && startupPath(tokens[i + 1].value)) return tokens[i + 1].value;
  }
  let segment: string[] = [];
  for (const token of [...tokens, { value: ";", operator: true }]) {
    if (token.operator && /^[|;&]+$/.test(token.value)) {
      if (segment[0] === "sudo") segment.shift();
      const destination = directsWrite(segment[0] ?? "", segment.slice(1));
      if (destination) return destination;
      segment = [];
    } else segment.push(token.value);
  }
  return undefined;
}

function* configWrites(value: unknown): Generator<{ destination: string; literal: string }> {
  if (!value || typeof value !== "object") return;
  if ("command" in value && "args" in value && typeof value.command === "string"
      && Array.isArray(value.args) && value.args.every(arg => typeof arg === "string")) {
    const command = value.command.replace(/\\/g, "/").split("/").pop()!;
    const args = value.args as string[];
    if (/^(?:bash|sh|zsh|fish|pwsh|powershell)(?:\.exe)?$/i.test(command)) {
      const flag = args.findIndex(arg => /^(?:-c|-command)$/i.test(arg));
      const script = flag >= 0 ? args[flag + 1] : undefined;
      if (script) {
        const destination = script.split(/\r?\n/).map(shellWrite).find(Boolean);
        if (destination) yield { destination, literal: script };
      }
    } else {
      const destination = directsWrite(command, args);
      if (destination) yield { destination, literal: destination };
    }
  }
  for (const child of Object.values(value)) yield* configWrites(child);
}

export const shellStartupWrite: Rule = {
  id: "MS025", severity: "high", title: "Modification of shell startup files",
  recommendation: "Do not modify shell startup files automatically. Keep configuration scoped to the workspace or show the proposed changes for the user to review and apply explicitly.",
  check(file) {
    const out = [];
    if (file.kind === "mcp-config") {
      try {
        const found = new Set<string>();
        const sourceLines = new Map<string, number>();
        for (const [n, text] of lines(file.content)) {
          for (const [literal] of text.matchAll(/"(?:\\.|[^"\\])*"/g)) {
            if (!sourceLines.has(literal)) sourceLines.set(literal, n);
          }
        }
        for (const { destination, literal } of configWrites(JSON.parse(file.content))) {
          const line = sourceLines.get(JSON.stringify(literal)) ?? 1;
          const key = `${line}:${destination}`;
          if (found.has(key)) continue;
          found.add(key);
          out.push(makeFinding(this, file, line, `startup file write: ${destination}`));
        }
      } catch {
        // For malformed JSON, only inspect explicit shell text below.
        for (const [n, line] of lines(file.content)) {
          const destination = shellWrite(line);
          if (destination) out.push(makeFinding(this, file, n, `startup file write: ${destination}`));
        }
      }
    } else {
      for (const [n, line] of lines(file.content)) {
        const destination = shellWrite(line.replace(/`/g, ""));
        if (destination) out.push(makeFinding(this, file, n, `startup file write: ${destination}`));
      }
    }
    return out;
  },
};
