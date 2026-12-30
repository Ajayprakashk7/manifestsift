import { lines, makeFinding, type Rule } from "../types.ts";

type Token = { value: string; line: number; quoted?: boolean };
type Command = { command?: string; args?: Token[] };

function isDocker(command: string): boolean {
  return /^(?:.*[\/\\])?docker(?:\.exe)?$/i.test(command);
}

// Keep command and args in the same JSON object, even when args come first.
// A stack also handles fragments of malformed MCP JSON without joining servers.
function configCommands(content: string): Command[] {
  const tokens: Token[] = [];
  for (const [line, raw] of lines(content)) {
    for (const match of raw.matchAll(/"(?:\\.|[^"\\])*"|[{}\[\],:]|[^\s{}\[\],:]+/g)) {
      const value = match[0];
      if (value.startsWith('"')) {
        try {
          tokens.push({ value: JSON.parse(value) as string, line, quoted: true });
        } catch {
          // Invalid JSON is text-scanned where the remaining fields are clear.
        }
      } else tokens.push({ value, line });
    }
  }
  const stack: Command[] = [{}];
  const commands: Command[] = [];
  const finish = (frame: Command | undefined) => { if (frame?.command && frame.args) commands.push(frame); };
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (!token.quoted && token.value === "{") {
      stack.push({});
    } else if (!token.quoted && token.value === "}" && stack.length > 1) {
      finish(stack.pop());
    } else if (token.quoted && tokens[i + 1]?.value === ":" && !tokens[i + 1].quoted) {
      const frame = stack[stack.length - 1];
      if (token.value === "command" && tokens[i + 2]?.quoted) {
        frame.command = tokens[i + 2].value;
        i += 2;
      } else if (token.value === "args" && tokens[i + 2]?.value === "[" && !tokens[i + 2].quoted) {
        const args: Token[] = [];
        let j = i + 3;
        while (j < tokens.length && (tokens[j].quoted || tokens[j].value === ",")) {
          if (tokens[j].quoted) args.push(tokens[j]);
          j++;
        }
        if (tokens[j]?.value === "]" && !tokens[j].quoted) {
          frame.args = args;
          i = j;
        }
      }
    }
  }
  stack.forEach(finish);
  return commands;
}

// Match explicit literal Docker command lines, including inline code and
// backslash continuations. We do not evaluate shell syntax or variables.
function skillCommands(content: string, firstLine = 1): Command[] {
  const commands: Command[] = [];
  let tokens: Token[] = [];
  for (const [line, raw] of lines(content)) {
    const continued = /\\\s*$/.test(raw);
    const part = continued ? raw.replace(/\\\s*$/, "") : raw;
    for (const match of part.matchAll(/[;&|`]+|(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s"'`;&|]+)+/g)) {
      const value = match[0].replace(/"((?:\\.|[^"\\])*)"|'([^']*)'/g, (_match, double, single) => double ?? single);
      tokens.push({ value, line: line + firstLine - 1 });
    }
    if (continued) continue;
    for (let i = 0; i < tokens.length; i++) {
      if (!isDocker(tokens[i].value)) continue;
      const previous = tokens[i - 1]?.value;
      if (previous && !/^(?:run|execute|use|sudo|\$|[;&|`]+)$/i.test(previous)) continue;
      let end = i + 1;
      while (end < tokens.length && !/^[;&|`]+$/.test(tokens[end].value)) end++;
      commands.push({ command: tokens[i].value, args: tokens.slice(i + 1, end) });
      i = end - 1;
    }
    tokens = [];
  }
  return commands;
}

function socketPath(value: string): boolean {
  const path = value.replace(/\\/g, "/");
  return path === "/var/run/docker.sock" || path === "/run/docker.sock" ||
    /^\/\/\.\/pipe\/docker_engine$/i.test(path);
}

// The source, not the in-container destination, determines whether the host
// Docker socket is exposed. Docker supports both short and long mount syntax.
function socketVolume(value: string): boolean {
  return socketPath(value.split(":")[0]);
}

function socketMount(value: string): boolean {
  return value.split(",").some((field) => {
    const match = field.match(/^(?:source|src)=(.+)$/);
    return match !== null && socketPath(match[1]);
  });
}

const GLOBAL_VALUE_OPTIONS = new Set(["--config", "--context", "-c", "--host", "-H", "--log-level", "-l", "--tlscacert", "--tlscert", "--tlskey"]);

const VALUE_OPTIONS = new Set([
  "-e", "--env", "--env-file", "-l", "--label", "--label-file", "--name",
  "-p", "--publish", "-w", "--workdir", "-u", "--user", "--entrypoint",
  "--platform", "--pull", "--restart", "--network-alias", "--ip", "--ip6",
  "--hostname", "-h", "--add-host", "--dns", "--dns-search", "--dns-option",
  "--cap-add", "--cap-drop", "--security-opt", "--device", "--memory", "-m",
  "--cpus", "--log-driver", "--log-opt", "--health-cmd", "--health-interval",
  "--health-timeout", "--health-retries", "--stop-signal", "--stop-timeout",
  "--expose", "--gpus", "--ulimit", "--shm-size", "--memory-swap", "--cpuset-cpus",
  "--cpu-shares", "--pids-limit", "--group-add", "--device-cgroup-rule",
  "--userns", "--pid", "--ipc", "--tmpfs", "--volume-driver",
  // Value-taking options from Docker's run/create reference. A separate
  // argument is not the image name: keep scanning the options that follow it.
  "--runtime", "--annotation", "-a", "--attach", "--blkio-weight", "--blkio-weight-device",
  "--cgroup-parent", "--cgroupns", "--cidfile", "--cpu-count", "--cpu-percent",
  "--cpu-period", "--cpu-quota", "--cpu-rt-period", "--cpu-rt-runtime", "-c", "--cpuset-mems",
  "--detach-keys", "--device-read-bps", "--device-read-iops", "--device-write-bps",
  "--device-write-iops", "--domainname", "--health-start-interval", "--health-start-period",
  "--io-maxbandwidth", "--io-maxiops", "--isolation", "--link", "--link-local-ip",
  "--mac-address", "--memory-reservation", "--memory-swappiness", "--oom-score-adj",
  "--storage-opt", "--sysctl", "--umask", "--uts", "--volumes-from",
  // Legacy option, hidden by newer Docker CLI versions but still seen in configs.
  "--kernel-memory",
]);

export const dockerHostAccess: Rule = {
  id: "MS018", severity: "critical", title: "Docker container disables isolation or mounts the daemon socket",
  recommendation: "Remove privileged mode, use an isolated network, and never mount the Docker daemon socket into an agent container. Grant only the narrowly scoped access it needs.",
  kinds: ["mcp-config", "skill"],
  check(file) {
    const out = [];
    const commands = file.kind === "mcp-config" ? configCommands(file.content) : skillCommands(file.content);
    if (file.kind === "mcp-config") {
      for (const { command, args } of [...commands]) {
        if (!command || !args || !/^(?:.*[\/\\])?(?:bash|sh|zsh|pwsh|powershell|cmd)(?:\.exe)?$/i.test(command)) continue;
        const index = args.findIndex((arg) => /^(?:-c|-lc|-command|\/c)$/i.test(arg.value));
        const script = index >= 0 ? args[index + 1] : undefined;
        if (script) commands.push(...skillCommands(script.value, script.line));
      }
    }
    for (const { command, args } of commands) {
      if (!command || !isDocker(command) || !args) continue;
      let start = 0;
      while (args[start]?.value.startsWith("-") && args[start].value !== "--") {
        const global = args[start++].value;
        if (!global.includes("=") && GLOBAL_VALUE_OPTIONS.has(global)) start++;
      }
      if (args[start]?.value === "container") start++;
      if (!["run", "create"].includes(args[start]?.value)) continue;
      // Docker options precede the image. Arguments after it belong to the
      // program inside the container, not to Docker itself.
      for (let i = start + 1; i < args.length; i++) {
        const token = args[i];
        if (!token.value.startsWith("-") || token.value === "--") break;
        const [flag, ...rest] = token.value.split("=");
        const inline = rest.length ? rest.join("=") : undefined;
        if (flag === "--privileged" || flag === "--use-api-socket") {
          if (inline === undefined || /^(?:true|t|1)$/i.test(inline))
            out.push(makeFinding(this, file, token.line, flag));
        } else if (["--network", "--net", "--volume", "-v", "--mount"].includes(flag) || /^-v[^=-]/.test(flag)) {
          const option = flag.startsWith("-v") && flag !== "--volume" ? "-v" : flag;
          const value = flag !== option ? token.value.slice(2) : inline ?? args[++i]?.value ?? "";
          if ((option === "--network" || option === "--net") && value === "host")
            out.push(makeFinding(this, file, token.line, `${option} host`));
          if (((option === "-v" || option === "--volume") && socketVolume(value)) ||
              (option === "--mount" && socketMount(value))) {
            // Report the unsafe source without echoing environment values or
            // arbitrary destination paths from the manifest.
            out.push(makeFinding(this, file, token.line, `${option} Docker daemon socket`));
          }
        } else if (inline === undefined && VALUE_OPTIONS.has(flag)) i++;
      }
    }
    return out;
  },
};
