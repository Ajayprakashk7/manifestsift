import type { Rule } from "../types.ts";
import { hardcodedSecret, envSecretPassthrough } from "./secrets.ts";
import { curlPipeShell, shellExecution, destructiveCommands, obfuscatedExecution } from "./shell.ts";
import { broadFilesystemAccess, sensitivePaths } from "./filesystem.ts";
import { exfiltrationEndpoints, plaintextHttp, tlsVerificationDisabled } from "./network.ts";
import { promptInjection } from "./prompt-injection.ts";
import { hiddenUnicode } from "./unicode.ts";
import { dockerHostAccess, rootlessContainerSocket } from "./docker.ts";
import { kubernetesPrivilegeAccess } from "./kubernetes.ts";
import { unpinnedPackage, floatingDockerTag, unpinnedGitUrl } from "./supply-chain.ts";

/** All built-in rules. Add new rules here — see CONTRIBUTING.md ("Adding a rule"). */
export const rules: Rule[] = [
  hardcodedSecret, curlPipeShell, shellExecution, broadFilesystemAccess,
  exfiltrationEndpoints, promptInjection, unpinnedPackage, envSecretPassthrough,
  destructiveCommands, obfuscatedExecution, sensitivePaths, plaintextHttp,
  floatingDockerTag, unpinnedGitUrl, tlsVerificationDisabled, dockerHostAccess, hiddenUnicode, rootlessContainerSocket, kubernetesPrivilegeAccess,
];
