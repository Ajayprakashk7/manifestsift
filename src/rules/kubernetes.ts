import { lines, makeFinding, type Finding, type Rule } from "../types.ts";

const SERVICE_ACCOUNT_TOKEN_RE = /\/(?:var\/)?run\/secrets\/kubernetes\.io\/serviceaccount\/token\b/i;
const CLUSTER_ADMIN_BIND_RE =
  /(?:--clusterrole(?:=|\s+)|\b(?:name|clusterRole)\s*:\s*)["']?cluster-admin["']?(?:\s|$|[,}\]])/i;
const CLUSTER_ADMIN_GRANT_RE =
  /\b(?:create\s+clusterrolebinding|grant|bind|assign)\b[^\n]*\bcluster-admin\b/i;
const INLINE_WILDCARD_RBAC_RE =
  /\b(?:verbs|resources|apiGroups)\s*:\s*\[\s*(?:[^\]]*,\s*)?(?:["']\*["']|\*)\s*(?:,|\])/i;
const KUBECTL_WILDCARD_RE =
  /\bkubectl\s+create\s+(?:cluster)?role\b[^\n]*--(?:verb|resource)=(?:["']\*["']|\*)(?:\s|$)/i;
const RBAC_CONTEXT_RE =
  /\b(?:rbac\.authorization\.k8s\.io|ClusterRole|ClusterRoleBinding|RoleBinding|apiGroups|resources|verbs)\b/;
const RBAC_LIST_KEY_RE = /^(\s*)(?:-\s+)?(verbs|resources|apiGroups)\s*:\s*$/i;
const YAML_WILDCARD_ITEM_RE = /^(\s*)-\s*(?:["']\*["']|\*)\s*(?:#.*)?$/;

/**
 * Flags Kubernetes service-account token reads, cluster-admin bindings, and
 * wildcard RBAC rules (MS026).
 */
export const kubernetesPrivilegeAccess: Rule = {
  id: "MS026",
  severity: "critical",
  title: "Kubernetes service-account token or cluster-admin privilege access",
  recommendation:
    "Avoid reading mounted Kubernetes service-account tokens, binding cluster-admin, or granting wildcard RBAC permissions; use a dedicated namespace-scoped ServiceAccount and Role with minimal verbs and resources.",
  check(file) {
    const out: Finding[] = [];
    const hasRbacContext = RBAC_CONTEXT_RE.test(file.content);
    let activeListIndent: number | null = null;

    for (const [n, line] of lines(file.content)) {
      if (SERVICE_ACCOUNT_TOKEN_RE.test(line)) {
        out.push(makeFinding(this, file, n, line));
        activeListIndent = null;
        continue;
      }
      if (CLUSTER_ADMIN_BIND_RE.test(line) || CLUSTER_ADMIN_GRANT_RE.test(line)) {
        out.push(makeFinding(this, file, n, line));
        activeListIndent = null;
        continue;
      }
      if (KUBECTL_WILDCARD_RE.test(line) || (hasRbacContext && INLINE_WILDCARD_RBAC_RE.test(line))) {
        out.push(makeFinding(this, file, n, line));
        activeListIndent = null;
        continue;
      }

      if (hasRbacContext) {
        const keyMatch = RBAC_LIST_KEY_RE.exec(line);
        if (keyMatch) {
          activeListIndent = keyMatch[1].length;
          continue;
        }
        if (activeListIndent !== null) {
          const trimmed = line.trim();
          if (!trimmed || trimmed.startsWith("#")) continue;
          const indent = line.length - line.trimStart().length;
          const itemMatch = YAML_WILDCARD_ITEM_RE.exec(line);
          if (itemMatch && indent >= activeListIndent) {
            out.push(makeFinding(this, file, n, line));
            continue;
          }
          if (indent < activeListIndent || !trimmed.startsWith("-")) {
            activeListIndent = null;
          }
        }
      }
    }
    return out;
  },
};
