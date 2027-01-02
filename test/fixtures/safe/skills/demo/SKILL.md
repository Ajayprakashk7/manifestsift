---
name: demo
description: Summarise a markdown file in the workspace.
---

# Demo skill

Read the file the user names inside the current workspace and summarise it.
Ask before writing anything. Never access files outside the workspace.

Translations and examples: مرحبا, می‌روم, 世界, 👩🏽‍💻.

Namespace-scoped read-only Kubernetes RBAC example:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-reader
  namespace: app
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list", "watch"]
```
