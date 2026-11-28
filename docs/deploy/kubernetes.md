# Kubernetes and OpenShift (Helm)

The chart is in `deploy/helm/vulnboard`. It runs one pod with a read-only ClusterRole
(`pods: get, list`), a PVC for the history and the Trivy DB, and as an arbitrary
non-root UID with a read-only root filesystem: it fits OpenShift's `restricted-v2` SCC
without changes.

```bash
helm upgrade --install vulnboard deploy/helm/vulnboard -n vulnboard --create-namespace \
  --set route.enabled=true \
  --set ollama.host=http://ollama.ai.svc:11434
```

The notes printed after the install show how to read the access token and the URL.

## What the chart creates

| Object | |
|---|---|
| Deployment, Service, PVC | the app; `Recreate` because SQLite has one writer |
| ServiceAccount, ClusterRole, ClusterRoleBinding | read-only pod access (not in demo mode) |
| Secret | the access token, generated once and kept on upgrades (`lookup`) |
| ConfigMap | the settings from `values.yaml` |
| Route or Ingress | optional (`route.enabled`, `ingress.enabled`), TLS edge |
| ServiceMonitor, PrometheusRule | metrics and [alerts](../usage/metrics.md#alerts) |
| ConfigMap with the Grafana dashboard | for the Grafana sidecar |

## Values worth setting

```yaml
discovery:
  excludeNamespaces: ["kube-.*", "openshift-.*", "default"]
  teamLabel: app.kubernetes.io/part-of     # ownership: metric label and UI column

scan:
  trivyServer: http://trivy.trivy-system:4954   # DB downloaded once; much faster scans
  registryAuthSecret: vulnboard-pull            # dockerconfigjson for private registries
  extraArgs: ["--db-repository", "registry.local/aquasec/trivy-db:2"]   # air-gapped

sla: {CRITICAL: 7, HIGH: 30, MEDIUM: 90, LOW: 180}

baseOverrides:
  - match: "registry.example.local/java/.*"
    base: "ubi9/openjdk-17-runtime"

auth:
  existingSecret: vulnboard-token   # with Argo CD, which has no Helm lookup

ollama:
  host: http://gpu-box.example:11434
  model: qwen3-coder:30b
```

## Argo CD

Helm's `lookup` returns nothing under Argo CD, so the generated token would change on
every sync. Create the secret yourself (or with Sealed Secrets / External Secrets) and
set `auth.existingSecret`:

```bash
kubectl -n vulnboard create secret generic vulnboard-token --from-literal=token="$(openssl rand -hex 24)"
```

## Private registries

Trivy pulls the images it scans. Give it the same pull secret your apps use:

```bash
kubectl -n vulnboard create secret docker-registry vulnboard-pull \
  --docker-server=registry.example.local --docker-username=… --docker-password=…
```

and set `scan.registryAuthSecret: vulnboard-pull`. On OpenShift, a pull secret from the
cluster (`oc get secret/pull-secret -n openshift-config`) covers the Red Hat registries.

## Sizing

With 90 apps on about 60 images, a cycle takes a few minutes in standalone mode and
well under a minute with a Trivy server. Unchanged digests are not rescanned until
`scan.rescanAfter` (12 h), so most cycles only scan what was redeployed. 512 MiB memory
is enough; standalone Trivy wants up to 2 GiB on large images (the default limit).
