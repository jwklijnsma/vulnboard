# vulnboard

Vulnerability metrics for **every app in your cluster**, grouped by **base image**.

vulnboard finds every image running in Kubernetes/OpenShift, scans each unique digest once with
[Trivy](https://trivy.dev) and splits the findings in two:

- **base layer** (OS packages): fixed by bumping the base image. One bump can clear the same CVE in dozens of apps.
- **app layer** (language dependencies): fixed by the team that owns the app.

It records when each finding first appeared, when a fix became available and when it went away. From that
it reports SLA breaches and mean time to remediate, exposes all of it as Prometheus metrics, and serves a web dashboard.

```
 pods (all namespaces) ──► unique digests ──► trivy (standalone or server) ──► sqlite (lifecycle + trend)
                                                                                   │
                                     web UI  /  JSON API  /  /metrics ◄──────────────┘  ──► Prometheus ─► Grafana + alerts
```

## Quick start

```bash
pip install -e .
VULNBOARD_DEMO=1 VULNBOARD_DB=/tmp/vb.db vulnboard      # 90 fake apps, no cluster or trivy needed
open http://localhost:8080
```

Against a real cluster (uses your kubeconfig, needs `trivy` on PATH):

```bash
VULNBOARD_DB=/tmp/vb.db VULNBOARD_EXCLUDE_NAMESPACES='kube-.*,openshift-.*' vulnboard
```

## Deploy (Helm / OpenShift)

```bash
helm upgrade --install vulnboard deploy/helm/vulnboard -n vulnboard --create-namespace \
  --set route.enabled=true \
  --set scan.registryAuthSecret=vulnboard-pull      # dockerconfigjson secret for private registries
```

The chart creates a read-only ClusterRole (`pods: get, list`), a PVC for history and the Trivy DB,
a ServiceMonitor, a PrometheusRule and a Grafana dashboard ConfigMap (`grafana_dashboard: "1"`).
It runs as an arbitrary non-root UID with a read-only root filesystem, so it works under OpenShift's `restricted-v2` SCC.

With many apps, run Trivy in **server mode** (for example via the Trivy Helm chart) and set `scan.trivyServer`.
The vulnerability DB is then downloaded once and the scanning moves out of this pod. For air-gapped clusters, mirror the DB and pass
`scan.extraArgs: ["--db-repository", "registry.local/aquasec/trivy-db:2"]`.

> Trivy supply-chain note: v0.69.4 (and Docker Hub images 0.69.5/0.69.6) were compromised in March 2026
> (CVE-2026-33634). The Dockerfile pins `TRIVY_VERSION` and verifies the release checksum. Bump it deliberately.

## How base images are detected

In order of precedence:
1. `baseOverrides` regex rules in values (`match` on the image ref → `base`)
2. OCI label `org.opencontainers.image.base.name` (set it in your Dockerfile templates, see below)
3. Red Hat UBI labels (`com.redhat.component` + `version`)
4. OS family and version from Trivy (`alpine:3.19`, `debian:12`, `redhat:9.4`)

For the most precise grouping, set the label in your shared Dockerfile templates:
`LABEL org.opencontainers.image.base.name="registry.access.redhat.com/ubi9/ubi-minimal:9.4"`.

## Metrics

| Metric | Labels | Meaning |
|---|---|---|
| `vulnboard_open_findings` | severity, fixable | open findings (app × CVE × package) |
| `vulnboard_sla_breaches` | severity | fixable findings older than the SLA |
| `vulnboard_mttr_days` | severity | mean time to remediate over the last 30 days, counted from when a fix became available |
| `vulnboard_resolved_findings_30d` | severity | findings fixed in the last 30 days |
| `vulnboard_app_vulnerabilities` | namespace, app, team, severity, layer | per-app open findings, base vs app layer |
| `vulnboard_app_fixable_vulnerabilities` | namespace, app, team, severity | per-app fixable findings |
| `vulnboard_app_sla_breaches` | namespace, app, team, severity | per-app SLA breaches |
| `vulnboard_app_oldest_fixable_age_days` | namespace, app, team, severity | age of the oldest fixable finding |
| `vulnboard_app_risk_score` | namespace, app, team | weighted score (crit 10, high 5, med 2, low 0.5; unfixable ×0.3) |
| `vulnboard_app_base_image_info` | namespace, app, team, base_image | app → base image mapping |
| `vulnboard_app_scan_error` | namespace, app, team | an image of this app failed to scan |
| `vulnboard_base_image_cves` | base_image, severity, fixable | distinct CVEs in the base (OS) layer |
| `vulnboard_base_image_apps` | base_image | apps built on this base |
| `vulnboard_base_image_upgrade_impact` | base_image | weighted fixable base CVEs × apps: where a bump pays off most |
| `vulnboard_cve_affected_apps` | cve, severity, layer, fixable | apps affected by each top critical/high CVE (bounded by `top_cves`) |
| `vulnboard_apps`, `_images`, `_base_images`, `_unique_cves` | | inventory |
| `vulnboard_last_scan_timestamp_seconds`, `_scan_duration_seconds`, `_scan_errors`, `_ready` | | scanner health |

Example queries:

```promql
# teams with the most critical SLA breaches
sort_desc(sum by (team) (vulnboard_app_sla_breaches{severity="CRITICAL"}))
# share of open crit/high that a base-image bump would fix
sum(vulnboard_app_vulnerabilities{layer="base",severity=~"CRITICAL|HIGH"}) / sum(vulnboard_app_vulnerabilities{severity=~"CRITICAL|HIGH"})
```

Alerts shipped in the chart: `VulnboardCriticalSLABreach`, `VulnboardWidespreadFixableCritical`,
`VulnboardBaseImageUpgradeNeeded`, `VulnboardScanStale`, `VulnboardScanErrors`, `VulnboardDown`.

## API

- `GET /api/summary`: everything the dashboard shows
- `GET /api/apps/{namespace}/{app}`: open findings for one app
- `POST /api/scan`: start a scan cycle now
- `GET /metrics`, `/healthz`, `/readyz`

## Configuration

Environment variables (or a YAML file via `VULNBOARD_CONFIG`; the Helm chart writes one):
`VULNBOARD_SOURCE` (kubernetes|static|demo), `VULNBOARD_NAMESPACES`, `VULNBOARD_EXCLUDE_NAMESPACES` (regex, comma-separated),
`VULNBOARD_APP_LABEL`, `VULNBOARD_TEAM_LABEL`, `VULNBOARD_TRIVY_SERVER`, `VULNBOARD_SCAN_INTERVAL`, `VULNBOARD_RESCAN_AFTER`,
`VULNBOARD_CONCURRENCY`, `VULNBOARD_IGNORE_UNFIXED`, `VULNBOARD_SLA_CRITICAL|HIGH|MEDIUM|LOW`, `VULNBOARD_DB`, `VULNBOARD_PORT`.

`source: static` scans a fixed list (`static_images: [{app, namespace, team, image}]`), which is useful for
registry-only images that don't run in a cluster.

## Behaviour worth knowing

- Unique digests are scanned once, even when 20 pods run the same image. An unchanged digest is rescanned after `rescanAfter`, so newly published CVEs show up.
- If an image fails to scan, its previous findings stay open. A registry 401 never counts as a fix.
- Apps that disappear from the cluster are closed as `gone` and are left out of MTTR.
- The SLA clock starts when a fix becomes available, not when the CVE first appears.
