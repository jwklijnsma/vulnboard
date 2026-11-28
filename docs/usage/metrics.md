# Metrics, Grafana and alerts

`GET /metrics` returns Prometheus text format, rendered from the latest scan on every
scrape, so apps and base images that are gone simply disappear. The full list is in
[Metrics](../reference/metrics.md).

## Prometheus

With the Helm chart, the `ServiceMonitor` is on by default (`serviceMonitor.enabled`).
Scraping every 5 minutes is plenty: the numbers change once per scan cycle. On
OpenShift, user-workload monitoring picks it up once enabled for the namespace.

By hand:

```yaml
scrape_configs:
  - job_name: vulnboard
    scrape_interval: 5m
    static_configs:
      - targets: ["vulnboard.example:8080"]
```

## Useful queries

```promql
# fixable critical + high, per team
sum by (team) (vulnboard_app_fixable_vulnerabilities{severity=~"CRITICAL|HIGH"})

# share of crit/high that a base image bump would fix
sum(vulnboard_app_vulnerabilities{layer="base",severity=~"CRITICAL|HIGH"})
  / sum(vulnboard_app_vulnerabilities{severity=~"CRITICAL|HIGH"})

# teams with the most critical SLA breaches
sort_desc(sum by (team) (vulnboard_app_sla_breaches{severity="CRITICAL"}))

# the base image to bump first
topk(1, vulnboard_base_image_upgrade_impact)

# trend over a quarter
sum by (severity) (avg_over_time(vulnboard_open_findings[1d]))
```

## Grafana

The chart ships a dashboard as a ConfigMap with the label `grafana_dashboard: "1"`
(`grafanaDashboard.enabled`), which the Grafana sidecar loads. Without the sidecar,
import `deploy/helm/vulnboard/dashboards/vulnboard.json`. It has the headline stats,
open findings and SLA breaches over time, the upgrade impact per base image, CVEs per
base image, apps by risk and the most widespread CVEs, with a data source picker.

## Alerts

The chart's `PrometheusRule` (`prometheusRule.enabled`):

| Alert | Fires when |
|---|---|
| `VulnboardCriticalSLABreach` | an app has fixable criticals past the SLA, for 1 h |
| `VulnboardWidespreadFixableCritical` | a fixable critical CVE hits `prometheusRule.widespreadCriticalApps` (5) apps or more |
| `VulnboardBaseImageUpgradeNeeded` | a base image used by 3+ apps has fixable criticals, for 24 h |
| `VulnboardScanStale` | no scan cycle finished in 3 × `scan.interval` |
| `VulnboardScanErrors` | images failed to scan for a whole interval (registry auth, Trivy DB) |
| `VulnboardDown` | no completed scan or no scrape for 2 h |

Route them with the `team` label to the team that owns the app.
