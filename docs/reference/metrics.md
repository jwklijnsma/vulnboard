# Metrics

All gauges, rendered from the latest scan cycle on each scrape. Severities are the
configured ones (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW` by default). A **finding** is one
app × CVE × package; a **distinct CVE** counts a CVE once.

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
| `vulnboard_apps`, `vulnboard_images`, `vulnboard_base_images`, `vulnboard_unique_cves` | | inventory |
| `vulnboard_last_scan_timestamp_seconds`, `vulnboard_scan_duration_seconds`, `vulnboard_scan_errors`, `vulnboard_ready` | | scanner health |
| `vulnboard_sla_days` | severity | the configured SLA |

## Cardinality

Per-app metrics carry `namespace`, `app`, `team` and `severity` (and `layer`): with 90
apps that is about 2,500 series in total. `vulnboard_cve_affected_apps` only holds the
critical and high CVEs among the top `top_cves` (50), so it stays small too.

## Definitions

- **Fixable**: Trivy reports a fixed version.
- **SLA breach**: a fixable finding older than `sla_days` for its severity, counted
  from when the fix became available (or from first seen, if it was fixable then).
- **MTTR**: mean days from fix available to the finding disappearing, for findings
  fixed in the last 30 days. Apps that disappeared from the cluster don't count.
- **Risk score**: per open finding the severity weight (`risk_weights`), × 0.3 when it
  has no fix.
- **Upgrade impact**: per base image the weighted fixable OS-layer CVEs × apps on it.
