# vulnboard

**Vulnerability metrics for every app in your cluster, grouped by base image.**
vulnboard finds every image running in Kubernetes or OpenShift, scans each unique
digest once with [Trivy](https://trivy.dev), and splits the findings into the
**base layer** (OS packages, fixed by one base image bump for every app on it) and
the **app layer** (dependencies, fixed by the team that owns the app). It tracks
when each finding appeared, when a fix became available and when it went away, so
it can report SLA breaches and time to fix.

Everything runs on your own hardware: Trivy, the dashboard, Prometheus metrics and a
local Ollama model that writes remediation plans. No data leaves your network.

<div class="grid cards" markdown>

-   :material-rocket-launch: **[Quick start](getting-started/quickstart.md)**

    Try it with demo data in one command, then point it at your cluster.

-   :material-monitor-dashboard: **[Web UI](usage/web-ui.md)**

    Overview, base images ranked by upgrade impact, apps, CVEs, and a plan per base image and app.

-   :material-chart-line: **[Metrics and alerts](usage/metrics.md)**

    Prometheus metrics, a Grafana dashboard and alert rules, all in the Helm chart.

-   :material-robot: **[Advice from Ollama](usage/advice.md)**

    A local model turns the scan data into a remediation plan with a Dockerfile change.

</div>

[![The vulnboard overview](assets/screenshots/overview.png){ loading=lazy }](assets/screenshots/overview.png)

## What it answers

| Question | Where |
|---|---|
| Which base image bump clears the most risk? | **Upgrade impact** on the base images page, `vulnboard_base_image_upgrade_impact` |
| Which apps are past their SLA, and by how much? | Apps page, `vulnboard_app_sla_breaches`, the `VulnboardCriticalSLABreach` alert |
| How fast do we fix things? | MTTR per severity over 30 days, `vulnboard_mttr_days` |
| Is this CVE everywhere? | CVEs page, `vulnboard_cve_affected_apps` |
| Is it the base image or the app's own dependencies? | Every count is split into `layer="base"` and `layer="app"` |
| Who owns it? | The team label on every app (`app.kubernetes.io/part-of` by default) |
| What exactly do we change? | The quick plan and the Ollama advice on every base image and app page |

## How it fits together

```mermaid
flowchart LR
  pods[Pods in all namespaces] --> d[unique image digests]
  d --> t[Trivy<br/>standalone or server]
  t --> s[(SQLite<br/>lifecycle + trend)]
  s --> ui[Web UI + API]
  s --> m[/metrics/]
  m --> p[Prometheus] --> g[Grafana + alerts]
  ui --> o[local Ollama<br/>remediation advice]
```

vulnboard is a sibling of [helmreview](https://jwklijnsma.github.io/helmreview/) and
ansreview: the same layout, web UI, container and service setup, and releases.
