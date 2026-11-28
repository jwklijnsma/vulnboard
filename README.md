# vulnboard

[![Docker](https://github.com/jwklijnsma/vulnboard/actions/workflows/docker.yml/badge.svg)](https://github.com/jwklijnsma/vulnboard/actions/workflows/docker.yml)
[![Docs](https://github.com/jwklijnsma/vulnboard/actions/workflows/docs.yml/badge.svg)](https://jwklijnsma.github.io/vulnboard/)

Vulnerability metrics for **every app in your cluster**, grouped by **base image**, all
running on your own hardware:

1. **Trivy** scans every image that runs in Kubernetes or OpenShift, once per unique
   digest, and vulnboard splits the findings into the **base layer** (OS packages, fixed
   by one base image bump for every app on it) and the **app layer** (dependencies,
   fixed by the team that owns the app).
2. **The history** of every finding: first seen, fix available, fixed. From that come
   SLA breaches, mean time to remediate and a trend, as a dashboard and as
   **Prometheus metrics** with a Grafana dashboard and alert rules.
3. **A local Ollama model** turns the scan data of a base image or an app into a
   remediation plan: which base to move to, the steps, a Dockerfile change. It only
   gets the scan facts and is told not to invent CVEs or versions.

No data leaves your network.

📖 **Documentation: <https://jwklijnsma.github.io/vulnboard/>**

![The vulnboard overview](docs/assets/screenshots/overview.png)

## Features

- **Upgrade impact** per base image: weighted fixable OS-layer CVEs × apps on it, so you
  know which bump clears the most risk.
- **SLA and MTTR** per severity, counted from when a fix became available; a failed scan
  never counts as a fix, a deleted app never counts as a fix.
- **Web UI** (`vulnboard serve`): overview, base images, apps, CVEs, a quick plan and
  Ollama advice per base image and app. Works air-gapped.
- **Prometheus** `/metrics`, a **Grafana** dashboard and **alerts** (SLA breach,
  widespread fixable critical, stale scans) in the Helm chart.
- **Helm chart** for Kubernetes and OpenShift (`restricted-v2`, read-only pod access),
  a **container** with a pinned, checksum-verified Trivy, and a **Podman Quadlet**
  service with one command (`deploy/systemd/install.sh`).
- **`vulnboard scan`** for CI: Markdown and JSON reports and an exit code.

<details>
<summary>More screenshots</summary>

| | |
|---|---|
| ![A base image with its plan and the advice from Ollama](docs/assets/screenshots/base.png) | ![An app with its findings and SLA](docs/assets/screenshots/app.png) |
| A base image: findings, quick plan, advice from a local model | An app: base and app layer, fixed versions, SLA |
| ![Base images by upgrade impact](docs/assets/screenshots/bases.png) | ![Dark mode](docs/assets/screenshots/dark.png) |
| Base images ranked by upgrade impact | Dark mode |

</details>

## Quick start

```bash
git clone https://github.com/jwklijnsma/vulnboard.git && cd vulnboard
pip install .                     # Python 3.10+
vulnboard serve --demo --open     # 90 synthetic apps: no cluster, no Trivy needed

vulnboard doctor                  # checks Trivy, your kube context and Ollama
vulnboard serve --exclude 'kube-.*,openshift-.*' --open
```

In the cluster, with metrics and alerts:

```bash
helm upgrade --install vulnboard deploy/helm/vulnboard -n vulnboard --create-namespace \
  --set route.enabled=true --set ollama.host=http://gpu-box:11434
```

As a service on a host next to the cluster: `deploy/systemd/install.sh --kubeconfig ~/.kube/config`.

## Commands

| Command | |
|---|---|
| `vulnboard [serve]` | Web UI, API and `/metrics` on port 8080; scans on a timer (default command) |
| `vulnboard scan` | One scan cycle, reports in `.vulnboard/`, exit code for CI |
| `vulnboard advise --base alpine:3.19` | Remediation advice from a local Ollama model (`--app ns/app`, `--top N`) |
| `vulnboard doctor` | Check Trivy, cluster access and Ollama |
| `vulnboard init` | Write a sample `.vulnboard.yml` |

`vulnboard scan` exits `1` when a **fixable** finding is at or above `--fail-on`
(default `high`), `2` on a tool error.

## Metrics

A selection; the full list is in the [docs](https://jwklijnsma.github.io/vulnboard/reference/metrics/).

| Metric | Labels |
|---|---|
| `vulnboard_open_findings` | severity, fixable |
| `vulnboard_sla_breaches`, `vulnboard_mttr_days` | severity |
| `vulnboard_app_vulnerabilities` | namespace, app, team, severity, layer |
| `vulnboard_app_sla_breaches`, `vulnboard_app_risk_score` | namespace, app, team (, severity) |
| `vulnboard_base_image_cves`, `vulnboard_base_image_upgrade_impact` | base_image (, severity, fixable) |
| `vulnboard_cve_affected_apps` | cve, severity, layer, fixable |

> **Trivy supply chain**: Trivy 0.69.4 and the Docker Hub images 0.69.5/0.69.6 were
> compromised in March 2026 (CVE-2026-33634). The image pins `TRIVY_VERSION`, verifies
> the release checksum, and Renovate skips those versions.

## Development

```bash
make install     # editable install with pytest
make test        # Python tests (mock Ollama, fake scans; no GPU, cluster or Trivy)
make demo        # the UI with demo data on :8080
make web-dev     # UI with hot reload (in a second terminal)
make web         # build the UI into src/vulnboard/web/static (commit the result)
make release     # start a release on GitHub
```

See [Contributing](https://jwklijnsma.github.io/vulnboard/development/contributing/) and
[Releasing](https://jwklijnsma.github.io/vulnboard/development/releasing/).

## License

MIT
