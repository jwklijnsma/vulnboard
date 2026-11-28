# Quick start

## 1. Try it with demo data

No cluster and no Trivy needed: 90 synthetic apps on 8 base images, with 90 days of history.

```bash
pip install .
vulnboard serve --demo --open
```

The browser opens with the access token in the link. Look around: the overview, the
base images ranked by upgrade impact, an app's findings, and `/metrics`.

## 2. Point it at your cluster

vulnboard uses your current kube context (or the in-cluster service account). It only
needs `get` and `list` on pods.

```bash
vulnboard doctor --exclude 'kube-.*,openshift-.*'
vulnboard serve  --exclude 'kube-.*,openshift-.*' --open
```

The first scan cycle starts at once. Each unique image digest is scanned one time, so
90 apps on 60 images means 60 scans; with `--trivy-server` they are fast.

## 3. Keep the settings

```bash
vulnboard init          # writes .vulnboard.yml with every setting and a comment
```

## 4. Run it for real

- In the cluster, with Prometheus, Grafana and alerts: [Kubernetes and OpenShift](../deploy/kubernetes.md)
- As a service on a host: [systemd service](../deploy/systemd.md)

## 5. Ask for a plan

With Ollama running, open a base image and press **Ask**, or from the terminal:

```bash
vulnboard advise --top 3          # the three base images with the most upgrade impact
vulnboard advise --app shop/orders-api
```
