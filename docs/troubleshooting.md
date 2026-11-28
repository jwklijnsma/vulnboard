# Troubleshooting

Start with `vulnboard doctor`: it checks Trivy, cluster access and Ollama with the
same settings `serve` uses.

## Scan errors

Images that fail keep their last known findings; the overview lists the errors, and
`vulnboard_scan_errors` and the `VulnboardScanErrors` alert count them.

| Error | Fix |
|---|---|
| `UNAUTHORIZED`, `denied` | give Trivy the pull secret: `scan.registryAuthSecret` in the chart, or `DOCKER_CONFIG` |
| `failed to download vulnerability DB` | no internet: mirror the DB and use `--db-repository`, or use a Trivy server |
| `context deadline exceeded` | big image: raise `scan_timeout`, or use a Trivy server |
| `no such host` for an image | an image from a registry only the nodes can reach; scan through a Trivy server inside the cluster |

## Everything is `unknown/distroless` or grouped by OS only

Your images carry no base image label. Set `org.opencontainers.image.base.name` in the
Dockerfile templates, or add `base_overrides`. See [base image detection](how-it-works.md#base-image-detection).

## Every app shows up twice

Two containers in one pod with different images are two images of one app, which is
right. Two apps with the same name in different namespaces are two apps. A sidecar
injected everywhere (a service mesh proxy) shows up in every app: exclude it with
`base_overrides` grouping, or accept it as what it is, an image that runs everywhere.

## "Ollama unreachable"

The top bar shows the reason when you hover it. From the container, Ollama on the same
host must listen on more than 127.0.0.1 (`OLLAMA_HOST=0.0.0.0` in its service). Only the
advice needs Ollama.

## The token

Lost it? With the chart: `kubectl get secret <release>-vulnboard -o jsonpath='{.data.token}' | base64 -d`.
With the Quadlet: `podman secret inspect --showsecret --format '{{.SecretData}}' vulnboard-token`.
