# Install

vulnboard runs in three ways. Pick the one that fits:

| Where | How | Page |
|---|---|---|
| In the cluster it watches | Helm chart, OpenShift `restricted-v2` ready | [Kubernetes and OpenShift](../deploy/kubernetes.md) |
| On a host, next to the cluster | Podman Quadlet service with a kubeconfig | [systemd service](../deploy/systemd.md) |
| On your laptop | `pip install` or the container | below |

## With pip

Python 3.10 or newer, and [Trivy](https://trivy.dev/latest/getting-started/installation/)
on the `PATH` for real scans (not needed for the demo).

```bash
git clone https://github.com/jwklijnsma/vulnboard.git && cd vulnboard
pip install .
vulnboard doctor        # checks Trivy, cluster access and Ollama
```

Or a release wheel: every [GitHub release](https://github.com/jwklijnsma/vulnboard/releases)
has a `pip install https://…/vulnboard-X.Y.Z-py3-none-any.whl` line.

!!! warning "Trivy versions"
    Trivy 0.69.4, and the Docker Hub images 0.69.5 and 0.69.6, were compromised in
    March 2026 ([CVE-2026-33634](https://nvd.nist.gov/vuln/detail/CVE-2026-33634)).
    Use a version you picked on purpose, ideally verified against its checksum. The
    vulnboard image ships a pinned, checksum-verified Trivy.

## With the container

```bash
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/jwklijnsma/vulnboard serve --demo --bind 0.0.0.0
```

The image contains Trivy; Ollama is not in it (see [Docker](../deploy/docker.md)).

## Ollama (optional)

The [advice](../usage/advice.md) comes from a local Ollama model. Everything else
works without it.

```bash
ollama pull qwen2.5-coder:14b      # or any instruction model; bigger is better
export OLLAMA_HOST=http://gpu-box:11434
```
