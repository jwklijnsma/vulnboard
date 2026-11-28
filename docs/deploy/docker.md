# Docker

The image `ghcr.io/jwklijnsma/vulnboard` contains vulnboard and a pinned,
checksum-verified Trivy. It runs as UID 1000 (or any UID), keeps its data in
`/home/vulnboard/.cache` and listens on 8080.

## Demo

```bash
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/jwklijnsma/vulnboard serve --demo --bind 0.0.0.0
```

## Against a cluster

```bash
docker run -d --name vulnboard -p 127.0.0.1:8080:8080 \
  --add-host=host.docker.internal:host-gateway \
  -v ~/.kube/config:/home/vulnboard/.kube/config:ro \
  -v vulnboard-data:/home/vulnboard/.cache \
  -e VULNBOARD_WEB_TOKEN="$(openssl rand -hex 24)" \
  -e VULNBOARD_EXCLUDE_NAMESPACES='kube-.*,openshift-.*' \
  ghcr.io/jwklijnsma/vulnboard
docker logs vulnboard 2>&1 | grep open:
```

`OLLAMA_HOST` defaults to Ollama on the Docker host (`host.docker.internal:11434`); set
it for another machine. For private registries, mount a `config.json` and set
`DOCKER_CONFIG` to its folder.

## Tags

| Tag | |
|---|---|
| `latest` | the newest build of `main` |
| `X.Y.Z`, `X.Y` | releases |
| `sha-abc1234` | one commit |

Images are built for `linux/amd64` and `linux/arm64`, with an SBOM and provenance.
