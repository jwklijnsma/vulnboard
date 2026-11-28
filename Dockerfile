# syntax=docker/dockerfile:1
#
# vulnboard: Trivy vulnerability metrics per app and base image, with the web UI,
# Prometheus /metrics and remediation advice from a local Ollama model.
#
#   In a cluster: the Helm chart in deploy/helm/vulnboard (OpenShift restricted-v2 ready).
#
#   On a host, against a cluster from your kubeconfig:
#   docker run -d -p 127.0.0.1:8080:8080 \
#     --add-host=host.docker.internal:host-gateway \
#     -v ~/.kube/config:/home/vulnboard/.kube/config:ro \
#     -e VULNBOARD_WEB_TOKEN="$(openssl rand -hex 24)" ghcr.io/jwklijnsma/vulnboard
#
#   Try it without a cluster: docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/jwklijnsma/vulnboard serve --demo --bind 0.0.0.0
#
# Ollama is not in this image; point OLLAMA_HOST at it (default: the Docker host).

ARG PYTHON_VERSION=3.12

# ---------------------------------------------------------------- trivy
# The official release binary, checked against its published checksums.
# Trivy 0.69.4 (and the Docker Hub images 0.69.5/0.69.6) were compromised in March 2026
# (CVE-2026-33634): never take "latest", bump this deliberately.
FROM python:${PYTHON_VERSION}-slim AS trivy
# renovate: datasource=github-releases depName=aquasecurity/trivy
ARG TRIVY_VERSION=0.76.2
ARG TARGETARCH
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /tmp/trivy
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in amd64) a=64bit ;; arm64) a=ARM64 ;; *) echo "unsupported ${TARGETARCH}"; exit 1 ;; esac; \
    base="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"; \
    tgz="trivy_${TRIVY_VERSION}_Linux-${a}.tar.gz"; \
    curl -fsSLO "${base}/${tgz}"; \
    curl -fsSLO "${base}/trivy_${TRIVY_VERSION}_checksums.txt"; \
    grep " ${tgz}\$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "${tgz}" trivy; \
    install -m 0755 trivy /usr/local/bin/trivy; \
    trivy --version

# ---------------------------------------------------------------- build
FROM python:${PYTHON_VERSION}-slim AS build

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
# DL3013: this installs the local project; its dependency ranges live in pyproject.toml.
# hadolint ignore=DL3013
RUN pip install . \
 && vulnboard --version

# ---------------------------------------------------------------- runtime
FROM python:${PYTHON_VERSION}-slim

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="vulnboard" \
      org.opencontainers.image.description="Vulnerability metrics per app and base image with Trivy, Prometheus and a local Ollama model" \
      org.opencontainers.image.source="https://github.com/jwklijnsma/vulnboard" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

# - tini: a proper PID 1 (signals, zombies).
# - $HOME is writable for any UID (docker --user, OpenShift's random UIDs): the SQLite
#   history and the Trivy DB cache live in ~/.cache. Mount a volume there to keep them.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends tini ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 1000 --gid 0 --home-dir /home/vulnboard --create-home --shell /usr/sbin/nologin vulnboard \
 && mkdir -p /home/vulnboard/.cache/vulnboard /home/vulnboard/.cache/trivy \
 && chmod 1777 /home/vulnboard /home/vulnboard/.cache /home/vulnboard/.cache/vulnboard /home/vulnboard/.cache/trivy

COPY --from=build /opt/venv /opt/venv
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

ENV PATH=/opt/venv/bin:$PATH \
    HOME=/home/vulnboard \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VULNBOARD_CONTAINER=1 \
    TRIVY_CACHE_DIR=/home/vulnboard/.cache/trivy \
    OLLAMA_HOST=http://host.docker.internal:11434

USER 1000:0
WORKDIR /home/vulnboard
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4); sys.exit(0)"]

STOPSIGNAL SIGINT
ENTRYPOINT ["tini", "--", "vulnboard"]
CMD ["serve", "--bind", "0.0.0.0", "--port", "8080"]
