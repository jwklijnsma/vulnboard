# vulnboard: Trivy-based vulnerability metrics for every app in the cluster
# Runs as an arbitrary non-root UID (OpenShift restricted-v2 SCC compatible).

ARG PYTHON_IMAGE=registry.access.redhat.com/ubi9/python-312:latest

FROM ${PYTHON_IMAGE} AS trivy
# Trivy 0.69.4 and the Docker Hub 0.69.5/0.69.6 images were compromised (CVE-2026-33634).
# Pin an explicit version and verify the release checksum; bump deliberately.
ARG TRIVY_VERSION=0.71.2
USER 0
RUN set -eux; \
    arch="$(uname -m)"; case "$arch" in x86_64) a=64bit ;; aarch64) a=ARM64 ;; *) echo "unsupported $arch"; exit 1 ;; esac; \
    base="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"; \
    tarball="trivy_${TRIVY_VERSION}_Linux-${a}.tar.gz"; \
    cd /tmp; \
    curl -fsSLO "${base}/${tarball}"; \
    curl -fsSLO "${base}/trivy_${TRIVY_VERSION}_checksums.txt"; \
    grep " ${tarball}\$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "${tarball}" trivy; \
    install -m 0755 trivy /usr/local/bin/trivy

FROM ${PYTHON_IMAGE}
USER 0
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
WORKDIR /opt/vulnboard
COPY pyproject.toml README.md ./
COPY vulnboard ./vulnboard
RUN pip install --no-cache-dir . && \
    mkdir -p /data && chgrp -R 0 /data && chmod -R g=u /data
ENV VULNBOARD_DB=/data/vulnboard.db \
    TRIVY_CACHE_DIR=/data/trivy-cache \
    HOME=/data \
    PYTHONUNBUFFERED=1
USER 1001
EXPOSE 8080
VOLUME ["/data"]
ENTRYPOINT ["vulnboard"]
