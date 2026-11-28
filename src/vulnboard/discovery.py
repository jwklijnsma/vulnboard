"""Find which apps run which images."""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from .config import Config

log = logging.getLogger(__name__)

_HASH_SUFFIX = re.compile(r"-[a-z0-9]{8,10}$")  # ReplicaSet pod-template-hash


@dataclass(frozen=True)
class Workload:
    namespace: str
    app: str
    team: str
    image: str      # reference as written in the pod spec
    scan_ref: str   # what we hand to trivy (digest-pinned when known)
    digest: str     # sha256:... or "" when unknown

    @property
    def key(self) -> str:
        return f"{self.namespace}/{self.app}"


def _digest_from_image_id(image_id: str) -> tuple[str, str]:
    """Pod status imageID looks like 'docker-pullable://repo@sha256:..' or 'repo@sha256:..'."""
    if not image_id:
        return "", ""
    ref = image_id.split("://", 1)[-1]
    if "@sha256:" in ref:
        return ref, "sha256:" + ref.split("@sha256:", 1)[1]
    if ref.startswith("sha256:"):
        return "", ref
    return "", ""


def _app_name(pod, cfg: Config) -> str:
    labels = pod.metadata.labels or {}
    for key in (cfg.app_label, "app.kubernetes.io/name", "app", "k8s-app", "name"):
        if labels.get(key):
            return labels[key]
    for owner in pod.metadata.owner_references or []:
        name = owner.name
        if owner.kind == "ReplicaSet":
            name = _HASH_SUFFIX.sub("", name)
        return name
    return pod.metadata.name


def from_kubernetes(cfg: Config) -> list[Workload]:
    from kubernetes import client
    from kubernetes import config as kconfig

    try:
        kconfig.load_incluster_config()
    except kconfig.ConfigException:
        kconfig.load_kube_config()
    core = client.CoreV1Api()

    if cfg.namespaces:
        pods = []
        for ns in cfg.namespaces:
            pods.extend(core.list_namespaced_pod(ns).items)
    else:
        pods = core.list_pod_for_all_namespaces().items

    seen: dict[tuple, Workload] = {}
    for pod in pods:
        ns = pod.metadata.namespace
        if cfg.excluded(ns) or (pod.status and pod.status.phase not in ("Running", "Pending")):
            continue
        app = _app_name(pod, cfg)
        team = (pod.metadata.labels or {}).get(cfg.team_label, "") or ""
        statuses = {}
        for st in (pod.status.container_statuses or []) + (pod.status.init_container_statuses or []):
            statuses[st.name] = st
        containers = list(pod.spec.containers or []) + list(pod.spec.init_containers or [])
        for c in containers:
            st = statuses.get(c.name)
            pinned, digest = _digest_from_image_id(st.image_id if st else "")
            scan_ref = pinned or c.image
            wl = Workload(ns, app, team, c.image, scan_ref, digest)
            seen[(ns, app, c.image)] = wl
    log.info("discovered %d workload images in %d pods", len(seen), len(pods))
    return list(seen.values())


def from_static(cfg: Config) -> list[Workload]:
    out = []
    for item in cfg.static_images:
        image = item["image"]
        out.append(Workload(item.get("namespace", "default"), item.get("app", image.split("/")[-1].split(":")[0]),
                            item.get("team", ""), image, image, ""))
    return out


def discover(cfg: Config) -> list[Workload]:
    if cfg.source == "static":
        return from_static(cfg)
    return from_kubernetes(cfg)
