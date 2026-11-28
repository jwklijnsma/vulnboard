"""Run Trivy and turn its JSON into findings attributed to base image vs app layer."""
from __future__ import annotations

import json
import logging
import re
import subprocess
from dataclasses import dataclass, field

from .config import Config

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Finding:
    cve: str
    pkg: str
    installed: str
    fixed: str          # "" when no fix available
    severity: str
    layer: str          # "base" (OS packages) | "app" (language packages / app layer)
    title: str = ""

    @property
    def fixable(self) -> bool:
        return bool(self.fixed)


@dataclass
class ScanResult:
    image: str
    digest: str
    base_image: str
    os: str
    findings: list[Finding] = field(default_factory=list)
    error: str = ""


def detect_base_image(report: dict, image: str, cfg: Config) -> str:
    """Best-effort base image name.

    1. explicit override from config (regex on image ref)
    2. OCI annotation/label org.opencontainers.image.base.name (set by buildkit, ko, many CI templates)
    3. Red Hat UBI labels (ubi8/ubi9 builds keep 'com.redhat.component')
    4. OS family + version as reported by trivy (e.g. alpine:3.19, debian:12, redhat:9.4)
    """
    for rule in cfg.base_overrides:
        if re.search(rule["match"], image):
            return rule["base"]

    meta = report.get("Metadata", {}) or {}
    labels = ((meta.get("ImageConfig") or {}).get("config") or {}).get("Labels") or {}
    base = labels.get("org.opencontainers.image.base.name")
    if base:
        return base.split("@")[0]
    component = labels.get("com.redhat.component", "")
    if component.startswith("ubi") and labels.get("version"):
        return f"{component.replace('-container', '')}:{labels['version']}"

    os_info = meta.get("OS") or {}
    if os_info.get("Family"):
        name = os_info.get("Name", "")
        # trim patch level for grouping: 3.19.1 -> 3.19, 12.5 -> 12
        if os_info["Family"] in ("debian", "ubuntu"):
            name = name.split(".")[0] if os_info["Family"] == "debian" else name
        elif name.count(".") >= 2:
            name = ".".join(name.split(".")[:2])
        return f"{os_info['Family']}:{name}" if name else os_info["Family"]
    return "unknown/distroless"


def parse_report(report: dict, image: str, digest: str, cfg: Config) -> ScanResult:
    meta = report.get("Metadata", {}) or {}
    os_info = meta.get("OS") or {}
    if not digest:
        digests = meta.get("RepoDigests") or []
        if digests and "@" in digests[0]:
            digest = digests[0].split("@", 1)[1]
        else:
            digest = meta.get("ImageID", "")
    res = ScanResult(image=image, digest=digest, base_image=detect_base_image(report, image, cfg),
                     os=f"{os_info.get('Family', '')} {os_info.get('Name', '')}".strip())
    seen = set()
    for result in report.get("Results", []) or []:
        layer = "base" if result.get("Class") == "os-pkgs" else "app"
        for v in result.get("Vulnerabilities") or []:
            sev = (v.get("Severity") or "UNKNOWN").upper()
            if sev not in cfg.severities:
                continue
            fixed = v.get("FixedVersion") or ""
            if cfg.ignore_unfixed and not fixed:
                continue
            key = (v["VulnerabilityID"], v.get("PkgName", ""))
            if key in seen:
                continue
            seen.add(key)
            res.findings.append(Finding(
                cve=v["VulnerabilityID"], pkg=v.get("PkgName", ""), installed=v.get("InstalledVersion", ""),
                fixed=fixed, severity=sev, layer=layer, title=(v.get("Title") or "")[:200]))
    return res


def scan(image: str, digest: str, cfg: Config) -> ScanResult:
    cmd = [cfg.trivy_bin, "image", "--quiet", "--format", "json", "--scanners", "vuln",
           "--timeout", f"{cfg.scan_timeout}s"]
    if cfg.trivy_server:
        cmd += ["--server", cfg.trivy_server]
    cmd += list(cfg.trivy_extra_args) + [image]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=cfg.scan_timeout + 30,
                              check=False)
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        return ScanResult(image, digest, "", "", error=str(exc))
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["trivy failed"]
        return ScanResult(image, digest, "", "", error=err[0][:500])
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return ScanResult(image, digest, "", "", error=f"bad trivy json: {exc}")
    return parse_report(report, image, digest, cfg)
