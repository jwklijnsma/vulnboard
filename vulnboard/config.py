"""Configuration from environment variables (and an optional YAML file)."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

import yaml

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


@dataclass
class Config:
    # discovery
    source: str = "kubernetes"                 # kubernetes | static | demo
    namespaces: list[str] = field(default_factory=list)          # empty = all
    exclude_namespaces: list[str] = field(default_factory=list)  # regexes
    app_label: str = "app.kubernetes.io/name"
    team_label: str = "app.kubernetes.io/part-of"
    static_images: list[dict] = field(default_factory=list)      # [{app, namespace, team, image}]
    # scanning
    trivy_bin: str = "trivy"
    trivy_server: str = ""                     # e.g. http://trivy.trivy-system:4954
    trivy_extra_args: list[str] = field(default_factory=list)
    scan_interval: int = 6 * 3600
    rescan_after: int = 12 * 3600              # rescan an unchanged digest after this many seconds
    scan_timeout: int = 600
    concurrency: int = 4
    severities: list[str] = field(default_factory=lambda: list(SEVERITIES[:4]))
    ignore_unfixed: bool = False
    # base image overrides: [{match: <regex on image ref>, base: <name>}]
    base_overrides: list[dict] = field(default_factory=list)
    # SLA (days to fix, counted from first seen while a fix exists)
    sla_days: dict[str, int] = field(default_factory=lambda: {
        "CRITICAL": 7, "HIGH": 30, "MEDIUM": 90, "LOW": 180})
    risk_weights: dict[str, float] = field(default_factory=lambda: {
        "CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 0.5, "UNKNOWN": 0})
    top_cves: int = 50
    # runtime
    db_path: str = "/data/vulnboard.db"
    listen: str = "0.0.0.0"
    port: int = 8080

    def excluded(self, namespace: str) -> bool:
        return any(re.fullmatch(p, namespace) for p in self.exclude_namespaces)

    @classmethod
    def load(cls) -> "Config":
        cfg = cls()
        path = os.environ.get("VULNBOARD_CONFIG")
        if path and os.path.exists(path):
            with open(path) as fh:
                data = yaml.safe_load(fh) or {}
            for key, value in data.items():
                if hasattr(cfg, key):
                    setattr(cfg, key, value)

        if os.environ.get("VULNBOARD_DEMO", "").lower() in ("1", "true", "yes"):
            cfg.source = "demo"
        cfg.source = _env("VULNBOARD_SOURCE", cfg.source)
        if "VULNBOARD_NAMESPACES" in os.environ:
            cfg.namespaces = _csv(os.environ["VULNBOARD_NAMESPACES"])
        if "VULNBOARD_EXCLUDE_NAMESPACES" in os.environ:
            cfg.exclude_namespaces = _csv(os.environ["VULNBOARD_EXCLUDE_NAMESPACES"])
        cfg.app_label = _env("VULNBOARD_APP_LABEL", cfg.app_label)
        cfg.team_label = _env("VULNBOARD_TEAM_LABEL", cfg.team_label)
        cfg.trivy_bin = _env("VULNBOARD_TRIVY_BIN", cfg.trivy_bin)
        cfg.trivy_server = _env("VULNBOARD_TRIVY_SERVER", cfg.trivy_server)
        cfg.scan_interval = int(_env("VULNBOARD_SCAN_INTERVAL", str(cfg.scan_interval)))
        cfg.rescan_after = int(_env("VULNBOARD_RESCAN_AFTER", str(cfg.rescan_after)))
        cfg.concurrency = int(_env("VULNBOARD_CONCURRENCY", str(cfg.concurrency)))
        cfg.ignore_unfixed = _env("VULNBOARD_IGNORE_UNFIXED", str(cfg.ignore_unfixed)).lower() in ("1", "true", "yes")
        cfg.db_path = _env("VULNBOARD_DB", cfg.db_path)
        cfg.port = int(_env("VULNBOARD_PORT", str(cfg.port)))
        for sev in list(cfg.sla_days):
            env = f"VULNBOARD_SLA_{sev}"
            if env in os.environ:
                cfg.sla_days[sev] = int(os.environ[env])
        return cfg
