"""Settings: defaults < config file < environment < command line.

Config file, first one found: $VULNBOARD_CONFIG, ./.vulnboard.yml, ~/.vulnboard.yml.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, fields
from pathlib import Path

import yaml

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
DEFAULT_MODEL = "qwen2.5-coder:14b"


def _csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def _bool(value: str) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def default_db() -> str:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "vulnboard", "vulnboard.db")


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
    # SLA (days to fix, counted from when a fix became available)
    sla_days: dict[str, int] = field(default_factory=lambda: {
        "CRITICAL": 7, "HIGH": 30, "MEDIUM": 90, "LOW": 180})
    risk_weights: dict[str, float] = field(default_factory=lambda: {
        "CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 0.5, "UNKNOWN": 0})
    top_cves: int = 50
    fail_on: str = "HIGH"                      # `vulnboard scan` exit code 1 at/above this (fixable only)
    # local Ollama advisor
    ollama_host: str = "http://127.0.0.1:11434"
    # Bearer token: key of an OpenAI-compatible gateway (ollama_host ending in /v1, e.g.
    # LiteLLM) or of an auth proxy in front of Ollama. Env: VULNBOARD_API_KEY.
    api_key: str = ""
    model: str = DEFAULT_MODEL
    num_ctx: int = 16384
    ollama_timeout: int = 600
    language: str = "en"                       # advice language: en | nl
    # runtime
    db_path: str = field(default_factory=default_db)

    def excluded(self, namespace: str) -> bool:
        return any(re.fullmatch(p, namespace) for p in self.exclude_namespaces)

    def apply(self, data: dict) -> None:
        names = {f.name for f in fields(self)}
        for key, value in (data or {}).items():
            key = key.replace("-", "_")
            if key in names and value is not None:
                setattr(self, key, value)

    @classmethod
    def load(cls, path: str | None = None) -> Config:
        cfg = cls()
        candidates = [path, os.environ.get("VULNBOARD_CONFIG"), ".vulnboard.yml",
                      str(Path.home() / ".vulnboard.yml")]
        for cand in candidates:
            if cand and os.path.isfile(cand):
                with open(cand) as fh:
                    cfg.apply(yaml.safe_load(fh) or {})
                break
        cfg.apply_env(os.environ)
        return cfg

    def apply_env(self, env) -> None:
        if _bool(env.get("VULNBOARD_DEMO", "")):
            self.source = "demo"
        simple = {
            "VULNBOARD_SOURCE": "source", "VULNBOARD_APP_LABEL": "app_label",
            "VULNBOARD_TEAM_LABEL": "team_label", "VULNBOARD_TRIVY_BIN": "trivy_bin",
            "VULNBOARD_TRIVY_SERVER": "trivy_server", "VULNBOARD_DB": "db_path",
            "VULNBOARD_MODEL": "model", "VULNBOARD_LANGUAGE": "language", "OLLAMA_HOST": "ollama_host",
            "VULNBOARD_API_KEY": "api_key",
        }
        for var, attr in simple.items():
            if env.get(var):
                setattr(self, attr, env[var])
        ints = {"VULNBOARD_SCAN_INTERVAL": "scan_interval", "VULNBOARD_RESCAN_AFTER": "rescan_after",
                "VULNBOARD_CONCURRENCY": "concurrency", "VULNBOARD_NUM_CTX": "num_ctx"}
        for var, attr in ints.items():
            if env.get(var):
                setattr(self, attr, int(env[var]))
        if "VULNBOARD_NAMESPACES" in env:
            self.namespaces = _csv(env["VULNBOARD_NAMESPACES"])
        if "VULNBOARD_EXCLUDE_NAMESPACES" in env:
            self.exclude_namespaces = _csv(env["VULNBOARD_EXCLUDE_NAMESPACES"])
        if "VULNBOARD_IGNORE_UNFIXED" in env:
            self.ignore_unfixed = _bool(env["VULNBOARD_IGNORE_UNFIXED"])
        if env.get("VULNBOARD_FAIL_ON"):
            self.fail_on = env["VULNBOARD_FAIL_ON"].upper()
        for sev in list(self.sla_days):
            if env.get(f"VULNBOARD_SLA_{sev}"):
                self.sla_days[sev] = int(env[f"VULNBOARD_SLA_{sev}"])
        if self.ollama_host and "://" not in self.ollama_host:
            self.ollama_host = "http://" + self.ollama_host


SAMPLE = """\
# vulnboard settings. Environment variables (VULNBOARD_*) and flags win over this file.
# Docs: https://jwklijnsma.github.io/vulnboard/reference/configuration/

source: kubernetes            # kubernetes | static | demo
namespaces: []                # empty = all namespaces
exclude_namespaces: ["kube-.*", "openshift-.*"]
app_label: app.kubernetes.io/name
team_label: app.kubernetes.io/part-of

# trivy_server: http://trivy.trivy-system:4954   # Trivy in server mode: DB downloaded once
scan_interval: 21600          # seconds between scan cycles (serve)
rescan_after: 43200           # rescan an unchanged image digest after 12h
concurrency: 4
severities: [CRITICAL, HIGH, MEDIUM, LOW]
ignore_unfixed: false

sla_days: {CRITICAL: 7, HIGH: 30, MEDIUM: 90, LOW: 180}
fail_on: HIGH                 # `vulnboard scan` exits 1 on a fixable finding at or above this

# Group images on a base image the labels don't reveal
base_overrides: []
#  - match: "registry.example.local/java/.*"
#    base: "ubi9/openjdk-17-runtime"

# Images that don't run in a cluster (source: static)
static_images: []
#  - {app: orders-api, namespace: shop, team: payments, image: registry.example.local/shop/orders-api:1.4.0}

# Local Ollama for remediation advice
ollama_host: http://127.0.0.1:11434
model: qwen2.5-coder:14b
language: en                  # en | nl
"""
