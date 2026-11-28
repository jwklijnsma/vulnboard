"""Synthetic cluster with ~90 apps so the dashboard can be tried without a cluster or Trivy."""
from __future__ import annotations

import hashlib
import random
import time

from .config import Config
from .discovery import Workload
from .scanner import Finding, ScanResult

BASES = [
    ("registry.access.redhat.com/ubi9/ubi-minimal:9.4", "ubi9-minimal:9.4", 22),
    ("registry.access.redhat.com/ubi8/ubi:8.10", "ubi8:8.10", 9),
    ("docker.io/library/alpine:3.19", "alpine:3.19", 18),
    ("docker.io/library/alpine:3.21", "alpine:3.21", 8),
    ("docker.io/library/debian:12-slim", "debian:12", 12),
    ("docker.io/library/eclipse-temurin:17-jre", "ubuntu:22.04", 10),
    ("docker.io/library/node:20-bullseye", "debian:11", 6),
    ("gcr.io/distroless/static-debian12", "distroless/static-debian12", 5),
]
TEAMS = ["platform", "identity", "payments", "portal", "data", "integrations"]
WORDS = ["auth", "billing", "gateway", "portal", "search", "notify", "audit", "report", "export", "import",
         "users", "orders", "docs", "files", "forms", "maps", "queue", "cache", "sync", "admin"]
OS_PKGS = ["openssl", "glibc", "libxml2", "curl", "zlib", "krb5-libs", "systemd-libs", "expat", "sqlite-libs",
           "ncurses", "libtasn1", "gnutls", "busybox", "musl", "libssh"]
LANG_PKGS = ["jackson-databind", "netty-codec-http", "spring-web", "log4j-core", "golang.org/x/net",
             "github.com/golang-jwt/jwt", "requests", "urllib3", "express", "lodash", "axios", "protobuf-java",
             "snakeyaml", "commons-text", "tomcat-embed-core"]
SEV_W = [("CRITICAL", 0.05), ("HIGH", 0.25), ("MEDIUM", 0.45), ("LOW", 0.25)]


def _sev(rng):
    x, acc = rng.random(), 0.0
    for s, w in SEV_W:
        acc += w
        if x <= acc:
            return s
    return "LOW"


def _base_findings(name: str) -> list[Finding]:
    rng = random.Random(name)
    if name.startswith("distroless"):
        n = 1
    elif name in ("debian:11", "ubi8:8.10"):
        n = 45
    elif name == "alpine:3.21":
        n = 3
    else:
        n = rng.randint(8, 25)
    out = []
    if name.startswith("alpine"):
        pkgs = ["busybox", "musl", "openssl", "libcrypto3", "zlib", "curl", "expat", "sqlite-libs"]
    else:
        pkgs = [p for p in OS_PKGS if p not in ("busybox", "musl")]
    for i in range(n):
        sev = _sev(rng)
        pkg = rng.choice(pkgs)
        old = f"{rng.randint(1, 3)}.{rng.randint(0, 12)}.{rng.randint(0, 9)}"
        fixed = old.rsplit(".", 1)[0] + f".{int(old.rsplit('.', 1)[1]) + rng.randint(1, 3)}" if rng.random() < 0.7 else ""
        out.append(Finding(f"CVE-{rng.choice([2023, 2024, 2025, 2026])}-{rng.randint(1000, 59999)}",
                           pkg, old, fixed, sev, "base"))
    return out


def make(cfg: Config):
    rng = random.Random(42)
    workloads: list[Workload] = []
    images: dict[str, tuple[str, list[Finding]]] = {}
    used = set()
    for base_ref, base_name, count in BASES:
        base_f = _base_findings(base_name)
        for _ in range(count):
            while True:
                name = f"{rng.choice(WORDS)}-{rng.choice(['api', 'svc', 'worker', 'ui', 'job'])}"
                if name not in used:
                    used.add(name)
                    break
            team = rng.choice(TEAMS)
            ns = f"{team}-prod"
            image = f"registry.example.local/{team}/{name}:1.{rng.randint(0, 30)}.{rng.randint(0, 9)}"
            app_f = []
            for _ in range(rng.randint(0, 12)):
                minor = rng.randint(1, 17)
                app_f.append(Finding(f"CVE-{rng.choice([2024, 2025, 2026])}-{rng.randint(1000, 59999)}",
                                     rng.choice(LANG_PKGS), f"2.{minor}.0",
                                     f"2.{minor}.{rng.randint(1, 4)}" if rng.random() < 0.8 else "",
                                     _sev(rng), "app"))
            images[image] = (base_name, base_f + app_f)
            digest = "sha256:" + hashlib.sha256(image.encode()).hexdigest()
            workloads.append(Workload(ns, name, team, image, image, digest))

    def discover(_cfg):
        return workloads

    def scan(image, digest, _cfg):
        base, findings = images[image]
        return ScanResult(image, digest, base, base.split(":")[0], list(findings))

    return discover, scan


def seed_history(store, rng_seed: int = 7) -> None:
    """Backdate first-seen times, add fixed findings and a 90-day trend so MTTR/SLA/trend have data."""
    rng = random.Random(rng_seed)
    now = time.time()
    day = 86400
    with store.lock, store.db:
        rows = store.db.execute("SELECT app_key, cve, pkg, fixed FROM findings").fetchall()
        for r in rows:
            age = rng.expovariate(1 / 35) * day
            store.db.execute("UPDATE findings SET first_seen=?, fix_since=? WHERE app_key=? AND cve=? AND pkg=?",
                             (now - age, (now - age * 0.8) if r["fixed"] else None, r["app_key"], r["cve"], r["pkg"]))
        apps = sorted({r["app_key"] for r in rows})
        for i in range(400):
            sev = _sev(rng)
            start = now - rng.uniform(5, 120) * day
            ttr = rng.expovariate(1 / {"CRITICAL": 5, "HIGH": 18, "MEDIUM": 40, "LOW": 60}[sev]) * day
            if start + ttr > now:
                continue
            app = rng.choice(apps)
            store.db.execute("INSERT OR IGNORE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             (app, app.split("/")[0], app.split("/")[1], f"CVE-2025-{90000 + i}", "oldpkg", sev,
                              rng.choice(["base", "app"]), "9.9", start, start, start + ttr, start + ttr, "fixed"))
        open_now = dict(store.db.execute(
            "SELECT severity, COUNT(*) FROM findings WHERE resolved_at IS NULL GROUP BY severity").fetchall())
        for d in range(90, 0, -1):
            ts = now - d * day
            factor = 1 + 0.6 * (d / 90) + rng.uniform(-0.05, 0.05)
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                o = int(open_now.get(sev, 0) * factor)
                store.db.execute("INSERT INTO trend VALUES (?,?,?,?)", (ts, sev, o, int(o * 0.7)))
