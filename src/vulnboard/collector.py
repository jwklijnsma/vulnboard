"""One scan cycle: discover -> scan (deduped by digest) -> persist lifecycle -> build summary."""
from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from .config import SEVERITIES, Config
from .discovery import Workload, discover
from .scanner import ScanResult, scan
from .store import Store

log = logging.getLogger(__name__)
DAY = 86400.0


def _sev_dict(value=0):
    return {s: value for s in SEVERITIES}


class Collector:
    def __init__(self, cfg: Config, store: Store,
                 discover_fn: Callable[[Config], list[Workload]] = discover,
                 scan_fn: Callable[[str, str, Config], ScanResult] = scan):
        self.cfg = cfg
        self.store = store
        self.discover_fn = discover_fn
        self.scan_fn = scan_fn
        self.summary: dict = {"ready": False}
        self.lock = threading.Lock()
        self.running = False
        self.last_duration = 0.0
        self.last_run = 0.0
        self.scan_errors: list[dict] = []
        self.workloads: list[Workload] = []
        self.results: dict[str, ScanResult] = {}
        self.base_details: dict[str, dict] = {}

    # ------------------------------------------------------------------ cycle
    def run_once(self) -> dict:
        if self.running:
            return self.summary
        self.running = True
        start = time.time()
        try:
            workloads = self.discover_fn(self.cfg)
            refs = {w.digest or w.scan_ref: w for w in workloads}
            results: dict[str, ScanResult] = {}
            todo = []
            for ref, wl in refs.items():
                cached = self.store.cached_scan(ref, self.cfg.rescan_after)
                if cached:
                    results[ref] = cached
                else:
                    todo.append((ref, wl))
            log.info("%d unique images, %d cached, %d to scan", len(refs), len(results), len(todo))

            def _do(item):
                ref, wl = item
                res = self.scan_fn(wl.scan_ref, wl.digest, self.cfg)
                self.store.save_scan(ref, res)
                return ref, res

            with ThreadPoolExecutor(max_workers=max(1, self.cfg.concurrency)) as pool:
                for ref, res in pool.map(_do, todo):
                    results[ref] = res

            now = time.time()
            self._persist(workloads, results, now)
            self.workloads, self.results = workloads, results
            self.scan_errors = [{"image": r.image, "error": r.error} for r in results.values() if r.error]
            self.last_run = now
            self.last_duration = now - start
            summary = self.build_summary(now)
            counts = {s: (summary["totals"]["open"][s], summary["totals"]["fixable"][s]) for s in SEVERITIES}
            self.store.add_trend(now, counts)
            summary["trend"] = self.store.trend()
            with self.lock:
                self.summary = summary
            log.info("cycle done in %.1fs: %d apps, %d images, %d errors",
                     self.last_duration, summary["totals"]["apps"], len(refs), len(self.scan_errors))
            return summary
        finally:
            self.running = False

    def _persist(self, workloads, results, now):
        per_app: dict[str, dict] = {}
        failed_apps = set()
        for w in workloads:
            res = results.get(w.digest or w.scan_ref)
            entry = per_app.setdefault(w.key, {"ns": w.namespace, "app": w.app, "findings": {}})
            if res is None or res.error:
                failed_apps.add(w.key)
                continue
            for f in res.findings:
                entry["findings"][(f.cve, f.pkg)] = f
        for key, entry in per_app.items():
            if key in failed_apps:
                continue  # don't mark things fixed just because a scan failed
            self.store.sync_app(key, entry["ns"], entry["app"], list(entry["findings"].values()), now)
        self.store.retire_missing_apps(set(per_app), now)

    # ---------------------------------------------------------------- summary
    def build_summary(self, now: float | None = None) -> dict:
        now = now or time.time()
        cfg = self.cfg
        open_rows = self.store.open_findings()

        apps: dict[str, dict] = {}
        for w in self.workloads:
            res = self.results.get(w.digest or w.scan_ref)
            a = apps.setdefault(w.key, {
                "key": w.key, "namespace": w.namespace, "app": w.app, "team": w.team,
                "images": set(), "base_images": set(), "scan_error": False,
                "base": _sev_dict(), "app_layer": _sev_dict(), "fixable": _sev_dict(),
                "sla_breaches": _sev_dict(), "oldest_fixable_days": _sev_dict(0.0), "risk": 0.0})
            a["images"].add(w.image)
            if res is not None:
                if res.error:
                    a["scan_error"] = True
                if res.base_image:
                    a["base_images"].add(res.base_image)

        base_images: dict[str, dict] = {}
        image_base = {}
        for w in self.workloads:
            res = self.results.get(w.digest or w.scan_ref)
            if res is None or res.error:
                continue
            image_base[w.key, res.image] = res.base_image
            b = base_images.setdefault(res.base_image, {
                "name": res.base_image, "os": res.os, "apps": set(), "images": set(), "cves": {}, "details": {}})
            b["apps"].add(w.key)
            b["images"].add(w.image)
            for f in res.findings:
                if f.layer == "base":
                    b["cves"][f.cve] = (f.severity, f.fixable)
                    d = b["details"].setdefault((f.cve, f.pkg), {
                        "cve": f.cve, "pkg": f.pkg, "severity": f.severity, "installed": set(),
                        "fixed": f.fixed, "title": f.title, "apps": set()})
                    d["installed"].add(f.installed)
                    d["apps"].add(w.key)

        cves: dict[str, dict] = {}
        totals_open, totals_fix, totals_sla = _sev_dict(), _sev_dict(), _sev_dict()
        for r in open_rows:
            a = apps.get(r["app_key"])
            if a is None:
                continue
            sev = r["severity"]
            (a["base"] if r["layer"] == "base" else a["app_layer"])[sev] += 1
            totals_open[sev] += 1
            a["risk"] += cfg.risk_weights.get(sev, 0) * (1.0 if r["fixed"] else 0.3)
            if r["fixed"]:
                a["fixable"][sev] += 1
                totals_fix[sev] += 1
                age = (now - (r["fix_since"] or r["first_seen"])) / DAY
                a["oldest_fixable_days"][sev] = max(a["oldest_fixable_days"][sev], round(age, 1))
                sla = cfg.sla_days.get(sev)
                if sla is not None and age > sla:
                    a["sla_breaches"][sev] += 1
                    totals_sla[sev] += 1
            c = cves.setdefault(r["cve"], {"cve": r["cve"], "severity": sev, "apps": set(), "pkgs": set(),
                                           "layer": r["layer"], "fixable": bool(r["fixed"]), "fixed": r["fixed"],
                                           "first_seen": r["first_seen"]})
            c["apps"].add(r["app_key"])
            c["pkgs"].add(r["pkg"])
            c["fixable"] = c["fixable"] or bool(r["fixed"])
            c["first_seen"] = min(c["first_seen"], r["first_seen"])

        # MTTR over the last 30 days (time from fix available -> gone)
        mttr, resolved = _sev_dict(None), _sev_dict()
        durations = defaultdict(list)
        for r in self.store.resolved_since(now - 30 * DAY):
            start = r["fix_since"] or r["first_seen"]
            durations[r["severity"]].append((r["resolved_at"] - start) / DAY)
            resolved[r["severity"]] += 1
        for sev, ds in durations.items():
            mttr[sev] = round(sum(ds) / len(ds), 1)

        base_list = []
        self.base_details = {}
        for b in base_images.values():
            by_sev, fix_sev = _sev_dict(), _sev_dict()
            for sev, fixable in b["cves"].values():
                by_sev[sev] += 1
                if fixable:
                    fix_sev[sev] += 1
            # "blast radius": fixable base CVE findings across all apps that a base bump would clear
            impact = sum(fix_sev[s] * cfg.risk_weights.get(s, 0) for s in SEVERITIES) * len(b["apps"])
            sev_rank = {s: i for i, s in enumerate(SEVERITIES)}
            self.base_details[b["name"]] = {
                "name": b["name"], "os": b["os"], "apps": sorted(b["apps"]), "images": sorted(b["images"]),
                "findings": sorted(({**d, "installed": sorted(d["installed"]), "apps": len(d["apps"])}
                                    for d in b["details"].values()),
                                   key=lambda d: (sev_rank.get(d["severity"], 9), -d["apps"], d["cve"]))}
            base_list.append({"name": b["name"], "os": b["os"], "apps": sorted(b["apps"]), "app_count": len(b["apps"]),
                              "images": len(b["images"]), "unique_cves": by_sev, "fixable_cves": fix_sev,
                              "impact": round(impact, 1)})
        base_list.sort(key=lambda b: (-b["impact"], -b["app_count"]))

        app_list = []
        for a in apps.values():
            a["images"] = sorted(a["images"])
            a["base_images"] = sorted(a["base_images"])
            a["risk"] = round(a["risk"], 1)
            app_list.append(a)
        app_list.sort(key=lambda a: -a["risk"])

        sev_rank = {s: i for i, s in enumerate(SEVERITIES)}
        top = sorted(cves.values(), key=lambda c: (sev_rank.get(c["severity"], 9), -len(c["apps"])))
        top_list = [{**c, "apps": sorted(c["apps"]), "app_count": len(c["apps"]), "pkgs": sorted(c["pkgs"]),
                     "age_days": round((now - c["first_seen"]) / DAY, 1)} for c in top[:cfg.top_cves]]

        return {
            "ready": True,
            "generated_at": now,
            "scan": {"last_run": self.last_run, "duration_seconds": round(self.last_duration, 1),
                     "images": len({w.digest or w.scan_ref for w in self.workloads}),
                     "errors": self.scan_errors, "running": self.running},
            "sla_days": cfg.sla_days,
            "totals": {"apps": len(apps), "base_images": len(base_images),
                       "images": len({w.image for w in self.workloads}),
                       "open": totals_open, "fixable": totals_fix, "sla_breaches": totals_sla,
                       "mttr_days_30d": mttr, "resolved_30d": resolved,
                       "unique_cves": len(cves)},
            "base_images": base_list,
            "apps": app_list,
            "top_cves": top_list,
            "trend": [],
        }

    # ---------------------------------------------------------------- loop
    def loop(self, stop: threading.Event):
        while not stop.is_set():
            try:
                self.run_once()
            except Exception:  # keep the loop alive; error is visible in logs + metrics
                log.exception("scan cycle failed")
                self.scan_errors = [{"image": "*", "error": "cycle failed, see logs"}]
            stop.wait(self.cfg.scan_interval)
