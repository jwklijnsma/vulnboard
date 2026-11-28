"""Prometheus metrics, generated from the latest summary on each scrape (no stale label sets)."""
from __future__ import annotations

from prometheus_client.core import GaugeMetricFamily
from prometheus_client.registry import Collector as PromCollector

from .config import SEVERITIES as _ALL

P = "vulnboard_"


class SummaryMetrics(PromCollector):
    def __init__(self, collector):
        self.c = collector

    def collect(self):
        s = self.c.summary
        SEVERITIES = [x for x in _ALL if x in self.c.cfg.severities]
        up = GaugeMetricFamily(P + "ready", "1 when at least one scan cycle finished")
        up.add_metric([], 1 if s.get("ready") else 0)
        yield up
        if not s.get("ready"):
            return
        t = s["totals"]

        g = GaugeMetricFamily(P + "apps", "Number of apps discovered")
        g.add_metric([], t["apps"]); yield g
        g = GaugeMetricFamily(P + "images", "Number of distinct image references running")
        g.add_metric([], t["images"]); yield g
        g = GaugeMetricFamily(P + "base_images", "Number of distinct base images")
        g.add_metric([], t["base_images"]); yield g
        g = GaugeMetricFamily(P + "unique_cves", "Distinct open CVE IDs across all apps")
        g.add_metric([], t["unique_cves"]); yield g

        g = GaugeMetricFamily(P + "open_findings", "Open findings (app x CVE x package) by severity",
                              labels=["severity", "fixable"])
        for sev in SEVERITIES:
            g.add_metric([sev, "true"], t["fixable"][sev])
            g.add_metric([sev, "false"], t["open"][sev] - t["fixable"][sev])
        yield g

        g = GaugeMetricFamily(P + "sla_breaches", "Fixable findings older than their SLA", labels=["severity"])
        for sev in SEVERITIES:
            g.add_metric([sev], t["sla_breaches"][sev])
        yield g

        g = GaugeMetricFamily(P + "sla_days", "Configured SLA in days", labels=["severity"])
        for sev, d in s["sla_days"].items():
            g.add_metric([sev], d)
        yield g

        g = GaugeMetricFamily(P + "mttr_days", "Mean time to remediate (fix available -> gone), last 30d",
                              labels=["severity"])
        for sev, v in t["mttr_days_30d"].items():
            if v is not None:
                g.add_metric([sev], v)
        yield g
        g = GaugeMetricFamily(P + "resolved_findings_30d", "Findings fixed in the last 30 days", labels=["severity"])
        for sev in SEVERITIES:
            g.add_metric([sev], t["resolved_30d"][sev])
        yield g

        # per app
        labels = ["namespace", "app", "team"]
        vul = GaugeMetricFamily(P + "app_vulnerabilities", "Open findings per app",
                                labels=labels + ["severity", "layer"])
        fix = GaugeMetricFamily(P + "app_fixable_vulnerabilities", "Open fixable findings per app",
                                labels=labels + ["severity"])
        sla = GaugeMetricFamily(P + "app_sla_breaches", "SLA breaches per app", labels=labels + ["severity"])
        age = GaugeMetricFamily(P + "app_oldest_fixable_age_days", "Age of oldest fixable finding",
                                labels=labels + ["severity"])
        risk = GaugeMetricFamily(P + "app_risk_score", "Weighted risk score (fixable weighs more)", labels=labels)
        info = GaugeMetricFamily(P + "app_base_image_info", "App to base image mapping",
                                 labels=labels + ["base_image"])
        err = GaugeMetricFamily(P + "app_scan_error", "1 if an image of this app failed to scan", labels=labels)
        for a in s["apps"]:
            lv = [a["namespace"], a["app"], a["team"]]
            for sev in SEVERITIES:
                vul.add_metric(lv + [sev, "base"], a["base"][sev])
                vul.add_metric(lv + [sev, "app"], a["app_layer"][sev])
                fix.add_metric(lv + [sev], a["fixable"][sev])
                sla.add_metric(lv + [sev], a["sla_breaches"][sev])
                age.add_metric(lv + [sev], a["oldest_fixable_days"][sev])
            risk.add_metric(lv, a["risk"])
            err.add_metric(lv, 1 if a["scan_error"] else 0)
            for b in a["base_images"]:
                info.add_metric(lv + [b], 1)
        yield from (vul, fix, sla, age, risk, info, err)

        # per base image
        bc = GaugeMetricFamily(P + "base_image_cves", "Distinct CVEs in the base (OS) layer",
                               labels=["base_image", "severity", "fixable"])
        ba = GaugeMetricFamily(P + "base_image_apps", "Apps built on this base image", labels=["base_image"])
        bi = GaugeMetricFamily(P + "base_image_upgrade_impact",
                               "Weighted fixable base CVEs x apps: what bumping this base clears",
                               labels=["base_image"])
        for b in s["base_images"]:
            for sev in SEVERITIES:
                bc.add_metric([b["name"], sev, "true"], b["fixable_cves"][sev])
                bc.add_metric([b["name"], sev, "false"], b["unique_cves"][sev] - b["fixable_cves"][sev])
            ba.add_metric([b["name"]], b["app_count"])
            bi.add_metric([b["name"]], b["impact"])
        yield from (bc, ba, bi)

        # most widespread critical/high CVEs (bounded cardinality)
        cv = GaugeMetricFamily(P + "cve_affected_apps", "Apps affected by a CRITICAL/HIGH CVE",
                               labels=["cve", "severity", "layer", "fixable"])
        for c in s["top_cves"]:
            if c["severity"] in ("CRITICAL", "HIGH"):
                cv.add_metric([c["cve"], c["severity"], c["layer"], str(c["fixable"]).lower()], c["app_count"])
        yield cv

        sc = s["scan"]
        g = GaugeMetricFamily(P + "last_scan_timestamp_seconds", "End of last scan cycle")
        g.add_metric([], sc["last_run"]); yield g
        g = GaugeMetricFamily(P + "scan_duration_seconds", "Duration of last scan cycle")
        g.add_metric([], sc["duration_seconds"]); yield g
        g = GaugeMetricFamily(P + "scan_errors", "Images that failed to scan in last cycle")
        g.add_metric([], len(sc["errors"])); yield g
