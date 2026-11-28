"""Prometheus text exposition, generated from the latest summary on each scrape.

Written by hand (no prometheus_client): every scrape renders the current state, so label sets of
apps or base images that are gone simply disappear.
"""
from __future__ import annotations

from .config import SEVERITIES as _ALL

P = "vulnboard_"
CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def _esc(value) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _num(value) -> str:
    if value is None:
        return "NaN"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


class _Out:
    def __init__(self):
        self.lines: list[str] = []

    def gauge(self, name: str, help_: str, samples):
        """samples: iterable of (labels dict, value)."""
        self.lines.append(f"# HELP {P}{name} {help_}")
        self.lines.append(f"# TYPE {P}{name} gauge")
        for labels, value in samples:
            if value is None:
                continue
            lbl = ",".join(f'{k}="{_esc(v)}"' for k, v in labels.items())
            self.lines.append(f"{P}{name}{{{lbl}}} {_num(value)}" if lbl else f"{P}{name} {_num(value)}")

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def render(collector) -> str:
    s = collector.summary
    out = _Out()
    out.gauge("ready", "1 when at least one scan cycle finished", [({}, 1 if s.get("ready") else 0)])
    if not s.get("ready"):
        return out.text()
    sevs = [x for x in _ALL if x in collector.cfg.severities]
    t = s["totals"]

    out.gauge("apps", "Number of apps discovered", [({}, t["apps"])])
    out.gauge("images", "Number of distinct image references running", [({}, t["images"])])
    out.gauge("base_images", "Number of distinct base images", [({}, t["base_images"])])
    out.gauge("unique_cves", "Distinct open CVE IDs across all apps", [({}, t["unique_cves"])])
    out.gauge("open_findings", "Open findings (app x CVE x package) by severity",
              [x for sev in sevs for x in (
                  ({"severity": sev, "fixable": "true"}, t["fixable"][sev]),
                  ({"severity": sev, "fixable": "false"}, t["open"][sev] - t["fixable"][sev]))])
    out.gauge("sla_breaches", "Fixable findings older than their SLA",
              [({"severity": sev}, t["sla_breaches"][sev]) for sev in sevs])
    out.gauge("sla_days", "Configured SLA in days", [({"severity": k}, v) for k, v in s["sla_days"].items()])
    out.gauge("mttr_days", "Mean time to remediate (fix available -> gone), last 30 days",
              [({"severity": k}, v) for k, v in t["mttr_days_30d"].items() if v is not None])
    out.gauge("resolved_findings_30d", "Findings fixed in the last 30 days",
              [({"severity": sev}, t["resolved_30d"][sev]) for sev in sevs])

    apps = s["apps"]

    def lv(a):
        return {"namespace": a["namespace"], "app": a["app"], "team": a["team"]}

    out.gauge("app_vulnerabilities", "Open findings per app",
              [({**lv(a), "severity": sev, "layer": layer}, a[key][sev])
               for a in apps for sev in sevs for layer, key in (("base", "base"), ("app", "app_layer"))])
    out.gauge("app_fixable_vulnerabilities", "Open fixable findings per app",
              [({**lv(a), "severity": sev}, a["fixable"][sev]) for a in apps for sev in sevs])
    out.gauge("app_sla_breaches", "SLA breaches per app",
              [({**lv(a), "severity": sev}, a["sla_breaches"][sev]) for a in apps for sev in sevs])
    out.gauge("app_oldest_fixable_age_days", "Age of the oldest fixable finding",
              [({**lv(a), "severity": sev}, a["oldest_fixable_days"][sev]) for a in apps for sev in sevs])
    out.gauge("app_risk_score", "Weighted risk score (fixable weighs more)", [(lv(a), a["risk"]) for a in apps])
    out.gauge("app_base_image_info", "App to base image mapping",
              [({**lv(a), "base_image": b}, 1) for a in apps for b in a["base_images"]])
    out.gauge("app_scan_error", "1 if an image of this app failed to scan",
              [(lv(a), 1 if a["scan_error"] else 0) for a in apps])

    bases = s["base_images"]
    out.gauge("base_image_cves", "Distinct CVEs in the base (OS) layer",
              [x for b in bases for sev in sevs for x in (
                  ({"base_image": b["name"], "severity": sev, "fixable": "true"}, b["fixable_cves"][sev]),
                  ({"base_image": b["name"], "severity": sev, "fixable": "false"},
                   b["unique_cves"][sev] - b["fixable_cves"][sev]))])
    out.gauge("base_image_apps", "Apps built on this base image", [({"base_image": b["name"]}, b["app_count"]) for b in bases])
    out.gauge("base_image_upgrade_impact", "Weighted fixable base CVEs x apps: what bumping this base clears",
              [({"base_image": b["name"]}, b["impact"]) for b in bases])
    out.gauge("cve_affected_apps", "Apps affected by a CRITICAL/HIGH CVE",
              [({"cve": c["cve"], "severity": c["severity"], "layer": c["layer"],
                 "fixable": str(c["fixable"]).lower()}, c["app_count"])
               for c in s["top_cves"] if c["severity"] in ("CRITICAL", "HIGH")])

    sc = s["scan"]
    out.gauge("last_scan_timestamp_seconds", "End of the last scan cycle", [({}, sc["last_run"])])
    out.gauge("scan_duration_seconds", "Duration of the last scan cycle", [({}, sc["duration_seconds"])])
    out.gauge("scan_errors", "Images that failed to scan in the last cycle", [({}, len(sc["errors"]))])
    return out.text()
