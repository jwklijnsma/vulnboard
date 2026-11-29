"""Remediation plans: a rule-based quick plan (always) and a local Ollama advice (on request).

The quick plan comes straight from the scan data: which packages have a fixed version, which apps
need a rebuild. The model gets the same facts and writes a plan a person can follow; it is told to
use only the CVEs and versions it was given, so it cannot invent a fix that doesn't exist.
"""
from __future__ import annotations

import logging
import queue
import secrets
import threading
from collections import defaultdict

from .config import Config
from .ollama import OllamaClient, OllamaError

log = logging.getLogger(__name__)
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
MAX_FINDINGS_IN_PROMPT = 60

ADVICE_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "priority": {"type": "string", "enum": ["now", "this sprint", "planned"]},
        "recommended_base": {"type": "string"},
        "steps": {"type": "array", "items": {
            "type": "object",
            "properties": {"title": {"type": "string"}, "detail": {"type": "string"}},
            "required": ["title", "detail"]}},
        "dockerfile": {"type": "string"},
        "risks": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "priority", "steps"],
}

SYSTEM = """You are a container security engineer who helps platform teams fix vulnerabilities in
container images that run on Kubernetes and OpenShift. You get the scan results of one base image or
one app, produced by Trivy. Write a remediation plan the team can follow today.

Rules:
- Use only the CVE IDs, packages and fixed versions you are given. Never invent CVEs or versions.
- Base layer (OS packages) is fixed by rebuilding on a newer base image tag, not by patching apps one
  by one. Say which tag family to move to (same distro major first; e.g. ubi9-minimal for UBI,
  a newer alpine/debian release) and when a smaller base (ubi-minimal, distroless) removes most of it.
- App layer (language dependencies) is fixed by bumping the dependency; name the package and the
  fixed version.
- CVEs without a fixed version: say so, suggest mitigation or removing the package, don't promise a fix.
- Priority: "now" when there are fixable CRITICAL findings or SLA breaches, "this sprint" for fixable
  HIGH, otherwise "planned".
- "dockerfile": a short Dockerfile snippet showing the change (FROM line, package upgrade), or "".
- Be concrete and short. Answer in {language}. Reply with JSON only."""


# ------------------------------------------------------------------ quick plan (no model)

def _pkg_upgrades(findings: list[dict]) -> list[dict]:
    by_pkg: dict[str, dict] = {}
    for f in findings:
        if not f.get("fixed"):
            continue
        p = by_pkg.setdefault(f["pkg"], {"pkg": f["pkg"], "fixed": set(), "cves": set(), "worst": "UNKNOWN"})
        p["fixed"].add(f["fixed"])
        p["cves"].add(f["cve"])
        if SEV_ORDER.index(f["severity"]) < SEV_ORDER.index(p["worst"]):
            p["worst"] = f["severity"]
    out = [{"pkg": p["pkg"], "fixed": sorted(p["fixed"]), "cves": len(p["cves"]), "worst": p["worst"]}
           for p in by_pkg.values()]
    out.sort(key=lambda p: (SEV_ORDER.index(p["worst"]), -p["cves"], p["pkg"]))
    return out


def quick_plan_base(detail: dict, sla: dict) -> dict:
    findings = detail["findings"]
    fixable = [f for f in findings if f.get("fixed")]
    unfixed = [f for f in findings if not f.get("fixed")]
    counts = defaultdict(int)
    for f in fixable:
        counts[f["severity"]] += 1
    steps = []
    if fixable:
        steps.append(f"Rebuild on the newest {detail['name']} tag (or the next release of the same distro): "
                     f"{len(fixable)} of {len(findings)} OS-layer CVEs have a fixed package.")
        steps.append(f"Rebuild and redeploy the {len(detail['apps'])} app(s) on this base: "
                     + ", ".join(detail["apps"][:12]) + (" …" if len(detail["apps"]) > 12 else ""))
    if unfixed:
        steps.append(f"{len(unfixed)} CVE(s) have no fix yet; check whether the packages are needed at all "
                     "(a minimal or distroless base drops most of them).")
    if not findings:
        steps.append("Nothing to do: no OS-layer findings on this base image.")
    priority = "now" if counts["CRITICAL"] else "this sprint" if counts["HIGH"] else "planned"
    return {"priority": priority, "steps": steps, "upgrades": _pkg_upgrades(findings),
            "fixable": len(fixable), "unfixed": len(unfixed),
            "sla_note": f"SLA: critical {sla.get('CRITICAL')} d, high {sla.get('HIGH')} d after a fix is available."}


def quick_plan_app(app: dict, findings: list[dict]) -> dict:
    base = [f for f in findings if f["layer"] == "base"]
    applayer = [f for f in findings if f["layer"] == "app"]
    steps = []
    if base:
        n = sum(1 for f in base if f.get("fixed"))
        steps.append(f"Base layer: {len(base)} finding(s), {n} fixable, cleared by rebuilding on a newer "
                     f"{', '.join(app['base_images']) or 'base image'} (see the base image page).")
    if applayer:
        ups = _pkg_upgrades(applayer)
        if ups:
            steps.append("App layer: bump " + ", ".join(f"{u['pkg']} → {'/'.join(u['fixed'])}" for u in ups[:8])
                         + (" …" if len(ups) > 8 else ""))
        unf = sum(1 for f in applayer if not f.get("fixed"))
        if unf:
            steps.append(f"App layer: {unf} finding(s) without a fix; check if the dependency can go.")
    breaches = sum(app["sla_breaches"].values())
    if breaches:
        steps.insert(0, f"{breaches} finding(s) are past their SLA: start with those.")
    if not findings:
        steps.append("Nothing to do: no open findings.")
    crit = app["fixable"]["CRITICAL"]
    priority = "now" if crit or breaches else "this sprint" if app["fixable"]["HIGH"] else "planned"
    return {"priority": priority, "steps": steps, "upgrades": _pkg_upgrades(applayer)}


# ------------------------------------------------------------------ model advice

def _finding_lines(findings: list[dict]) -> str:
    rows = sorted(findings, key=lambda f: (SEV_ORDER.index(f["severity"]), f["cve"]))[:MAX_FINDINGS_IN_PROMPT]
    lines = [f"- {f['severity']} {f['cve']} {f['pkg']} {','.join(f['installed']) if isinstance(f.get('installed'), list) else f.get('installed', '')}"
             f" -> {f['fixed'] or 'no fix'} [{f.get('layer', 'base')}]" for f in rows]
    if len(findings) > len(rows):
        lines.append(f"- … and {len(findings) - len(rows)} lower-severity findings")
    return "\n".join(lines)


def build_prompt(kind: str, target: str, collector) -> str:
    s = collector.summary
    if kind == "base":
        d = collector.base_details.get(target)
        if not d:
            raise KeyError(target)
        b = next((x for x in s["base_images"] if x["name"] == target), {})
        return (f"Base image: {target} (OS: {d['os']})\n"
                f"Used by {len(d['apps'])} apps: {', '.join(d['apps'][:40])}\n"
                f"Distinct OS-layer CVEs by severity: {b.get('unique_cves')}; fixable: {b.get('fixable_cves')}\n"
                f"Findings (severity, CVE, package, installed -> fixed):\n{_finding_lines(d['findings'])}\n")
    app = next((a for a in s["apps"] if a["key"] == target), None)
    if not app:
        raise KeyError(target)
    rows = [dict(r) for r in collector.store.open_findings() if r["app_key"] == target]
    return (f"App: {target} (team: {app['team'] or 'unknown'})\nImages: {', '.join(app['images'])}\n"
            f"Base image(s): {', '.join(app['base_images'])}\n"
            f"SLA breaches: {app['sla_breaches']}; fixable: {app['fixable']}\n"
            f"Findings (severity, CVE, package, installed -> fixed [layer]):\n{_finding_lines(rows)}\n")


class Advisor:
    """One background worker, so the GPU box gets one request at a time."""

    def __init__(self, cfg: Config, collector):
        self.cfg = cfg
        self.collector = collector
        self.store = collector.store
        self.q: queue.Queue = queue.Queue()
        self.store.fail_unfinished_advice()
        threading.Thread(target=self._worker, daemon=True, name="advisor").start()

    def client(self, model: str | None = None) -> OllamaClient:
        return OllamaClient(self.cfg.ollama_host, model or self.cfg.model, api_key=self.cfg.api_key,
                            timeout=self.cfg.ollama_timeout,
                            num_ctx=self.cfg.num_ctx, num_predict=2048)

    def submit(self, kind: str, target: str, model: str | None = None) -> str:
        if kind not in ("base", "app"):
            raise ValueError("kind must be base or app")
        build_prompt(kind, target, self.collector)   # KeyError for an unknown target, before queueing
        id_ = secrets.token_hex(6)
        self.store.add_advice(id_, kind, target, model or self.cfg.model)
        self.q.put((id_, kind, target, model))
        return id_

    def run(self, kind: str, target: str, model: str | None = None) -> dict:
        system = SYSTEM.replace("{language}", "Dutch" if self.cfg.language == "nl" else "English")
        return self.client(model).chat_json(system, build_prompt(kind, target, self.collector), ADVICE_SCHEMA)

    def _worker(self):
        while True:
            id_, kind, target, model = self.q.get()
            self.store.update_advice(id_, "running")
            try:
                result = self.run(kind, target, model)
                self.store.update_advice(id_, "done", result)
            except (OllamaError, ValueError, KeyError, OSError) as exc:
                log.warning("advice %s for %s failed: %s", kind, target, exc)
                self.store.update_advice(id_, "failed", error=str(exc)[:500])
            except Exception as exc:  # keep the worker alive
                log.exception("advice failed")
                self.store.update_advice(id_, "failed", error=str(exc)[:500])
