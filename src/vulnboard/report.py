"""Reports for `vulnboard scan`: Markdown for people, JSON for tools."""
from __future__ import annotations

import json
import time
from pathlib import Path

from . import __version__

SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def _row(cells) -> str:
    return "| " + " | ".join(str(c) for c in cells) + " |"


def markdown(s: dict) -> str:
    t = s["totals"]
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(s["generated_at"]))
    out = [f"# vulnboard report ({when})", "",
           (f"{t['apps']} apps, {t['images']} images on {t['base_images']} base images; "
            f"{t['unique_cves']} distinct CVEs."), "",
           "## Totals", "", _row(["Severity", "Open", "Fixable", "SLA breaches", "SLA (days)", "MTTR 30 d"]),
           _row(["---"] * 6)]
    for sev in SEV:
        m = t["mttr_days_30d"].get(sev)
        out.append(_row([sev.title(), t["open"][sev], t["fixable"][sev], t["sla_breaches"][sev],
                         s["sla_days"].get(sev, "-"), "-" if m is None else f"{m} d"]))
    out += ["", "## Base images (by upgrade impact)", "",
            _row(["Base image", "Apps", "Critical", "High", "Fixable C+H", "Upgrade impact"]), _row(["---"] * 6)]
    for b in s["base_images"]:
        out.append(_row([f"`{b['name']}`", b["app_count"], b["unique_cves"]["CRITICAL"], b["unique_cves"]["HIGH"],
                         b["fixable_cves"]["CRITICAL"] + b["fixable_cves"]["HIGH"], b["impact"]]))
    out += ["", "## Apps (top 30 by risk)", "",
            _row(["App", "Team", "Base image", "Critical", "High", "Fixable", "SLA breaches", "Risk"]),
            _row(["---"] * 8)]
    for a in s["apps"][:30]:
        tot = {k: a["base"][k] + a["app_layer"][k] for k in SEV}
        out.append(_row([f"`{a['key']}`", a["team"] or "-", ", ".join(a["base_images"]) or "-", tot["CRITICAL"],
                         tot["HIGH"], sum(a["fixable"].values()), sum(a["sla_breaches"].values()), a["risk"]]))
    out += ["", "## Most widespread CVEs", "", _row(["CVE", "Severity", "Apps", "Layer", "Package", "Fixed in"]),
            _row(["---"] * 6)]
    for c in s["top_cves"][:25]:
        out.append(_row([c["cve"], c["severity"].title(), c["app_count"], c["layer"], ", ".join(c["pkgs"]),
                         c["fixed"] or "no fix"]))
    if s["scan"]["errors"]:
        out += ["", "## Scan errors", ""] + [f"- `{e['image']}`: {e['error']}" for e in s["scan"]["errors"]]
    out += ["", f"_vulnboard {__version__}_", ""]
    return "\n".join(out)


def write(s: dict, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    md = out_dir / "report.md"
    js = out_dir / "report.json"
    md.write_text(markdown(s))
    js.write_text(json.dumps({"version": __version__, **s}, indent=2, default=str))
    return [md, js]


def failing(s: dict, fail_on: str) -> int:
    """Number of fixable findings at or above `fail_on`."""
    fail_on = fail_on.upper()
    if fail_on in ("NONE", "NEVER", ""):
        return 0
    levels = SEV[: SEV.index(fail_on) + 1] if fail_on in SEV else SEV[:2]
    return sum(s["totals"]["fixable"][sev] for sev in levels)
