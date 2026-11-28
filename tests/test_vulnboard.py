import json
from pathlib import Path

from vulnboard.collector import Collector
from vulnboard.config import Config
from vulnboard.discovery import Workload, _digest_from_image_id
from vulnboard.scanner import Finding, ScanResult, detect_base_image, parse_report
from vulnboard.store import Store

FIX = json.loads((Path(__file__).parent / "fixtures" / "trivy_alpine.json").read_text())


def test_parse_report_layers_dedupe_and_severity_filter():
    cfg = Config()
    res = parse_report(FIX, "img", "", cfg)
    assert res.base_image == "alpine:3.19"
    assert res.digest == "sha256:1111"
    cves = {(f.cve, f.layer, f.fixable) for f in res.findings}
    assert cves == {("CVE-2024-0001", "base", True), ("CVE-2024-0002", "base", False),
                    ("CVE-2024-1000", "app", True)}  # duplicate + UNKNOWN dropped


def test_base_image_detection_order():
    cfg = Config(base_overrides=[{"match": r"/java/", "base": "ubi9/openjdk-17"}])
    assert detect_base_image(FIX, "reg/java/x:1", cfg) == "ubi9/openjdk-17"
    rep = json.loads(json.dumps(FIX))
    rep["Metadata"]["ImageConfig"]["config"]["Labels"]["org.opencontainers.image.base.name"] = "docker.io/library/alpine:3.19@sha256:abc"
    assert detect_base_image(rep, "x", Config()) == "docker.io/library/alpine:3.19"
    rep["Metadata"]["ImageConfig"]["config"]["Labels"] = {"com.redhat.component": "ubi9-minimal-container", "version": "9.4"}
    assert detect_base_image(rep, "x", Config()) == "ubi9-minimal:9.4"
    rep["Metadata"]["ImageConfig"]["config"]["Labels"] = {}
    rep["Metadata"]["OS"] = {"Family": "debian", "Name": "12.5"}
    assert detect_base_image(rep, "x", Config()) == "debian:12"


def test_digest_from_image_id():
    assert _digest_from_image_id("docker-pullable://quay.io/a/b@sha256:ff") == ("quay.io/a/b@sha256:ff", "sha256:ff")
    assert _digest_from_image_id("") == ("", "")


def _collector(findings_by_image, workloads):
    cfg = Config(db_path=":memory:", concurrency=1, rescan_after=0)
    store = Store(":memory:")
    scan = lambda image, digest, _c: ScanResult(image, digest, "alpine:3.19", "alpine",
                                                list(findings_by_image[image]))
    return Collector(cfg, store, lambda _c: workloads, scan), store


def test_lifecycle_fix_mttr_and_sla():
    wl = [Workload("ns", "a", "t", "img-a", "img-a", "sha256:a"), Workload("ns", "b", "t", "img-b", "img-b", "sha256:b")]
    crit = Finding("CVE-1", "openssl", "1", "2", "CRITICAL", "base")
    high = Finding("CVE-2", "lib", "1", "", "HIGH", "app")
    data = {"img-a": [crit, high], "img-b": [crit]}
    col, store = _collector(data, wl)
    s = col.run_once()
    assert s["totals"]["open"]["CRITICAL"] == 2 and s["totals"]["fixable"]["HIGH"] == 0
    assert s["base_images"][0]["app_count"] == 2
    assert s["top_cves"][0]["cve"] == "CVE-1" and s["top_cves"][0]["app_count"] == 2

    # backdate so it's over the 7d SLA
    with store.db:
        store.db.execute("UPDATE findings SET first_seen=first_seen-10*86400, fix_since=fix_since-10*86400")
    s = col.build_summary()
    assert s["totals"]["sla_breaches"]["CRITICAL"] == 2
    assert s["totals"]["sla_breaches"]["HIGH"] == 0  # no fix -> no SLA

    # app a bumps its base: CVE-1 disappears for a only
    data["img-a"] = [high]
    s = col.run_once()
    assert s["totals"]["open"]["CRITICAL"] == 1
    assert s["totals"]["resolved_30d"]["CRITICAL"] == 1
    assert s["totals"]["mttr_days_30d"]["CRITICAL"] >= 10

    # app b removed from cluster: closed as 'gone', not counted as a fix
    col.discover_fn = lambda _c: wl[:1]
    s = col.run_once()
    assert s["totals"]["open"]["CRITICAL"] == 0
    assert s["totals"]["resolved_30d"]["CRITICAL"] == 1


def test_failed_scan_does_not_mark_fixed():
    wl = [Workload("ns", "a", "", "img-a", "img-a", "sha256:a")]
    col, _store = _collector({"img-a": [Finding("CVE-1", "p", "1", "2", "HIGH", "base")]}, wl)
    col.run_once()
    col.scan_fn = lambda image, digest, _c: ScanResult(image, digest, "", "", error="registry 401")
    s = col.run_once()
    assert s["totals"]["open"]["HIGH"] == 1
    assert s["apps"][0]["scan_error"] is True
    assert s["totals"]["resolved_30d"]["HIGH"] == 0


def test_report_and_fail_on(tmp_path):
    from vulnboard import report
    wl = [Workload("ns", "a", "t", "img-a", "img-a", "sha256:a")]
    col, _ = _collector({"img-a": [Finding("CVE-1", "openssl", "1", "2", "HIGH", "base"),
                                   Finding("CVE-2", "lib", "1", "", "CRITICAL", "app")]}, wl)
    s = col.run_once()
    files = report.write(s, tmp_path)
    assert (tmp_path / "report.md").read_text().startswith("# vulnboard report")
    assert json.loads((tmp_path / "report.json").read_text())["totals"]["apps"] == 1
    assert report.failing(s, "CRITICAL") == 0      # the critical one has no fix
    assert report.failing(s, "HIGH") == 1
    assert report.failing(s, "none") == 0
    assert len(files) == 2


def test_cli_scan_demo_and_init(tmp_path, monkeypatch, capsys):
    from vulnboard.cli import main
    monkeypatch.chdir(tmp_path)
    rc = main(["scan", "--demo", "--db", str(tmp_path / "db.sqlite"), "--out", str(tmp_path / "out")])
    assert rc == 1                                  # the demo has fixable highs
    assert (tmp_path / "out" / "report.md").exists()
    assert main(["scan", "--demo", "--db", str(tmp_path / "db.sqlite"), "--out", str(tmp_path / "out"),
                 "--fail-on", "none"]) == 0
    assert main(["init"]) == 0 and (tmp_path / ".vulnboard.yml").exists()
    assert main(["init"]) == 1                      # no overwrite without --force


def test_config_env_overrides(monkeypatch):
    monkeypatch.setenv("VULNBOARD_EXCLUDE_NAMESPACES", "kube-.*, openshift-.*")
    monkeypatch.setenv("VULNBOARD_SLA_CRITICAL", "3")
    monkeypatch.setenv("OLLAMA_HOST", "gpu-box:11434")
    cfg = Config.load("/nonexistent")
    assert cfg.excluded("openshift-monitoring") and not cfg.excluded("shop")
    assert cfg.sla_days["CRITICAL"] == 3
    assert cfg.ollama_host == "http://gpu-box:11434"
