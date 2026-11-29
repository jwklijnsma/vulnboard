"""vulnboard command line.

    vulnboard serve        dashboard, API and /metrics; scans on a timer (default command)
    vulnboard scan         one scan cycle, reports in .vulnboard/, exit code for CI
    vulnboard advise       remediation advice from a local Ollama model
    vulnboard doctor       check Trivy, cluster access and Ollama
    vulnboard init         write a sample .vulnboard.yml
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import __version__
from .config import SAMPLE, Config

COMMANDS = {"serve", "scan", "advise", "doctor", "init"}


def trivy_version(cfg: Config) -> str | None:
    exe = shutil.which(cfg.trivy_bin)
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "--version", "--format", "json"], capture_output=True, text=True, timeout=30, check=False)
        return json.loads(out.stdout).get("Version", "?")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return "?"


def make_collector(cfg: Config, warm_up: bool = True):
    from .collector import Collector
    from .store import Store
    store = Store(cfg.db_path)
    if cfg.source == "demo":
        from .demo import make, seed_history
        discover_fn, scan_fn = make(cfg)
        col = Collector(cfg, store, discover_fn, scan_fn)
        if warm_up:
            fresh = not store.open_findings()
            col.run_once()
            if fresh:
                seed_history(store)
            col.run_once()
        return col
    return Collector(cfg, store)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", help="config file (default: ./.vulnboard.yml, ~/.vulnboard.yml)")
    p.add_argument("--demo", action="store_true", help="synthetic cluster with 90 apps; no cluster or Trivy needed")
    p.add_argument("--source", choices=["kubernetes", "static", "demo"])
    p.add_argument("--db", help="SQLite file with history (default: ~/.cache/vulnboard/vulnboard.db)")
    p.add_argument("--namespaces", help="comma-separated namespaces (default: all)")
    p.add_argument("--exclude", help="comma-separated namespace regexes to skip")
    p.add_argument("--trivy-server", help="Trivy server URL (client/server mode)")
    p.add_argument("--host", dest="ollama_host", help="Ollama URL (default: $OLLAMA_HOST or http://127.0.0.1:11434)")
    p.add_argument("--model", help="Ollama model for advice")
    p.add_argument("-v", "--verbose", action="store_true")


def _cfg(args) -> Config:
    cfg = Config.load(args.config)
    if args.demo:
        cfg.source = "demo"
    for attr in ("source", "ollama_host", "model", "trivy_server"):
        if getattr(args, attr, None):
            setattr(cfg, attr, getattr(args, attr))
    if args.db:
        cfg.db_path = args.db
    if args.namespaces:
        cfg.namespaces = [x.strip() for x in args.namespaces.split(",") if x.strip()]
    if args.exclude:
        cfg.exclude_namespaces = [x.strip() for x in args.exclude.split(",") if x.strip()]
    if getattr(args, "interval", None):
        cfg.scan_interval = args.interval
    if getattr(args, "fail_on", None):
        cfg.fail_on = args.fail_on.upper()
    return cfg


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vulnboard", description="Vulnerability metrics per app and base image, "
                                "with Trivy, Prometheus and a local Ollama model.")
    p.add_argument("--version", action="version", version=f"vulnboard {__version__}")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("serve", help="web UI, API and /metrics; scans on a timer (default command)")
    _common(s)
    s.add_argument("--bind", default=os.environ.get("VULNBOARD_BIND", "127.0.0.1"))
    s.add_argument("--port", type=int, default=int(os.environ.get("VULNBOARD_PORT", "8080")))
    s.add_argument("--token", help="access token (default: $VULNBOARD_WEB_TOKEN or a random one)")
    s.add_argument("--no-auth", action="store_true", help="no access token (only on localhost)")
    s.add_argument("--interval", type=int, help="seconds between scan cycles")
    s.add_argument("--open", action="store_true", help="open the browser")

    sc = sub.add_parser("scan", help="one scan cycle; reports in .vulnboard/")
    _common(sc)
    sc.add_argument("--out", default=".vulnboard", help="report folder (default: .vulnboard)")
    sc.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"],
                    help="exit 1 on a fixable finding at or above this (default: high)")
    sc.add_argument("--json", action="store_true", help="print the JSON summary to stdout")

    a = sub.add_parser("advise", help="remediation advice from a local Ollama model")
    _common(a)
    tgt = a.add_mutually_exclusive_group(required=True)
    tgt.add_argument("--base", help="base image name as shown in the dashboard, e.g. alpine:3.19")
    tgt.add_argument("--app", help="namespace/app")
    tgt.add_argument("--top", type=int, metavar="N", help="the N base images with the highest upgrade impact")

    d = sub.add_parser("doctor", help="check Trivy, cluster access and Ollama")
    _common(d)

    i = sub.add_parser("init", help="write a sample .vulnboard.yml")
    i.add_argument("--force", action="store_true")
    return p


def cmd_serve(args) -> int:
    from .web.server import serve
    cfg = _cfg(args)
    col = make_collector(cfg)
    return serve(cfg, col, bind=args.bind, port=args.port, token=args.token, no_auth=args.no_auth,
                 open_browser=args.open, verbose=args.verbose)


def cmd_scan(args) -> int:
    from . import report
    cfg = _cfg(args)
    col = make_collector(cfg, warm_up=False)
    if cfg.source == "demo":
        col = make_collector(cfg)
        s = col.summary
    else:
        s = col.run_once()
    files = report.write(s, Path(args.out))
    t = s["totals"]
    print(f"{t['apps']} apps, {t['images']} images, {t['base_images']} base images; open critical "
          f"{t['open']['CRITICAL']} (fixable {t['fixable']['CRITICAL']}), high {t['open']['HIGH']} "
          f"(fixable {t['fixable']['HIGH']}); SLA breaches {sum(t['sla_breaches'].values())}", file=sys.stderr)
    for f in files:
        print(f"  {f}", file=sys.stderr)
    if s["scan"]["errors"]:
        print(f"  {len(s['scan']['errors'])} image(s) failed to scan, see report.md", file=sys.stderr)
    if args.json:
        print(json.dumps(s, default=str))
    bad = report.failing(s, cfg.fail_on)
    if bad:
        print(f"{bad} fixable finding(s) at or above {cfg.fail_on}", file=sys.stderr)
        return 1
    return 0


def cmd_advise(args) -> int:
    from .advisor import Advisor, quick_plan_base
    from .ollama import OllamaError
    cfg = _cfg(args)
    col = make_collector(cfg)
    if cfg.source != "demo":
        col.run_once()
    adv = Advisor.__new__(Advisor)          # no worker thread for a one-shot run
    adv.cfg, adv.collector, adv.store = cfg, col, col.store
    if args.top:
        targets = [("base", b["name"]) for b in col.summary["base_images"][: args.top]]
    elif args.base:
        targets = [("base", args.base)]
    else:
        targets = [("app", args.app)]
    rc = 0
    for kind, target in targets:
        print(f"\n## {kind}: {target}\n")
        if kind == "base" and target in col.base_details:
            plan = quick_plan_base(col.base_details[target], cfg.sla_days)
            print("Quick plan (" + plan["priority"] + "):")
            for step in plan["steps"]:
                print(f"  - {step}")
        try:
            res = adv.run(kind, target)
        except KeyError:
            print(f"unknown {kind}: {target}", file=sys.stderr)
            rc = 2
            continue
        except OllamaError as exc:
            print(f"Ollama: {exc}", file=sys.stderr)
            rc = 2
            continue
        print(f"\nAdvice from {cfg.model} (priority: {res.get('priority')}):\n\n{res.get('summary', '')}\n")
        if res.get("recommended_base"):
            print(f"Recommended base: {res['recommended_base']}\n")
        for n, st in enumerate(res.get("steps") or [], 1):
            print(f"{n}. {st.get('title')}\n   {st.get('detail')}")
        if res.get("dockerfile"):
            print(f"\n```dockerfile\n{res['dockerfile'].strip()}\n```")
        for r in res.get("risks") or []:
            print(f"! {r}")
    return rc


def cmd_doctor(args) -> int:
    from .ollama import OllamaClient
    cfg = _cfg(args)
    ok = True

    def line(good: bool | None, text: str):
        mark = {True: "ok  ", False: "FAIL", None: "warn"}[good]
        print(f"[{mark}] {text}")

    print(f"vulnboard {__version__}, source: {cfg.source}, db: {cfg.db_path}")
    if cfg.source != "demo":
        tv = trivy_version(cfg)
        line(bool(tv), f"trivy {tv}" if tv else f"trivy not found ({cfg.trivy_bin})")
        ok &= bool(tv)
        if cfg.trivy_server:
            line(None, f"trivy server mode: {cfg.trivy_server}")
    if cfg.source == "kubernetes":
        try:
            from .discovery import from_kubernetes
            wl = from_kubernetes(cfg)
            line(True, f"cluster: {len(wl)} container images in {len({w.namespace for w in wl})} namespaces")
        except Exception as exc:  # noqa: BLE001
            line(False, f"cluster access: {str(exc).splitlines()[0][:200]}")
            ok = False
    client = OllamaClient(cfg.ollama_host, cfg.model, api_key=cfg.api_key)
    try:
        v = client.version()
        has = client.has_model()
        line(True, f"Ollama {v} at {cfg.ollama_host}")
        line(True if has else None, f"model {cfg.model}" + ("" if has else f" not pulled (ollama pull {cfg.model})"))
    except Exception as exc:  # noqa: BLE001
        line(None, f"Ollama at {cfg.ollama_host} unreachable ({exc.__class__.__name__}); advice is off, "
                   "everything else works")
    return 0 if ok else 1


def cmd_init(args) -> int:
    path = Path(".vulnboard.yml")
    if path.exists() and not args.force:
        print(f"{path} exists (use --force)", file=sys.stderr)
        return 1
    path.write_text(SAMPLE)
    print(f"wrote {path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0] not in COMMANDS and argv[0] not in ("-h", "--help", "--version")):
        argv.insert(0, "serve")
    args = parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if getattr(args, "verbose", False) else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    return {"serve": cmd_serve, "scan": cmd_scan, "advise": cmd_advise, "doctor": cmd_doctor,
            "init": cmd_init}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
