"""HTTP server: dashboard, JSON API, /metrics, health."""
from __future__ import annotations

import logging
import threading
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Response
from fastapi.responses import FileResponse, JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, generate_latest

from . import __version__
from .collector import Collector
from .config import Config
from .metrics import SummaryMetrics
from .store import Store

log = logging.getLogger("vulnboard")
STATIC = Path(__file__).parent / "static"


def build(cfg: Config | None = None, start_loop: bool = True) -> FastAPI:
    cfg = cfg or Config.load()
    store = Store(cfg.db_path)
    if cfg.source == "demo":
        from .demo import make, seed_history
        discover_fn, scan_fn = make(cfg)
        collector = Collector(cfg, store, discover_fn, scan_fn)
        fresh = not store.open_findings()
        collector.run_once()
        if fresh:
            seed_history(store)
        collector.run_once()
    else:
        collector = Collector(cfg, store)

    registry = CollectorRegistry()
    registry.register(SummaryMetrics(collector))
    stop = threading.Event()

    @asynccontextmanager
    async def lifespan(_app):
        if start_loop and cfg.source != "demo":
            threading.Thread(target=collector.loop, args=(stop,), daemon=True, name="scan-loop").start()
        yield
        stop.set()

    app = FastAPI(title="vulnboard", version=__version__, lifespan=lifespan)
    app.state.collector = collector

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/api/summary")
    def summary():
        data = dict(collector.summary)
        if data.get("ready"):
            data["scan"] = {**data["scan"], "running": collector.running}
        return JSONResponse(data)

    @app.get("/api/apps/{namespace}/{name}")
    def app_detail(namespace: str, name: str):
        key = f"{namespace}/{name}"
        rows = [dict(r) for r in store.open_findings() if r["app_key"] == key]
        rows.sort(key=lambda r: ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN").index(r["severity"]))
        return {"key": key, "findings": rows}

    @app.post("/api/scan")
    def trigger():
        if collector.running:
            return {"status": "already running"}
        threading.Thread(target=collector.run_once, daemon=True).start()
        return {"status": "started"}

    @app.get("/metrics", include_in_schema=False)
    def metrics():
        return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"ok": True}

    @app.get("/readyz", include_in_schema=False)
    def readyz():
        ok = bool(collector.summary.get("ready"))
        return JSONResponse({"ready": ok}, status_code=200 if ok else 503)

    return app


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = Config.load()
    uvicorn.run(build(cfg), host=cfg.listen, port=cfg.port, log_level="info")


if __name__ == "__main__":
    main()
