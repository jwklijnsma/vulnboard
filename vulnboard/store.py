"""SQLite persistence: scan cache, finding lifecycle (first seen / fixed) and trend snapshots."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from dataclasses import asdict

from .scanner import Finding, ScanResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  ref TEXT PRIMARY KEY, image TEXT, digest TEXT, base_image TEXT, os TEXT,
  scanned_at REAL, error TEXT, findings TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  app_key TEXT, namespace TEXT, app TEXT, cve TEXT, pkg TEXT,
  severity TEXT, layer TEXT, fixed TEXT,
  first_seen REAL, fix_since REAL, last_seen REAL,
  resolved_at REAL, resolution TEXT,
  PRIMARY KEY (app_key, cve, pkg)
);
CREATE INDEX IF NOT EXISTS findings_open ON findings(resolved_at);
CREATE TABLE IF NOT EXISTS trend (
  ts REAL, severity TEXT, open INTEGER, fixable INTEGER
);
CREATE INDEX IF NOT EXISTS trend_ts ON trend(ts);
"""


class Store:
    def __init__(self, path: str):
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock:
            self.db.executescript(SCHEMA)

    # ---- scan cache -------------------------------------------------------
    def cached_scan(self, ref: str, max_age: float) -> ScanResult | None:
        row = self.db.execute("SELECT * FROM scans WHERE ref=?", (ref,)).fetchone()
        if not row or row["error"] or time.time() - row["scanned_at"] > max_age:
            return None
        findings = [Finding(**f) for f in json.loads(row["findings"])]
        return ScanResult(row["image"], row["digest"], row["base_image"], row["os"], findings)

    def save_scan(self, ref: str, res: ScanResult) -> None:
        with self.lock, self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?,?)",
                (ref, res.image, res.digest, res.base_image, res.os, time.time(), res.error,
                 json.dumps([asdict(f) for f in res.findings])))

    # ---- finding lifecycle -----------------------------------------------
    def sync_app(self, app_key: str, namespace: str, app: str, findings: list[Finding], now: float) -> None:
        """Upsert current findings; anything open for this app that is no longer present is 'fixed'."""
        current = {(f.cve, f.pkg): f for f in findings}
        with self.lock, self.db:
            open_rows = self.db.execute(
                "SELECT cve, pkg, fix_since FROM findings WHERE app_key=? AND resolved_at IS NULL",
                (app_key,)).fetchall()
            open_keys = {(r["cve"], r["pkg"]): r for r in open_rows}
            for key, row in open_keys.items():
                if key not in current:
                    self.db.execute(
                        "UPDATE findings SET resolved_at=?, resolution='fixed' WHERE app_key=? AND cve=? AND pkg=?",
                        (now, app_key, *key))
            for key, f in current.items():
                if key in open_keys:
                    fix_since = open_keys[key]["fix_since"] or (now if f.fixed else None)
                    self.db.execute(
                        "UPDATE findings SET severity=?, layer=?, fixed=?, last_seen=?, fix_since=? "
                        "WHERE app_key=? AND cve=? AND pkg=?",
                        (f.severity, f.layer, f.fixed, now, fix_since, app_key, *key))
                else:
                    self.db.execute(
                        "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL,NULL)",
                        (app_key, namespace, app, f.cve, f.pkg, f.severity, f.layer, f.fixed,
                         now, now if f.fixed else None, now))

    def retire_missing_apps(self, present: set[str], now: float) -> None:
        """Apps that disappeared from the cluster: close their findings, but don't count them as fixes."""
        with self.lock, self.db:
            rows = self.db.execute("SELECT DISTINCT app_key FROM findings WHERE resolved_at IS NULL").fetchall()
            for r in rows:
                if r["app_key"] not in present:
                    self.db.execute(
                        "UPDATE findings SET resolved_at=?, resolution='gone' WHERE app_key=? AND resolved_at IS NULL",
                        (now, r["app_key"]))

    def open_findings(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM findings WHERE resolved_at IS NULL").fetchall()

    def resolved_since(self, since: float) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT * FROM findings WHERE resolution='fixed' AND resolved_at >= ?", (since,)).fetchall()

    # ---- trend -------------------------------------------------------------
    def add_trend(self, now: float, counts: dict[str, tuple[int, int]]) -> None:
        with self.lock, self.db:
            for sev, (open_, fixable) in counts.items():
                self.db.execute("INSERT INTO trend VALUES (?,?,?,?)", (now, sev, open_, fixable))
            self.db.execute("DELETE FROM trend WHERE ts < ?", (now - 180 * 86400,))

    def trend(self, days: int = 90) -> list[dict]:
        rows = self.db.execute(
            "SELECT ts, severity, open, fixable FROM trend WHERE ts >= ? ORDER BY ts",
            (time.time() - days * 86400,)).fetchall()
        points: dict[float, dict] = {}
        for r in rows:
            p = points.setdefault(r["ts"], {"ts": r["ts"]})
            p[r["severity"]] = r["open"]
            p[r["severity"] + "_fixable"] = r["fixable"]
        return list(points.values())
