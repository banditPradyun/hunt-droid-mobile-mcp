"""Per-scan SQLite store for findings + captured traffic.

One DB per scan at ``reports/<scanId>/dynamic.db``. Chosen over a server DB so the
service has no hard infra dependency (Mamta's Postgres/pgvector is deferred — a
vector-memory seam can be added later). Thread-safe for the concurrency the
pipeline needs: the mitmproxy addon writes traffic from its own thread while the
passive workers read; SQLite's own locking plus a short busy timeout covers it.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Iterator

from .schema import Finding, TrafficEntry

_SCHEMA = """
CREATE TABLE IF NOT EXISTS traffic (
    id         TEXT PRIMARY KEY,
    scan_id    TEXT,
    ts         REAL,
    screen     TEXT,
    method     TEXT,
    url        TEXT,
    host       TEXT,
    scheme     TEXT,
    status     INTEGER,
    tls        INTEGER,
    data       TEXT               -- full TrafficEntry JSON
);
CREATE TABLE IF NOT EXISTS findings (
    id         TEXT PRIMARY KEY,
    scan_id    TEXT,
    source     TEXT,
    severity   TEXT,
    category   TEXT,
    dedup_key  TEXT,
    data       TEXT               -- full Finding JSON
);
CREATE INDEX IF NOT EXISTS ix_findings_dedup ON findings(dedup_key);
"""


class FindingsStore:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        # Optional live hook: called (outside the DB lock) with (Finding, dedup_key)
        # every time a NEW finding is stored, so the orchestrator can stream it to the
        # web UI over SSE as it's discovered. No-op when unset (tests, CLI).
        self.on_finding = None
        Path(os.path.dirname(db_path) or ".").mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    @classmethod
    def for_scan(cls, report_dir: str, scan_id: str) -> "FindingsStore":
        return cls(os.path.join(report_dir, scan_id, "dynamic.db"))

    # -- traffic ------------------------------------------------------------
    def add_traffic(self, entry: TrafficEntry) -> str:
        if not entry.id:
            entry.id = uuid.uuid4().hex
        if not entry.ts:
            entry.ts = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO traffic "
                "(id,scan_id,ts,screen,method,url,host,scheme,status,tls,data) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (entry.id, entry.scan_id, entry.ts, entry.screen, entry.method,
                 entry.url, entry.host, entry.scheme, entry.status, int(entry.tls),
                 entry.model_dump_json()),
            )
            self._conn.commit()
        return entry.id

    def traffic_count(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM traffic").fetchone()[0]

    def iter_traffic(self, since_ts: float = 0.0) -> Iterator[TrafficEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT data FROM traffic WHERE ts > ? ORDER BY ts", (since_ts,)
            ).fetchall()
        for r in rows:
            yield TrafficEntry.model_validate(json.loads(r["data"]))

    # -- findings -----------------------------------------------------------
    def add_finding(self, finding: Finding, dedup_key: str = "") -> str:
        if not finding.id:
            finding.id = uuid.uuid4().hex
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO findings "
                "(id,scan_id,source,severity,category,dedup_key,data) VALUES (?,?,?,?,?,?,?)",
                (finding.id, "", finding.source, finding.severity, finding.category,
                 dedup_key, finding.model_dump_json()),
            )
            self._conn.commit()
        if self.on_finding is not None:
            try:
                self.on_finding(finding, dedup_key)
            except Exception:  # noqa: BLE001 — a live-stream hook must never break a scan
                pass
        return finding.id

    def has_dedup_key(self, dedup_key: str) -> bool:
        if not dedup_key:
            return False
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM findings WHERE dedup_key = ? LIMIT 1", (dedup_key,)
            ).fetchone()
        return row is not None

    def findings(self) -> list[Finding]:
        with self._lock:
            rows = self._conn.execute("SELECT data FROM findings").fetchall()
        return [Finding.model_validate(json.loads(r["data"])) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "FindingsStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
