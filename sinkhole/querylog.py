"""SQLite query log and alert store.

Writes go through a queue and are flushed in batches by a background thread,
so the DNS hot path never waits on the SD card. Reads (dashboard, ``sinkhole
stats``) share the same connection behind a lock.
"""

from __future__ import annotations

import logging
import queue
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .detector import Alert

log = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS queries (
    id          INTEGER PRIMARY KEY,
    ts          REAL    NOT NULL,
    client      TEXT    NOT NULL,
    qname       TEXT    NOT NULL,
    qtype       TEXT    NOT NULL,
    action      TEXT    NOT NULL,
    reason      TEXT,
    upstream    TEXT,
    latency_ms  REAL
);
CREATE INDEX IF NOT EXISTS idx_queries_ts ON queries(ts);
CREATE TABLE IF NOT EXISTS alerts (
    id      INTEGER PRIMARY KEY,
    ts      REAL NOT NULL,
    client  TEXT NOT NULL,
    qname   TEXT NOT NULL,
    kind    TEXT NOT NULL,
    detail  TEXT,
    score   INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
"""

# Actions recorded in the log.
FORWARDED = "forwarded"
CACHED = "cached"
BLOCKED = "blocked"
FAILED = "failed"
REFUSED = "refused"


@dataclass
class QueryRecord:
    ts: float
    client: str
    qname: str
    qtype: str
    action: str
    reason: str = ""
    upstream: str | None = None
    latency_ms: float | None = None

    def as_row(self) -> tuple[Any, ...]:
        return (
            self.ts,
            self.client,
            self.qname,
            self.qtype,
            self.action,
            self.reason,
            self.upstream,
            self.latency_ms,
        )


class QueryLog:
    """Batched, thread-safe SQLite logger. Use ``":memory:"`` for tests."""

    def __init__(self, path: str | Path, batch_size: int = 200, flush_interval: float = 1.0):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            if str(path) != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(SCHEMA)
        self._queue: queue.Queue[QueryRecord | Alert] = queue.Queue(maxsize=50_000)
        self._batch_size = batch_size
        self._flush_interval = flush_interval
        self._stop = threading.Event()
        self._writer: threading.Thread | None = None
        self.dropped = 0

    # ---------------------------------------------------------------- writes

    def start(self) -> None:
        """Start the background writer thread."""
        if self._writer is None:
            self._writer = threading.Thread(target=self._run, name="querylog-writer", daemon=True)
            self._writer.start()

    def log_query(self, record: QueryRecord) -> None:
        self._enqueue(record)

    def log_alert(self, alert: Alert) -> None:
        self._enqueue(alert)

    def _enqueue(self, item: QueryRecord | Alert) -> None:
        try:
            self._queue.put_nowait(item)
        except queue.Full:
            self.dropped += 1  # never block DNS answers on logging

    def _run(self) -> None:
        while not self._stop.is_set():
            self._stop.wait(self._flush_interval)
            try:
                self.flush()
            except sqlite3.Error:
                log.exception("query log flush failed")

    def flush(self) -> int:
        """Write everything queued so far. Returns the number of rows written."""
        queries: list[tuple[Any, ...]] = []
        alerts: list[tuple[Any, ...]] = []
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            if isinstance(item, Alert):
                alerts.append(
                    (item.ts, item.client, item.qname, item.kind, item.detail, item.score)
                )
            else:
                queries.append(item.as_row())
        if not queries and not alerts:
            return 0
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                self._conn.executemany(
                    "INSERT INTO queries (ts, client, qname, qtype, action, reason, upstream, latency_ms)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    queries,
                )
                self._conn.executemany(
                    "INSERT INTO alerts (ts, client, qname, kind, detail, score) VALUES (?, ?, ?, ?, ?, ?)",
                    alerts,
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error:
                self._conn.execute("ROLLBACK")
                raise
        return len(queries) + len(alerts)

    def prune(self, retention_days: float, now: float | None = None) -> int:
        """Delete rows older than ``retention_days``. Returns rows deleted."""
        cutoff = (now if now is not None else time.time()) - retention_days * 86_400
        with self._lock:
            n = self._conn.execute("DELETE FROM queries WHERE ts < ?", (cutoff,)).rowcount
            n += self._conn.execute("DELETE FROM alerts WHERE ts < ?", (cutoff,)).rowcount
        return n

    def close(self) -> None:
        self._stop.set()
        if self._writer is not None:
            self._writer.join(timeout=5)
        try:
            self.flush()
        finally:
            with self._lock:
                self._conn.close()

    # ----------------------------------------------------------------- reads

    def _all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(row) for row in self._conn.execute(sql, params).fetchall()]

    def summary(self, minutes: int = 60, now: float | None = None, top: int = 10) -> dict[str, Any]:
        """Aggregate stats for the dashboard and ``sinkhole stats``."""
        now = now if now is not None else time.time()
        since = now - minutes * 60
        totals = self._all(
            "SELECT action, COUNT(*) AS n FROM queries WHERE ts >= ? GROUP BY action", (since,)
        )
        by_action = {row["action"]: row["n"] for row in totals}
        total = sum(by_action.values())
        blocked = by_action.get(BLOCKED, 0)

        buckets = self._all(
            "SELECT CAST((ts - ?) / 60 AS INTEGER) AS bucket,"
            " COUNT(*) AS total, SUM(action = 'blocked') AS blocked"
            " FROM queries WHERE ts >= ? GROUP BY bucket ORDER BY bucket",
            (since, since),
        )
        series = [{"total": 0, "blocked": 0} for _ in range(minutes)]
        for row in buckets:
            idx = int(row["bucket"])
            if 0 <= idx < minutes:
                series[idx] = {"total": row["total"], "blocked": row["blocked"] or 0}

        latency = self._all(
            "SELECT AVG(latency_ms) AS avg_ms FROM queries WHERE ts >= ? AND action = 'forwarded'",
            (since,),
        )[0]["avg_ms"]
        return {
            "window_minutes": minutes,
            "total": total,
            "blocked": blocked,
            "blocked_pct": round(100.0 * blocked / total, 1) if total else 0.0,
            "by_action": by_action,
            "qpm_now": series[-1]["total"] if series else 0,
            "qpm_avg": round(total / minutes, 1) if minutes else 0.0,
            "avg_upstream_ms": round(latency, 1) if latency is not None else None,
            "series": series,
            "top_blocked": self._all(
                "SELECT qname, COUNT(*) AS n FROM queries WHERE ts >= ? AND action = 'blocked'"
                " GROUP BY qname ORDER BY n DESC, qname LIMIT ?",
                (since, top),
            ),
            "top_domains": self._all(
                "SELECT qname, COUNT(*) AS n FROM queries WHERE ts >= ? AND action IN ('forwarded', 'cached')"
                " GROUP BY qname ORDER BY n DESC, qname LIMIT ?",
                (since, top),
            ),
            "top_clients": self._all(
                "SELECT client, COUNT(*) AS n, SUM(action = 'blocked') AS blocked FROM queries"
                " WHERE ts >= ? GROUP BY client ORDER BY n DESC, client LIMIT ?",
                (since, top),
            ),
            "alerts": self.recent_alerts(limit=top),
        }

    def recent_queries(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._all(
            "SELECT ts, client, qname, qtype, action, reason, upstream, latency_ms"
            " FROM queries ORDER BY id DESC LIMIT ?",
            (limit,),
        )

    def recent_alerts(self, limit: int = 20) -> list[dict[str, Any]]:
        return self._all(
            "SELECT ts, client, qname, kind, detail, score FROM alerts ORDER BY id DESC LIMIT ?",
            (limit,),
        )
