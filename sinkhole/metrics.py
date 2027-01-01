"""Counters in the Prometheus text format, served at ``GET /metrics``.

Only totals are exposed. Domain names and client addresses are deliberately not used as
labels: that would copy the household's browsing history into another system, and every
new name would create a new time series.
"""

from __future__ import annotations

import threading
from typing import TYPE_CHECKING

from . import __version__
from .querylog import BLOCKED, CACHED, FAILED, FORWARDED, REFUSED

if TYPE_CHECKING:
    from .resolver import Sinkhole

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
ACTIONS = (BLOCKED, CACHED, FAILED, FORWARDED, REFUSED)


class QueryCounters:
    """Totals since start-up, updated from several server threads.

    Kept in memory rather than counted from the query log, because the log can be turned
    off and is pruned, and a Prometheus counter must never go down.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._actions = dict.fromkeys(ACTIONS, 0)
        self._alerts = 0
        self._latency_s = 0.0
        self._latency_n = 0

    def query(self, action: str, latency_ms: float | None = None) -> None:
        with self._lock:
            self._actions[action] += 1
            if latency_ms is not None:
                self._latency_s += latency_ms / 1000.0
                self._latency_n += 1

    def alert(self) -> None:
        with self._lock:
            self._alerts += 1

    def snapshot(self) -> tuple[dict[str, int], int, float, int]:
        """``(queries by action, alerts, upstream seconds, upstream answers)``."""
        with self._lock:
            return dict(self._actions), self._alerts, self._latency_s, self._latency_n


def _metric(name: str, kind: str, text: str, value: float) -> list[str]:
    return [f"# HELP {name} {text}", f"# TYPE {name} {kind}", f"{name} {value}"]


def render(sinkhole: Sinkhole) -> str:
    """The full ``/metrics`` page."""
    actions, alerts, latency_s, latency_n = sinkhole.counters.snapshot()
    cache = sinkhole.cache.stats()
    lists = sinkhole.policy.lists
    dropped = sinkhole.querylog.dropped if sinkhole.querylog is not None else 0
    lines = [
        "# HELP sinkhole_build_info Version of the running server.",
        "# TYPE sinkhole_build_info gauge",
        f'sinkhole_build_info{{version="{__version__}"}} 1',
        "# HELP sinkhole_queries_total DNS queries answered, by what happened to them.",
        "# TYPE sinkhole_queries_total counter",
        *(f'sinkhole_queries_total{{action="{a}"}} {n}' for a, n in actions.items()),
        "# HELP sinkhole_upstream_latency_seconds Time taken by upstream resolvers.",
        "# TYPE sinkhole_upstream_latency_seconds summary",
        f"sinkhole_upstream_latency_seconds_sum {latency_s:.6f}",
        f"sinkhole_upstream_latency_seconds_count {latency_n}",
    ]
    for name, kind, text, value in (
        ("alerts_total", "counter", "Alerts raised by the detector.", alerts),
        ("cache_hits_total", "counter", "Cache lookups answered from memory.", cache["hits"]),
        ("cache_misses_total", "counter", "Cache lookups that went upstream.", cache["misses"]),
        ("cache_entries", "gauge", "Responses currently cached.", len(sinkhole.cache)),
        (
            "refused_clients_total",
            "counter",
            "Queries refused because the client is not allowed.",
            sinkhole.acl.refused,
        ),
        (
            "rate_limited_total",
            "counter",
            "Queries dropped by the rate limiter.",
            sinkhole.limiter.limited,
        ),
        (
            "upstream_rejected_total",
            "counter",
            "Upstream packets ignored because they failed validation.",
            sinkhole.forwarder.rejected,
        ),
        ("querylog_dropped_total", "counter", "Log rows lost to a full queue.", dropped),
        ("block_rules", "gauge", "Block rules loaded.", len(lists.blocked)),
        ("allow_rules", "gauge", "Allow rules loaded.", len(lists.allowed)),
        ("start_time_seconds", "gauge", "Unix time the server started.", sinkhole.started_at),
    ):
        lines += _metric(f"sinkhole_{name}", kind, text, value)
    return "\n".join(lines) + "\n"
