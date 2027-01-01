"""The sinkhole engine: turns one raw DNS query into one raw DNS answer.

This module is transport-agnostic (the UDP/TCP servers live in
:mod:`sinkhole.server`), which keeps it easy to test: feed bytes in, get
bytes out.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from .blocklist import (
    ALLOW,
    BLOCK,
    BlocklistManager,
    DomainSet,
    add_to_domain_file,
    normalize_domain,
    remove_from_domain_file,
)
from .cache import DNSCache
from .config import Config
from .detector import Alert, SuspicionDetector
from .dnspacket import (
    RCODE_FORMERR,
    RCODE_NOTIMP,
    RCODE_NXDOMAIN,
    RCODE_REFUSED,
    RCODE_SERVFAIL,
    TYPE_ANY,
    DNSParseError,
    Message,
    any_response,
    blocked_response,
    edns_payload_size,
    error_response,
    make_response,
    parse_message,
    qtype_name,
    truncate_response,
)
from .guard import ClientACL, RateLimiter
from .metrics import QueryCounters
from .policy import ANY_CLIENT, Policy, Verdict
from .querylog import BLOCKED, CACHED, FAILED, FORWARDED, REFUSED, QueryLog, QueryRecord
from .upstream import Forwarder, Upstream, UpstreamError

log = logging.getLogger(__name__)

# Firefox checks this name before enabling DNS-over-HTTPS by default; an
# NXDOMAIN answer tells it the network wants DoH off. See docs/WRITEUP.md.
DOH_CANARY = "use-application-dns.net"
DOH_CANARY_REASON = "DoH canary: NXDOMAIN asks browsers to keep using this resolver"

# Upper bound on names the detector may auto-block, so a stream of random
# names cannot grow memory without limit.
MAX_DYNAMIC_BLOCKS = 10_000

USER_ALLOW_SOURCE = "user-allow"
USER_BLOCK_SOURCE = "user-block"
CONFIG_ALLOW_SOURCE = "config-allowlist"


class Sinkhole:
    """Ties together policy, cache, detector, forwarder and query log."""

    def __init__(
        self,
        config: Config,
        querylog: QueryLog | None = None,
        forwarder: Forwarder | None = None,
        now: Callable[[], datetime] = datetime.now,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self.querylog = querylog
        self.forwarder = forwarder or Forwarder(
            [Upstream.parse(s) for s in config.dns.upstreams], timeout=config.dns.upstream_timeout
        )
        self.cache = DNSCache(
            max_entries=config.dns.cache_size,
            max_ttl=config.dns.cache_max_ttl,
            min_ttl=config.dns.cache_min_ttl,
            negative_ttl=config.dns.negative_ttl,
        )
        self.detector = SuspicionDetector(config.detector, clock=clock)
        self.acl = ClientACL(config.dns.allowed_clients)
        self.limiter = RateLimiter(config.dns.rate_limit_qps, config.dns.rate_limit_burst)
        self.policy = Policy(BlocklistManager(), {}, config.quiet_hours, now)
        self.counters = QueryCounters()
        self.missing_lists: list[str] = []
        self.started_at = clock()
        self._clock = clock
        self._mtimes: dict[Path, int] = {}
        self._edit_lock = threading.Lock()
        self.reload()

    # ------------------------------------------------------------ list loading

    def _watched_files(self) -> list[Path]:
        cfg = self.config
        files = [s.local_path(cfg.lists_dir) for s in cfg.blocklists]
        files += [p for paths in cfg.categories.values() for p in paths]
        files += [cfg.user_allow_path, cfg.user_block_path]
        return files

    @staticmethod
    def _mtime(path: Path) -> int:
        try:
            return os.stat(path).st_mtime_ns
        except OSError:
            return -1

    def reload(self) -> None:
        """(Re)build every list from disk and swap it in atomically."""
        cfg = self.config
        manager = BlocklistManager()
        missing: list[str] = []
        for domain in cfg.allowlist:
            norm = normalize_domain(domain)
            if norm:
                manager.allow(norm, CONFIG_ALLOW_SOURCE)
        for source in cfg.blocklists:
            path = source.local_path(cfg.lists_dir)
            if not path.exists():
                missing.append(source.name)
                continue
            stats = manager.load_file(path, source.name)
            log.info(
                "loaded %s: %d rules (%d duplicates, %d skipped)",
                source.name,
                stats.added,
                stats.duplicates,
                stats.skipped,
            )
        if cfg.user_allow_path.exists():
            manager.load_file(cfg.user_allow_path, USER_ALLOW_SOURCE, force_kind=ALLOW)
        if cfg.user_block_path.exists():
            manager.load_file(cfg.user_block_path, USER_BLOCK_SOURCE, force_kind=BLOCK)

        categories: dict[str, DomainSet] = {}
        for name, paths in cfg.categories.items():
            cat = BlocklistManager()
            for path in paths:
                if path.exists():
                    cat.load_file(path, name, force_kind=BLOCK)
                else:
                    missing.append(f"category:{name}")
            categories[name] = cat.blocked

        self.policy.lists = manager
        self.policy.categories = categories
        self.missing_lists = missing
        self._mtimes = {p: self._mtime(p) for p in self._watched_files()}
        # No need to flush the cache: policy is evaluated before the cache, so
        # a newly blocked name never reaches a stale cached answer.
        if missing:
            log.warning("missing lists (run `sinkhole update`?): %s", ", ".join(missing))

    def reload_if_changed(self) -> bool:
        """Reload if any list file changed on disk (e.g. via ``sinkhole block``)."""
        current = {p: self._mtime(p) for p in self._watched_files()}
        if current != self._mtimes:
            log.info("list files changed on disk; reloading")
            self.reload()
            return True
        return False

    # -------------------------------------------------------- live list edits

    def set_domain(self, domain: str, kind: str, remove: bool = False) -> tuple[bool, str]:
        """Allow or block ``domain`` (or undo that) persistently and in memory.

        Returns ``(changed, normalised_domain)``. Raises ``ValueError`` for an
        invalid domain.
        """
        norm = normalize_domain(domain)
        if not norm:
            raise ValueError(f"not a valid domain: {domain!r}")
        path = self.config.user_allow_path if kind == ALLOW else self.config.user_block_path
        source = USER_ALLOW_SOURCE if kind == ALLOW else USER_BLOCK_SOURCE
        with self._edit_lock:
            target = self.policy.lists.allowed if kind == ALLOW else self.policy.lists.blocked
            if remove:
                changed = remove_from_domain_file(path, norm)
                if target.source_of(norm) == source:
                    target.discard(norm)
            else:
                changed = add_to_domain_file(path, norm)
                target.add(norm, source)
                if kind == ALLOW:
                    self.policy.dynamic.discard(norm)
            self._mtimes[path] = self._mtime(path)
        return changed, norm

    # --------------------------------------------------------------- queries

    def _log(
        self,
        client: str,
        qname: str,
        qtype: int,
        action: str,
        reason: str = "",
        upstream: str | None = None,
        latency_ms: float | None = None,
    ) -> None:
        self.counters.query(action, latency_ms)
        if self.querylog is not None and self.config.log.log_queries:
            self.querylog.log_query(
                QueryRecord(
                    self._clock(),
                    client,
                    qname,
                    qtype_name(qtype),
                    action,
                    reason,
                    upstream,
                    round(latency_ms, 2) if latency_ms is not None else None,
                )
            )

    def _record_alert(self, alert: Alert) -> None:
        log.warning("ALERT %s %s [%s] %s", alert.client, alert.qname, alert.kind, alert.detail)
        self.counters.alert()
        if self.querylog is not None:
            self.querylog.log_alert(alert)

    def _fit(self, response: bytes, query: Message, transport: str) -> bytes:
        """Truncate UDP answers larger than the client (and our cap) allow."""
        limit = edns_payload_size(query, self.config.dns.max_udp_payload)
        if transport == "udp" and len(response) > limit:
            return truncate_response(response)
        return response

    def _auto_block(self, qname: str) -> bool:
        if len(self.policy.dynamic) >= MAX_DYNAMIC_BLOCKS:
            log.warning(
                "detector auto-block list is full (%d); not blocking %s", MAX_DYNAMIC_BLOCKS, qname
            )
            return False
        self.policy.dynamic.add(qname, "detector")
        return True

    @staticmethod
    def is_doh_canary(qname: str) -> bool:
        return qname == DOH_CANARY or qname.endswith("." + DOH_CANARY)

    def handle(self, data: bytes, client: str, transport: str = "udp") -> bytes | None:
        """Answer one query. Returns the response bytes, or ``None`` to stay silent.

        Order matters: the client ACL and the rate limiter run before the
        packet is even parsed, so strangers and floods cost almost nothing.
        """
        if not self.acl.allows(client):
            log.debug("refused query from %s (not in allowed_clients)", client)
            return error_response(data, RCODE_REFUSED)
        if not self.limiter.allow(client):
            return None  # silently drop: replying would feed a reflection flood
        try:
            query = parse_message(data)
        except DNSParseError as exc:
            log.debug("malformed packet from %s: %s", client, exc)
            return error_response(data, RCODE_FORMERR)
        if query.header.qr:
            return None  # never answer responses
        if query.header.opcode != 0:
            return make_response(query, RCODE_NOTIMP).to_bytes()
        if len(query.questions) != 1:
            return make_response(query, RCODE_FORMERR).to_bytes()

        q = query.questions[0]
        qname = q.name.lower()
        dns = self.config.dns
        if q.qtype == TYPE_ANY and dns.refuse_any:
            self._log(client, qname, q.qtype, REFUSED, "ANY query (RFC 8482 minimal answer)")
            return any_response(query, dns.block_ttl)
        if dns.doh_canary and self.is_doh_canary(qname):
            self._log(client, qname, q.qtype, BLOCKED, DOH_CANARY_REASON)
            return make_response(query, RCODE_NXDOMAIN).to_bytes()

        verdict = self.policy.decide(client, qname)

        if not verdict.blocked and verdict.stage != "allowlist":
            alert = self.detector.observe(client, qname)
            if alert is not None:
                self._record_alert(alert)
                if self.config.detector.auto_block and self._auto_block(qname):
                    verdict = Verdict(
                        True,
                        f"auto-blocked by detector: {alert.detail}",
                        "detector",
                        qname,
                        "detector",
                    )

        if verdict.blocked:
            self._log(client, qname, q.qtype, BLOCKED, verdict.reason)
            return blocked_response(query, self.config.dns.block_mode, self.config.dns.block_ttl)

        key = DNSCache.key(qname, q.qtype, q.qclass)
        cached = self.cache.get(key, query.header.id)
        if cached is not None:
            self._log(client, qname, q.qtype, CACHED, verdict.reason)
            return self._fit(cached, query, transport)

        try:
            result = self.forwarder.forward(data, key)
        except UpstreamError as exc:
            self._log(client, qname, q.qtype, FAILED, str(exc))
            return make_response(query, RCODE_SERVFAIL).to_bytes()

        # The forwarder only returns responses that already parsed and validated.
        self.cache.put(key, result.response, parse_message(result.response))
        self._log(
            client,
            qname,
            q.qtype,
            FORWARDED,
            verdict.reason,
            str(result.upstream),
            result.latency_ms,
        )
        return self._fit(result.response, query, transport)

    # --------------------------------------------------------------- explain

    def explain(
        self, domain: str, client: str = ANY_CLIENT, now: datetime | None = None
    ) -> dict[str, Any]:
        """Explain how ``domain`` would be handled for ``client`` (used by ``sinkhole check``)."""
        norm = normalize_domain(domain) or domain.strip().lower().rstrip(".")
        if self.config.dns.doh_canary and self.is_doh_canary(norm):
            verdict = Verdict(True, DOH_CANARY_REASON, "doh-canary", DOH_CANARY, "built-in")
        else:
            verdict = self.policy.decide(client, norm, now)
        finding = self.detector.analyse_name(norm)
        lists = self.policy.lists
        if verdict.stage == "doh-canary":
            answer = "NXDOMAIN"
        elif verdict.blocked:
            if self.config.dns.block_mode == "nxdomain":
                answer = "NXDOMAIN"
            else:
                answer = "A 0.0.0.0 / AAAA :: (NODATA for other types)"
        else:
            answer = "forwarded to " + ", ".join(self.config.dns.upstreams)
        shadowed = None
        if verdict.stage == "allowlist":
            hit = lists.match_block(norm)
            if hit:
                shadowed = f"would otherwise match '{hit.rule}' from '{hit.source}'"
        return {
            "domain": norm,
            "client": client,
            "blocked": verdict.blocked,
            "stage": verdict.stage,
            "reason": verdict.reason,
            "rule": verdict.rule,
            "source": verdict.source,
            "answer": answer,
            "shadowed_block": shadowed,
            "detector_score": finding.score,
            "detector_reasons": finding.reasons,
            "quiet_hours": [r.describe() for r in self.policy.rules if r.applies_to(client)],
            "rules_loaded": {"block": len(lists.blocked), "allow": len(lists.allowed)},
        }

    def status(self) -> dict[str, Any]:
        """Runtime info for the dashboard."""
        lists = self.policy.lists
        return {
            "uptime_s": int(self._clock() - self.started_at),
            "block_rules": len(lists.blocked),
            "allow_rules": len(lists.allowed),
            "auto_blocked": len(self.policy.dynamic),
            "block_mode": self.config.dns.block_mode,
            "upstreams": list(self.config.dns.upstreams),
            "cache": self.cache.stats(),
            "abuse": {
                "refused_clients": self.acl.refused,
                "rate_limited": self.limiter.limited,
                "upstream_rejected": self.forwarder.rejected,
            },
            "missing_lists": list(self.missing_lists),
            "lists": [
                {
                    "source": s.source,
                    "added": s.added,
                    "duplicates": s.duplicates,
                    "skipped": s.skipped,
                }
                for s in lists.load_stats
            ],
        }
