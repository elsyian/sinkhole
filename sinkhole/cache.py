"""A small, thread-safe, TTL-honouring LRU cache of upstream responses.

Responses are stored as raw wire bytes together with the offsets of their TTL
fields, so a hit can be served by patching the transaction ID and counting
TTLs down, without re-encoding the packet.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Dict, Optional, Tuple

from .dnspacket import (
    RCODE_NOERROR,
    RCODE_NXDOMAIN,
    Message,
    adjust_ttls,
    cacheable_ttl,
    ttl_offsets,
    with_id,
)

CacheKey = Tuple[str, int, int]


@dataclass
class _Entry:
    response: bytes
    offsets: Tuple[int, ...]
    stored_at: float
    expires_at: float


class DNSCache:
    """LRU cache keyed by ``(qname, qtype, qclass)``."""

    def __init__(
        self,
        max_entries: int = 10_000,
        max_ttl: int = 86_400,
        min_ttl: int = 0,
        negative_ttl: int = 300,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_entries = max_entries
        self.max_ttl = max_ttl
        self.min_ttl = min_ttl
        self.negative_ttl = negative_ttl
        self._clock = clock
        self._data: "OrderedDict[CacheKey, _Entry]" = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    @staticmethod
    def key(qname: str, qtype: int, qclass: int) -> CacheKey:
        return (qname.lower().rstrip("."), qtype, qclass)

    def get(self, key: CacheKey, txid: int) -> Optional[bytes]:
        """Return a cached response re-stamped with ``txid``, or ``None``."""
        now = self._clock()
        with self._lock:
            entry = self._data.get(key)
            if entry is None or entry.expires_at <= now:
                if entry is not None:
                    del self._data[key]
                self.misses += 1
                return None
            self._data.move_to_end(key)
            self.hits += 1
        elapsed = int(now - entry.stored_at)
        return with_id(adjust_ttls(entry.response, entry.offsets, elapsed), txid)

    def put(self, key: CacheKey, response: bytes, message: Message) -> bool:
        """Cache ``response`` if it is cacheable. Returns whether it was stored."""
        if self.max_entries <= 0 or message.header.tc:
            return False
        rcode = message.header.rcode
        if rcode not in (RCODE_NOERROR, RCODE_NXDOMAIN):
            return False
        ttl = cacheable_ttl(message)
        if ttl is None:
            ttl = self.negative_ttl if (rcode == RCODE_NXDOMAIN or not message.answers) else 0
        if rcode == RCODE_NXDOMAIN or not message.answers:
            ttl = min(ttl, self.negative_ttl)
        ttl = max(self.min_ttl, min(ttl, self.max_ttl))
        if ttl <= 0:
            return False
        now = self._clock()
        with self._lock:
            self._data[key] = _Entry(response, ttl_offsets(message), now, now + ttl)
            self._data.move_to_end(key)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)
        return True

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def stats(self) -> Dict[str, float]:
        with self._lock:
            size = len(self._data)
        total = self.hits + self.misses
        return {
            "entries": size,
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(self.hits / total, 3) if total else 0.0,
        }

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)
