"""Who may use the resolver, and how fast.

A DNS server that answers anyone on the internet is an *open resolver*: it
can be abused to reflect and amplify traffic at a victim with spoofed source
addresses. sinkhole therefore only answers clients on networks listed in
``[dns] allowed_clients`` (private and loopback ranges by default) and
rate-limits each client with a token bucket.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# RFC 1918 private IPv4, loopback, and their IPv6 counterparts (loopback,
# unique local fc00::/7 and link-local fe80::/10). Link-local IPv4 is left out:
# it only appears when DHCP has failed.
DEFAULT_ALLOWED_CLIENTS = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)


def parse_networks(specs: Iterable[str]) -> list[IPNetwork]:
    """Parse IPs/CIDRs. Raises ``ValueError`` on anything invalid."""
    return [ipaddress.ip_network(str(spec).strip(), strict=False) for spec in specs]


class ClientACL:
    """Membership test for client addresses against a list of networks."""

    def __init__(self, networks: Iterable[str]) -> None:
        self.networks = parse_networks(networks)
        self.refused = 0

    def allows(self, client: str) -> bool:
        try:
            addr = ipaddress.ip_address(client.split("%", 1)[0])
        except ValueError:
            self.refused += 1
            return False
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if any(addr.version == net.version and addr in net for net in self.networks):
            return True
        self.refused += 1
        return False


@dataclass
class _Bucket:
    tokens: float
    updated: float


class RateLimiter:
    """Per-client token bucket.

    Each client may send ``burst`` queries at once and ``rate`` queries per
    second sustained. ``rate <= 0`` disables limiting. Memory is bounded by
    ``max_clients``: the least recently seen client is forgotten first, which
    at worst gives a forgotten client a fresh bucket.
    """

    def __init__(
        self,
        rate: float,
        burst: int,
        max_clients: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rate = rate
        self.burst = max(1, burst)
        self.max_clients = max_clients
        self._clock = clock
        self._buckets: OrderedDict[str, _Bucket] = OrderedDict()
        self._lock = threading.Lock()
        self.limited = 0

    @property
    def enabled(self) -> bool:
        return self.rate > 0

    def allow(self, client: str) -> bool:
        if not self.enabled:
            return True
        now = self._clock()
        with self._lock:
            bucket = self._buckets.get(client)
            if bucket is None:
                bucket = _Bucket(float(self.burst), now)
                self._buckets[client] = bucket
                while len(self._buckets) > self.max_clients:
                    self._buckets.popitem(last=False)
            else:
                self._buckets.move_to_end(client)
                elapsed = max(0.0, now - bucket.updated)
                bucket.tokens = min(float(self.burst), bucket.tokens + elapsed * self.rate)
                bucket.updated = now
            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                return True
            self.limited += 1
            return False

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)
