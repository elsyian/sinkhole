"""Per-client "quiet hours": block a category of domains during a time window.

Example: block the ``social`` category for the kids' tablets from 21:00 to
07:00 on school nights. Windows may wrap past midnight; for a wrapping window
the ``days`` list refers to the day the window *starts* (so a Sunday 21:00
start still applies at 02:00 on Monday).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta
from typing import Any

WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_hhmm(value: str) -> time:
    """Parse ``"21:00"`` (or ``"7:30"``) into a :class:`datetime.time`."""
    try:
        hours, minutes = value.strip().split(":")
        return time(int(hours), int(minutes))
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"expected HH:MM, got {value!r}") from exc


def parse_days(values: Sequence[str]) -> frozenset[int]:
    """Turn ``["mon", "tue"]`` into weekday numbers (Monday is 0)."""
    days = set()
    for value in values:
        key = value.strip().lower()[:3]
        if key not in WEEKDAYS:
            raise ValueError(f"unknown day {value!r}; use mon..sun")
        days.add(WEEKDAYS.index(key))
    return frozenset(days)


def _normalize_client(client: str) -> str:
    """Strip IPv4-mapped IPv6 prefixes so rules written for IPv4 still match."""
    try:
        addr = ipaddress.ip_address(client)
    except ValueError:
        return client
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return str(addr)


@dataclass
class QuietHoursRule:
    """Block ``category`` for ``clients`` between ``start`` and ``end``."""

    name: str
    clients: list[str]
    category: str
    start: time
    end: time
    days: frozenset[int] = frozenset(range(7))
    _networks: list[IPNetwork] = field(default_factory=list, repr=False, compare=False)

    def __post_init__(self) -> None:
        self._networks = [ipaddress.ip_network(c, strict=False) for c in self.clients]

    @classmethod
    def from_config(cls, data: dict[str, Any]) -> QuietHoursRule:
        """Build a rule from a ``[[quiet_hours]]`` config table."""
        unknown = set(data) - {"name", "clients", "category", "start", "end", "days"}
        if unknown:
            raise ValueError(f"unknown quiet_hours keys: {sorted(unknown)}")
        clients = data.get("clients") or []
        if isinstance(clients, str):
            clients = [clients]
        if not clients:
            raise ValueError("quiet_hours rule needs at least one client")
        days = parse_days(data["days"]) if data.get("days") else frozenset(range(7))
        return cls(
            name=str(data.get("name") or data["category"]),
            clients=list(clients),
            category=str(data["category"]),
            start=parse_hhmm(str(data["start"])),
            end=parse_hhmm(str(data["end"])),
            days=days,
        )

    def applies_to(self, client: str) -> bool:
        """Whether ``client`` (an IP address string) is covered by this rule."""
        try:
            addr = ipaddress.ip_address(_normalize_client(client))
        except ValueError:
            return False
        return any(addr.version == net.version and addr in net for net in self._networks)

    def is_active(self, now: datetime) -> bool:
        """Whether the window is open at ``now`` (a naive local datetime)."""
        t = now.time()
        if self.start == self.end:
            return now.weekday() in self.days
        if self.start < self.end:
            return self.start <= t < self.end and now.weekday() in self.days
        # Window wraps midnight, e.g. 21:00 -> 07:00.
        if t >= self.start:
            return now.weekday() in self.days
        if t < self.end:
            return (now - timedelta(days=1)).weekday() in self.days
        return False

    def describe(self) -> str:
        days = (
            "every day" if len(self.days) == 7 else ",".join(WEEKDAYS[d] for d in sorted(self.days))
        )
        return (
            f"{self.name}: block '{self.category}' for {', '.join(self.clients)} "
            f"{self.start:%H:%M}-{self.end:%H:%M} ({days})"
        )
