"""Forwarding queries to upstream resolvers, with timeout, failover and TCP retry."""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass

from .dnspacket import DNSParseError, parse_message, with_id

FAILURE_PENALTY_SECONDS = 30.0


class UpstreamError(Exception):
    """Raised when no upstream produced a usable answer."""


@dataclass(frozen=True)
class Upstream:
    """An upstream resolver address."""

    host: str
    port: int = 53

    @classmethod
    def parse(cls, spec: str) -> Upstream:
        """Parse ``1.1.1.1``, ``1.1.1.1:5353``, ``2606:4700::1111`` or ``[::1]:53``."""
        spec = spec.strip()
        host, port = spec, 53
        if spec.startswith("["):
            end = spec.find("]")
            if end == -1:
                raise ValueError(f"bad upstream {spec!r}")
            host = spec[1:end]
            rest = spec[end + 1 :]
            if rest:
                if not rest.startswith(":"):
                    raise ValueError(f"bad upstream {spec!r}")
                port = int(rest[1:])
        elif spec.count(":") == 1:
            host, port_text = spec.split(":")
            port = int(port_text)
        ipaddress.ip_address(host)  # upstreams must be IPs: no DNS needed to reach DNS
        if not 0 < port < 65536:
            raise ValueError(f"bad port in {spec!r}")
        return cls(host, port)

    @property
    def family(self) -> int:
        return socket.AF_INET6 if ":" in self.host else socket.AF_INET

    def __str__(self) -> str:
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"


@dataclass
class UpstreamResult:
    response: bytes
    upstream: Upstream
    latency_ms: float
    transport: str


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise UpstreamError("connection closed mid-message")
        buf += chunk
    return bytes(buf)


class Forwarder:
    """Sends a query to the first healthy upstream, failing over in order.

    Each forwarded query gets a fresh random transaction ID and a fresh
    ephemeral source port (one socket per query), which makes off-path cache
    poisoning much harder; the client's original ID is restored on the way
    back. Responses must echo our ID and question or they are ignored.
    """

    def __init__(
        self, upstreams: Sequence[Upstream], timeout: float = 2.0, tcp_fallback: bool = True
    ):
        if not upstreams:
            raise ValueError("at least one upstream resolver is required")
        self.upstreams: list[Upstream] = list(upstreams)
        self.timeout = timeout
        self.tcp_fallback = tcp_fallback
        self._failed_at: dict[Upstream, float] = {}
        self._lock = threading.Lock()

    def _ordered(self) -> list[Upstream]:
        now = time.monotonic()
        with self._lock:
            healthy = [
                u
                for u in self.upstreams
                if now - self._failed_at.get(u, -1e9) > FAILURE_PENALTY_SECONDS
            ]
            sick = [u for u in self.upstreams if u not in healthy]
        return healthy + sick

    def _mark(self, upstream: Upstream, ok: bool) -> None:
        with self._lock:
            if ok:
                self._failed_at.pop(upstream, None)
            else:
                self._failed_at[upstream] = time.monotonic()

    @staticmethod
    def _validate(response: bytes, query_id: int, question: tuple[str, int, int]) -> bool:
        try:
            msg = parse_message(response)
        except DNSParseError:
            return False
        q = msg.question
        return (
            msg.header.id == query_id
            and msg.header.qr
            and q is not None
            and (q.name.lower(), q.qtype, q.qclass) == question
        )

    def _udp(
        self, upstream: Upstream, query: bytes, txid: int, question: tuple[str, int, int]
    ) -> bytes:
        deadline = time.monotonic() + self.timeout
        with socket.socket(upstream.family, socket.SOCK_DGRAM) as sock:
            sock.connect((upstream.host, upstream.port))
            sock.send(query)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("upstream timed out")
                sock.settimeout(remaining)
                data = sock.recv(65535)
                if self._validate(data, txid, question):
                    return data
                # else: stray or spoofed packet - keep waiting until the deadline

    def _tcp(
        self, upstream: Upstream, query: bytes, txid: int, question: tuple[str, int, int]
    ) -> bytes:
        with socket.create_connection((upstream.host, upstream.port), timeout=self.timeout) as sock:
            sock.sendall(struct.pack("!H", len(query)) + query)
            (length,) = struct.unpack("!H", recv_exact(sock, 2))
            data = recv_exact(sock, length)
        if not self._validate(data, txid, question):
            raise UpstreamError("invalid TCP response")
        return data

    def forward(self, query: bytes, question: tuple[str, int, int]) -> UpstreamResult:
        """Forward raw ``query``; ``question`` is ``(lower-case name, qtype, qclass)``."""
        if len(query) < 12:
            raise UpstreamError("query too short")
        (client_id,) = struct.unpack("!H", query[:2])
        errors = []
        for upstream in self._ordered():
            txid = secrets.randbits(16)
            outbound = with_id(query, txid)
            started = time.perf_counter()
            try:
                data = self._udp(upstream, outbound, txid, question)
                transport = "udp"
                if self.tcp_fallback and (struct.unpack("!H", data[2:4])[0] & 0x0200):
                    data = self._tcp(upstream, outbound, txid, question)
                    transport = "tcp"
            except (OSError, UpstreamError) as exc:
                self._mark(upstream, False)
                errors.append(f"{upstream}: {exc or type(exc).__name__}")
                continue
            self._mark(upstream, True)
            latency = (time.perf_counter() - started) * 1000.0
            return UpstreamResult(with_id(data, client_id), upstream, latency, transport)
        raise UpstreamError("all upstreams failed: " + "; ".join(errors))
