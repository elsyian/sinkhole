"""Forwarding queries to upstream resolvers, with timeout, failover and TCP retry.

Defences against off-path cache poisoning (the Kaminsky family of attacks):

* every forwarded query gets a fresh transaction ID from :mod:`secrets`;
* every UDP query goes out from its own socket bound to a source port chosen
  with :mod:`secrets` (not just whatever the OS hands out);
* a response is only accepted if it comes from the exact upstream address and
  port we sent to, is a response (QR=1) to a standard query, carries our ID,
  and echoes our question (name, type and class);
* anything else is counted and ignored, and we keep waiting for the real
  answer until the deadline, up to a cap on junk packets.
"""

from __future__ import annotations

import ipaddress
import logging
import secrets
import socket
import struct
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from .dnspacket import FLAG_TC, DNSParseError, parse_message, with_id

log = logging.getLogger(__name__)

FAILURE_PENALTY_SECONDS = 30.0

# Source ports for UDP queries are drawn from this range (the IANA dynamic
# range would be narrower; 1024+ gives ~16 bits of extra entropy).
SOURCE_PORT_MIN = 1024
SOURCE_PORT_MAX = 65535
SOURCE_PORT_ATTEMPTS = 8

# Give up on an upstream after this many unsolicited/invalid packets for one query.
MAX_INVALID_PACKETS = 32

# Largest DNS message we accept from an upstream over UDP.
MAX_UPSTREAM_UDP = 65535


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


def bind_random_port(sock: socket.socket, family: int) -> int:
    """Bind ``sock`` to a source port chosen with :mod:`secrets`.

    Retries a few times if the port happens to be in use, then falls back to
    the OS's own (also randomised on modern kernels) ephemeral port. Returns
    the bound port.
    """
    host = "::" if family == socket.AF_INET6 else "0.0.0.0"  # noqa: S104 - outbound-only socket
    for _ in range(SOURCE_PORT_ATTEMPTS):
        port = SOURCE_PORT_MIN + secrets.randbelow(SOURCE_PORT_MAX - SOURCE_PORT_MIN + 1)
        try:
            sock.bind((host, port))
        except OSError:
            continue
        return port
    sock.bind((host, 0))
    return int(sock.getsockname()[1])


def same_endpoint(address: tuple[Any, ...], upstream: Upstream) -> bool:
    """Whether a ``recvfrom`` address is exactly ``upstream`` (IP and port)."""
    try:
        got = ipaddress.ip_address(str(address[0]).split("%", 1)[0])
        want = ipaddress.ip_address(upstream.host)
    except ValueError:
        return False
    if isinstance(got, ipaddress.IPv6Address) and got.ipv4_mapped is not None:
        got = got.ipv4_mapped
    return got == want and int(address[1]) == upstream.port


def validate_response(response: bytes, query_id: int, question: tuple[str, int, int]) -> str | None:
    """Check an upstream response against the query we sent.

    Returns ``None`` if it is acceptable, otherwise a short reason.
    """
    try:
        msg = parse_message(response)
    except DNSParseError as exc:
        return f"malformed: {exc}"
    if not msg.header.qr:
        return "not a response"
    if msg.header.opcode != 0:
        return "unexpected opcode"
    if msg.header.id != query_id:
        return "transaction ID mismatch"
    if len(msg.questions) != 1:
        return "question count mismatch"
    q = msg.questions[0]
    if (q.name.lower().rstrip("."), q.qtype, q.qclass) != question:
        return "question mismatch"
    return None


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

    See the module docstring for the anti-spoofing checks. The client's
    original transaction ID is restored on the way back.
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
        self.rejected = 0  # unsolicited / invalid packets ignored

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

    def _reject(self, upstream: Upstream, peer: Any, reason: str) -> None:
        with self._lock:
            self.rejected += 1
        log.debug("ignored packet from %s while waiting for %s: %s", peer, upstream, reason)

    def _udp(
        self, upstream: Upstream, query: bytes, txid: int, question: tuple[str, int, int]
    ) -> bytes:
        deadline = time.monotonic() + self.timeout
        invalid = 0
        with socket.socket(upstream.family, socket.SOCK_DGRAM) as sock:
            bind_random_port(sock, upstream.family)
            # connect() makes the kernel drop datagrams from any other address;
            # same_endpoint() below re-checks in case the platform does not.
            sock.connect((upstream.host, upstream.port))
            sock.send(query)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("upstream timed out")
                sock.settimeout(remaining)
                data, peer = sock.recvfrom(MAX_UPSTREAM_UDP)
                if not same_endpoint(peer, upstream):
                    reason: str | None = "unexpected source address"
                else:
                    reason = validate_response(data, txid, question)
                if reason is None:
                    return data
                # Stray or spoofed packet: keep waiting for the real answer.
                self._reject(upstream, peer, reason)
                invalid += 1
                if invalid >= MAX_INVALID_PACKETS:
                    raise UpstreamError("too many invalid responses")

    def _tcp(
        self, upstream: Upstream, query: bytes, txid: int, question: tuple[str, int, int]
    ) -> bytes:
        with socket.create_connection((upstream.host, upstream.port), timeout=self.timeout) as sock:
            sock.sendall(struct.pack("!H", len(query)) + query)
            (length,) = struct.unpack("!H", recv_exact(sock, 2))
            data = recv_exact(sock, length)
        reason = validate_response(data, txid, question)
        if reason is not None:
            raise UpstreamError(f"invalid TCP response: {reason}")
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
                if self.tcp_fallback and (struct.unpack("!H", data[2:4])[0] & FLAG_TC):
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
