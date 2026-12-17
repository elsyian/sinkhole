"""Shared test helpers: config factory and a fake upstream resolver (no real network)."""

from __future__ import annotations

import socket
import struct
import threading
from pathlib import Path
from typing import Any

from sinkhole.config import Config, parse_config
from sinkhole.dnspacket import (
    RCODE_NXDOMAIN,
    TYPE_SOA,
    DNSParseError,
    ResourceRecord,
    a_record,
    make_response,
    parse_message,
)

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
BLOCKLISTS = ROOT / "blocklists"

FAKE_ADDRESS = "93.184.216.34"
SPOOFED_ADDRESS = "203.0.113.66"


def make_config(
    data_dir: Path, upstreams: list[str] | None = None, **sections: dict[str, Any]
) -> Config:
    """Build a Config pointing at the repo's sample lists."""
    data: dict[str, Any] = {
        "data_dir": str(data_dir),
        "dns": {"upstreams": upstreams or ["127.0.0.1:9"], "upstream_timeout": 0.5},
        "detector": {"warmup_seconds": 0},
        "allowlist": {"domains": ["s.youtube.com"]},
        "blocklist": [
            {"name": "sample-ads", "path": str(BLOCKLISTS / "sample-ads.hosts")},
            {"name": "sample-trackers", "path": str(BLOCKLISTS / "sample-trackers.txt")},
            {"name": "sample-adblock", "path": str(BLOCKLISTS / "sample-adblock.txt")},
        ],
        "categories": {"social": [str(BLOCKLISTS / "category-social.txt")]},
        "quiet_hours": [
            {
                "name": "bedtime",
                "clients": ["192.168.1.50"],
                "category": "social",
                "start": "21:00",
                "end": "07:00",
            },
        ],
    }
    for key, value in sections.items():
        if isinstance(value, dict) and isinstance(data.get(key), dict):
            data[key] = {**data[key], **value}
        else:
            data[key] = value
    return parse_config(data, data_dir)


def soa_record(zone: str) -> ResourceRecord:
    """A minimal SOA record (names as root to keep it simple) with MINIMUM=120."""
    rdata = b"\x00\x00" + struct.pack("!IIIII", 1, 3600, 600, 86400, 120)
    return ResourceRecord(zone, TYPE_SOA, 1, 900, rdata)


def _bind_pair(tcp: bool) -> tuple[socket.socket, socket.socket | None]:
    """Bind a UDP socket (and optionally a TCP one) to the same free port on 127.0.0.1.

    A port the OS hands out for one protocol is not always usable for the
    other (Windows reserves different ranges per protocol and raises
    WinError 10013), so alternate which protocol picks the port and retry.
    """
    for attempt in range(50):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if not tcp:
            udp.bind(("127.0.0.1", 0))
            return udp, None
        stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        first, second = (udp, stream) if attempt % 2 == 0 else (stream, udp)
        try:
            first.bind(("127.0.0.1", 0))
            second.bind(("127.0.0.1", first.getsockname()[1]))
        except OSError:
            udp.close()
            stream.close()
            continue
        return udp, stream
    raise OSError("could not find a port free for both UDP and TCP")


class FakeUpstream:
    """A local UDP (+TCP) DNS server that answers everything with a fixed A record.

    * ``nx.test``  -> NXDOMAIN with an SOA (negative caching)
    * ``big.test`` -> 40 A records (too large for 512-byte UDP)
    * ``silent=True`` -> never answers (to test timeouts / failover)
    * ``spoof=True`` -> sends a forged answer (wrong transaction ID, bogus
      address) before every real one, like an off-path poisoning attempt
    """

    def __init__(self, silent: bool = False, tcp: bool = True, spoof: bool = False):
        self.silent = silent
        self.spoof = spoof
        self.queries: list[str] = []
        self.sources: list[tuple[str, int]] = []
        self.tcp: socket.socket | None = None
        self.udp, self.tcp = _bind_pair(tcp)
        self.port = self.udp.getsockname()[1]
        if self.tcp is not None:
            self.tcp.listen(5)
            self.tcp.settimeout(0.1)
        self.udp.settimeout(0.1)
        self._stop = threading.Event()
        self._threads = [threading.Thread(target=self._serve_udp, daemon=True)]
        if self.tcp is not None:
            self._threads.append(threading.Thread(target=self._serve_tcp, daemon=True))

    @property
    def spec(self) -> str:
        return f"127.0.0.1:{self.port}"

    def answer(self, data: bytes) -> bytes | None:
        try:
            query = parse_message(data)
        except DNSParseError:
            return None
        q = query.question
        if q is None:
            return None
        self.queries.append(q.name.lower())
        if q.name.lower() == "nx.test":
            resp = make_response(query, RCODE_NXDOMAIN)
            resp.authorities.append(soa_record("test"))
            return resp.to_bytes()
        count = 40 if q.name.lower() == "big.test" else 1
        answers = [
            a_record(q.name, f"10.0.0.{i + 1}" if count > 1 else FAKE_ADDRESS, 300)
            for i in range(count)
        ]
        return make_response(query, answers=answers).to_bytes()

    def _serve_udp(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.udp.recvfrom(65535)
            except (TimeoutError, OSError):
                continue
            self.sources.append((addr[0], addr[1]))
            if self.silent:
                continue
            resp = self.answer(data)
            if resp and self.spoof:
                forged = parse_message(resp)
                forged.header.id ^= 0xFFFF
                forged.answers = [a_record(forged.answers[0].name, SPOOFED_ADDRESS, 86400)]
                self.udp.sendto(forged.to_bytes(), addr)
            if resp:
                self.udp.sendto(resp, addr)

    def _serve_tcp(self) -> None:
        assert self.tcp is not None
        while not self._stop.is_set():
            try:
                conn, _ = self.tcp.accept()
            except (TimeoutError, OSError):
                continue
            with conn:
                conn.settimeout(2)
                try:
                    (n,) = struct.unpack("!H", conn.recv(2))
                    resp = self.answer(conn.recv(n))
                    if resp:
                        conn.sendall(struct.pack("!H", len(resp)) + resp)
                except (OSError, struct.error):
                    pass

    def __enter__(self) -> FakeUpstream:
        for t in self._threads:
            t.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=2)
        self.udp.close()
        if self.tcp is not None:
            self.tcp.close()
