"""End-to-end: real sockets on 127.0.0.1, a fake upstream resolver, no external network."""

import json
import socket
import struct
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from sinkhole.dashboard import DashboardServer
from sinkhole.dnspacket import (
    FLAG_TC,
    RCODE_FORMERR,
    RCODE_NXDOMAIN,
    RCODE_SERVFAIL,
    TYPE_A,
    TYPE_AAAA,
    Message,
    build_query,
    parse_message,
    rdata_to_text,
)
from sinkhole.querylog import QueryLog
from sinkhole.resolver import Sinkhole
from sinkhole.server import DNSServer

from helpers import FAKE_ADDRESS, FakeUpstream, make_config


def udp_ask(
    port: int,
    name: str,
    qtype: int = TYPE_A,
    txid: int = 0x1234,
    raw: bytes = b"",
    timeout: float = 3.0,
) -> Message:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(raw or build_query(name, qtype, txid), ("127.0.0.1", port))
        data, _ = sock.recvfrom(65535)
    return parse_message(data)


def tcp_ask(port: int, name: str, qtype: int = TYPE_A, txid: int = 0x2222) -> Message:
    packet = build_query(name, qtype, txid)
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        buf = b""
        while len(buf) < 2:
            buf += sock.recv(2 - len(buf))
        (n,) = struct.unpack("!H", buf)
        data = b""
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                break
            data += chunk
    return parse_message(data)


class EndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.upstream = FakeUpstream().__enter__()
        self.dead = FakeUpstream(silent=True, tcp=False).__enter__()
        self.servers: list[DNSServer | DashboardServer] = []
        self.qlog: QueryLog | None = None

    def tearDown(self) -> None:
        for srv in reversed(self.servers):
            srv.stop()
        if self.qlog is not None:
            self.qlog.close()
        self.upstream.__exit__()
        self.dead.__exit__()
        self.tmp.cleanup()

    def log(self) -> QueryLog:
        assert self.qlog is not None, "start(with_log=True) first"
        self.qlog.flush()
        return self.qlog

    def start(
        self,
        block_mode: str = "null",
        upstreams: list[str] | None = None,
        with_log: bool = False,
        **extra: Any,
    ) -> int:
        cfg = make_config(
            Path(self.tmp.name),
            upstreams=upstreams or [self.upstream.spec],
            dns={"block_mode": block_mode, "upstream_timeout": 0.4},
            **extra,
        )
        self.qlog = QueryLog(":memory:") if with_log else None
        self.hole = Sinkhole(cfg, self.qlog)
        server = DNSServer(self.hole, "127.0.0.1", 0, tcp=True, workers=8)
        server.start()
        self.servers.append(server)
        return server.address[1]

    def test_blocked_null_and_allowed_forwarded(self) -> None:
        port = self.start("null")
        r = udp_ask(port, "ad.doubleclick.net", txid=0xABCD)
        self.assertEqual(r.header.id, 0xABCD)
        self.assertEqual(rdata_to_text(r.answers[0]), "0.0.0.0")
        r6 = udp_ask(port, "ads.yahoo.com", TYPE_AAAA)
        self.assertEqual(rdata_to_text(r6.answers[0]), "::")
        self.assertEqual(self.upstream.queries, [])  # blocked names never leave the house

        ok = udp_ask(port, "www.example.org", txid=0x0F0F)
        self.assertEqual(ok.header.id, 0x0F0F)
        self.assertEqual(ok.header.rcode, 0)
        self.assertEqual(rdata_to_text(ok.answers[0]), FAKE_ADDRESS)
        self.assertEqual(self.upstream.queries, ["www.example.org"])

    def test_blocked_nxdomain_mode(self) -> None:
        port = self.start("nxdomain")
        r = udp_ask(port, "tracking.example.com")
        self.assertEqual(r.header.rcode, RCODE_NXDOMAIN)
        self.assertEqual(r.answers, [])

    def test_allowlist_is_forwarded(self) -> None:
        port = self.start()
        r = udp_ask(port, "cdn.taboola.com")  # @@ exception inside a blocked domain
        self.assertEqual(rdata_to_text(r.answers[0]), FAKE_ADDRESS)

    def test_cache_hit_skips_upstream(self) -> None:
        port = self.start(with_log=True)
        udp_ask(port, "cached.example.org", txid=1)
        r = udp_ask(port, "CACHED.example.org", txid=2)
        self.assertEqual(r.header.id, 2)
        self.assertEqual(self.upstream.queries, ["cached.example.org"])
        actions = [q["action"] for q in self.log().recent_queries()]
        self.assertEqual(actions, ["cached", "forwarded"])

    def test_negative_answer_forwarded(self) -> None:
        port = self.start()
        self.assertEqual(udp_ask(port, "nx.test").header.rcode, RCODE_NXDOMAIN)

    def test_failover_to_second_upstream(self) -> None:
        port = self.start(upstreams=[self.dead.spec, self.upstream.spec])
        r = udp_ask(port, "failover.example.org")
        self.assertEqual(rdata_to_text(r.answers[0]), FAKE_ADDRESS)

    def test_servfail_when_all_upstreams_dead(self) -> None:
        port = self.start(upstreams=[self.dead.spec], with_log=True)
        r = udp_ask(port, "nowhere.example.org")
        self.assertEqual(r.header.rcode, RCODE_SERVFAIL)
        self.assertEqual(self.log().recent_queries()[0]["action"], "failed")

    def test_truncation_then_tcp(self) -> None:
        port = self.start()
        small = udp_ask(port, "big.test")
        self.assertTrue(small.header.flags & FLAG_TC)
        self.assertEqual(small.answers, [])
        full = tcp_ask(port, "big.test")
        self.assertEqual(len(full.answers), 40)
        self.assertFalse(full.header.flags & FLAG_TC)

    def test_tcp_blocked(self) -> None:
        port = self.start()
        r = tcp_ask(port, "www.google-analytics.com")
        self.assertEqual(rdata_to_text(r.answers[0]), "0.0.0.0")

    def test_malformed_packets(self) -> None:
        port = self.start()
        loop = (
            struct.pack("!HHHHHH", 0x5555, 0x0100, 1, 0, 0, 0)
            + struct.pack("!H", 0xC00C)
            + b"\x00\x01\x00\x01"
        )
        r = udp_ask(port, "", raw=loop)
        self.assertEqual((r.header.id, r.header.rcode), (0x5555, RCODE_FORMERR))
        # A response packet or tiny junk gets no reply at all - and the server survives.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.3)
            sock.sendto(b"\x00", ("127.0.0.1", port))
            with self.assertRaises(socket.timeout):
                sock.recvfrom(512)
        self.assertEqual(
            rdata_to_text(udp_ask(port, "still.alive.example").answers[0]), FAKE_ADDRESS
        )

    def test_quiet_hours_end_to_end(self) -> None:
        # A rule covering 127.0.0.1 that is active all day.
        port = self.start(
            quiet_hours=[
                {
                    "name": "always",
                    "clients": ["127.0.0.1"],
                    "category": "social",
                    "start": "00:00",
                    "end": "00:00",
                }
            ]
        )
        self.assertEqual(rdata_to_text(udp_ask(port, "www.tiktok.com").answers[0]), "0.0.0.0")

    def test_detector_auto_block_and_alert(self) -> None:
        port = self.start(with_log=True, detector={"auto_block": True, "warmup_seconds": 0})
        r = udp_ask(port, "x7k2qp9vmz4tlw8rj3n.com")
        self.assertEqual(rdata_to_text(r.answers[0]), "0.0.0.0")
        self.assertEqual(self.log().recent_alerts()[0]["qname"], "x7k2qp9vmz4tlw8rj3n.com")

    def test_dashboard_api(self) -> None:
        port = self.start(with_log=True)
        udp_ask(port, "ad.doubleclick.net")
        udp_ask(port, "www.example.org")
        dash = DashboardServer(("127.0.0.1", 0), self.hole, self.log(), admin_token="s3cret")
        dash.start()
        self.servers.append(dash)
        base = f"http://127.0.0.1:{dash.server_address[1]}"

        page = urllib.request.urlopen(base + "/", timeout=3).read().decode()
        self.assertIn("<title>sinkhole</title>", page)
        summary = json.load(urllib.request.urlopen(base + "/api/summary?minutes=5", timeout=3))
        self.assertEqual((summary["total"], summary["blocked"]), (2, 1))
        check = json.load(
            urllib.request.urlopen(base + "/api/check?domain=ad.doubleclick.net", timeout=3)
        )
        self.assertTrue(check["blocked"])

        def post(path: str, body: dict[str, Any], headers: dict[str, str]) -> tuple[int, Any]:
            req = urllib.request.Request(
                base + path, data=json.dumps(body).encode(), headers=headers, method="POST"
            )
            try:
                with urllib.request.urlopen(req, timeout=3) as resp:
                    return resp.status, json.load(resp)
            except urllib.error.HTTPError as err:
                with err:
                    return err.code, json.load(err)

        good = {"Content-Type": "application/json", "X-Sinkhole": "1", "X-Sinkhole-Token": "s3cret"}
        self.assertEqual(
            post("/api/block", {"domain": "example.org"}, {"Content-Type": "application/json"})[0],
            403,
        )
        self.assertEqual(
            post("/api/block", {"domain": "example.org"}, {**good, "X-Sinkhole-Token": "nope"})[0],
            401,
        )
        self.assertEqual(post("/api/block", {"domain": "not a domain"}, good)[0], 400)
        status, body = post("/api/block", {"domain": "example.org"}, good)
        self.assertEqual((status, body["changed"]), (200, True))
        self.assertEqual(rdata_to_text(udp_ask(port, "www.example.org").answers[0]), "0.0.0.0")
        post("/api/allow", {"domain": "www.example.org"}, good)
        self.assertEqual(rdata_to_text(udp_ask(port, "www.example.org").answers[0]), FAKE_ADDRESS)


if __name__ == "__main__":
    unittest.main()
