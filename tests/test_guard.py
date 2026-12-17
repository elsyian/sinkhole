"""Abuse limits: client ACL, per-client rate limiting, ANY refusal, UDP size cap, DoH canary."""

import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from sinkhole import resolver as resolver_mod
from sinkhole.config import ConfigError, parse_config
from sinkhole.dnspacket import (
    FLAG_QR,
    FLAG_TC,
    RCODE_NXDOMAIN,
    RCODE_REFUSED,
    TYPE_A,
    TYPE_ANY,
    TYPE_HINFO,
    build_query,
    parse_message,
    rdata_to_text,
)
from sinkhole.guard import DEFAULT_ALLOWED_CLIENTS, ClientACL, RateLimiter
from sinkhole.resolver import Sinkhole

from helpers import FakeUpstream, make_config


class ClientACLTests(unittest.TestCase):
    def test_default_networks(self) -> None:
        acl = ClientACL(DEFAULT_ALLOWED_CLIENTS)
        for ok in (
            "127.0.0.1",
            "10.1.2.3",
            "172.20.0.9",
            "192.168.1.50",
            "::1",
            "fd00::5",
            "fe80::1%eth0",
            "::ffff:192.168.1.7",
        ):
            self.assertTrue(acl.allows(ok), ok)
        for bad in ("8.8.8.8", "172.32.0.1", "100.64.0.1", "2001:4860::8888", "not-an-ip"):
            self.assertFalse(acl.allows(bad), bad)
        self.assertEqual(acl.refused, 5)

    def test_invalid_network(self) -> None:
        with self.assertRaises(ValueError):
            ClientACL(["192.168.1.0/33"])


class RateLimiterTests(unittest.TestCase):
    def test_burst_then_refill(self) -> None:
        now = [0.0]
        rl = RateLimiter(rate=2.0, burst=3, clock=lambda: now[0])
        self.assertEqual([rl.allow("a") for _ in range(4)], [True, True, True, False])
        self.assertTrue(rl.allow("b"))  # buckets are per client
        now[0] += 0.5  # one token back at 2/s
        self.assertEqual([rl.allow("a"), rl.allow("a")], [True, False])
        now[0] += 100  # refills only up to the burst size
        self.assertEqual(sum(rl.allow("a") for _ in range(10)), 3)
        self.assertEqual(rl.limited, 9)

    def test_disabled_and_bounded(self) -> None:
        self.assertTrue(all(RateLimiter(0, 1).allow("a") for _ in range(1000)))
        rl = RateLimiter(rate=1.0, burst=1, max_clients=3)
        for i in range(10):
            rl.allow(f"10.0.0.{i}")
        self.assertEqual(len(rl), 3)


class ResolverGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def hole(self, upstreams: list[str] | None = None, **dns: Any) -> Sinkhole:
        return Sinkhole(make_config(Path(self.tmp.name), upstreams=upstreams, dns=dns))

    def test_strangers_are_refused_before_parsing(self) -> None:
        hole = self.hole(allowed_clients=["192.168.1.0/24"])
        reply = hole.handle(build_query("example.org", txid=0x4321), "203.0.113.9")
        assert reply is not None
        msg = parse_message(reply)
        self.assertEqual((msg.header.id, msg.header.rcode), (0x4321, RCODE_REFUSED))
        self.assertEqual(msg.answers, [])
        # Responses (reflection bait) and junk from strangers get nothing at all.
        response = bytearray(build_query("example.org"))
        response[2] |= FLAG_QR >> 8
        self.assertIsNone(hole.handle(bytes(response), "203.0.113.9"))
        self.assertIsNone(hole.handle(b"\x00", "203.0.113.9"))
        self.assertEqual(hole.status()["abuse"]["refused_clients"], 3)

    def test_rate_limited_client_is_dropped(self) -> None:
        hole = self.hole(rate_limit_qps=0.001, rate_limit_burst=2)
        query = build_query("ads.doubleclick.net")
        self.assertIsNotNone(hole.handle(query, "192.168.1.20"))
        self.assertIsNotNone(hole.handle(query, "192.168.1.20"))
        self.assertIsNone(hole.handle(query, "192.168.1.20"))
        self.assertIsNotNone(hole.handle(query, "192.168.1.21"))
        self.assertEqual(hole.status()["abuse"]["rate_limited"], 1)

    def test_any_gets_minimal_rfc8482_answer(self) -> None:
        hole = self.hole()
        reply = hole.handle(build_query("example.org", TYPE_ANY, 9), "127.0.0.1")
        assert reply is not None
        msg = parse_message(reply)
        self.assertEqual([rr.rtype for rr in msg.answers], [TYPE_HINFO])
        self.assertEqual(msg.answers[0].rdata, b"\x07RFC8482\x00")
        self.assertEqual(rdata_to_text(msg.answers[0]), '"RFC8482" ""')
        self.assertLess(len(reply), 64)

    def test_doh_canary_is_nxdomain_even_in_null_mode(self) -> None:
        hole = self.hole(block_mode="null")
        reply = hole.handle(build_query("use-application-dns.net", TYPE_A), "127.0.0.1")
        assert reply is not None
        self.assertEqual(parse_message(reply).header.rcode, RCODE_NXDOMAIN)
        info = hole.explain("use-application-dns.net")
        self.assertEqual((info["stage"], info["answer"]), ("doh-canary", "NXDOMAIN"))
        off = self.hole(doh_canary=False)
        self.assertEqual(off.explain("use-application-dns.net")["stage"], "default")

    def test_udp_answers_are_capped(self) -> None:
        with FakeUpstream() as up:
            hole = self.hole(upstreams=[up.spec], max_udp_payload=512)
            query = build_query("big.test", edns_payload=4096)  # client asks for 4 KB
            reply = hole.handle(query, "127.0.0.1", "udp")
            assert reply is not None
            self.assertTrue(parse_message(reply).header.flags & FLAG_TC)
            tcp = hole.handle(query, "127.0.0.1", "tcp")
            assert tcp is not None
            self.assertEqual(len(parse_message(tcp).answers), 40)

    def test_auto_block_list_is_bounded(self) -> None:
        hole = Sinkhole(
            make_config(Path(self.tmp.name), detector={"auto_block": True, "warmup_seconds": 0})
        )
        with (
            mock.patch.object(resolver_mod, "MAX_DYNAMIC_BLOCKS", 1),
            self.assertLogs("sinkhole.resolver", "WARNING"),
        ):
            hole.handle(build_query("x7k2qp9vmz4tlw8rj3n.com"), "127.0.0.1")
            hole.handle(build_query("q9z3kx7vbt2mwp8rl4.com"), "127.0.0.1")
        self.assertEqual(len(hole.policy.dynamic), 1)


class GuardConfigTests(unittest.TestCase):
    def test_bad_values_rejected(self) -> None:
        dns: dict[str, Any]
        for dns in (
            {"allowed_clients": ["not-a-network"]},
            {"allowed_clients": []},
            {"workers": 0},
            {"max_udp_payload": 100},
            {"rate_limit_qps": -1.0},
            {"cache_min_ttl": 10, "cache_max_ttl": 5},
        ):
            with self.assertRaises(ConfigError, msg=str(dns)):
                parse_config({"dns": dns}, Path("."))

    def test_defaults_are_private_only(self) -> None:
        cfg = parse_config({}, Path("."))
        self.assertIn("192.168.0.0/16", cfg.dns.allowed_clients)
        self.assertNotIn("0.0.0.0/0", cfg.dns.allowed_clients)


if __name__ == "__main__":
    unittest.main()
