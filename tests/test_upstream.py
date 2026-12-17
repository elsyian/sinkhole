"""Upstream forwarding: anti-spoofing checks, random source ports, failover."""

import socket
import struct
import unittest
from unittest import mock

from sinkhole import upstream as upstream_mod
from sinkhole.dnspacket import FLAG_QR, TYPE_A, TYPE_AAAA, a_record, build_query, parse_message
from sinkhole.upstream import (
    Forwarder,
    Upstream,
    UpstreamError,
    bind_random_port,
    same_endpoint,
    validate_response,
)

from helpers import FAKE_ADDRESS, FakeUpstream

QUESTION = ("www.example.org", TYPE_A, 1)


def response(txid: int = 0x1111, name: str = "www.example.org", qtype: int = TYPE_A) -> bytes:
    query = parse_message(build_query(name, qtype, txid))
    query.header.flags |= FLAG_QR
    query.answers.append(a_record(name, "192.0.2.1", 60))
    return query.to_bytes()


class ValidateResponseTests(unittest.TestCase):
    def test_accepts_matching_response(self) -> None:
        self.assertIsNone(validate_response(response(), 0x1111, QUESTION))
        # Case and trailing dots in the echoed question do not matter.
        self.assertIsNone(validate_response(response(name="WWW.Example.ORG"), 0x1111, QUESTION))

    def test_rejects_wrong_id(self) -> None:
        self.assertEqual(
            validate_response(response(0x2222), 0x1111, QUESTION), "transaction ID mismatch"
        )

    def test_rejects_wrong_question(self) -> None:
        self.assertEqual(
            validate_response(response(name="evil.example"), 0x1111, QUESTION), "question mismatch"
        )
        self.assertEqual(
            validate_response(response(qtype=TYPE_AAAA), 0x1111, QUESTION), "question mismatch"
        )

    def test_rejects_queries_and_odd_opcodes(self) -> None:
        self.assertEqual(
            validate_response(build_query("www.example.org", TYPE_A, 0x1111), 0x1111, QUESTION),
            "not a response",
        )
        data = bytearray(response())
        struct.pack_into("!H", data, 2, FLAG_QR | (2 << 11))  # opcode STATUS
        self.assertEqual(validate_response(bytes(data), 0x1111, QUESTION), "unexpected opcode")

    def test_rejects_missing_question_and_garbage(self) -> None:
        bare = struct.pack("!HHHHHH", 0x1111, FLAG_QR, 0, 0, 0, 0)
        self.assertEqual(validate_response(bare, 0x1111, QUESTION), "question count mismatch")
        reason = validate_response(b"\x11\x11\x80", 0x1111, QUESTION)
        assert reason is not None
        self.assertTrue(reason.startswith("malformed"))


class EndpointTests(unittest.TestCase):
    def test_same_endpoint(self) -> None:
        up = Upstream.parse("192.0.2.53:53")
        self.assertTrue(same_endpoint(("192.0.2.53", 53), up))
        self.assertTrue(same_endpoint(("::ffff:192.0.2.53", 53, 0, 0), up))
        self.assertFalse(same_endpoint(("192.0.2.54", 53), up))
        self.assertFalse(same_endpoint(("192.0.2.53", 5300), up))
        self.assertFalse(same_endpoint(("not-an-ip", 53), up))
        self.assertTrue(same_endpoint(("2001:db8::53", 53, 0, 0), Upstream.parse("[2001:db8::53]")))

    def test_upstream_parse(self) -> None:
        self.assertEqual(Upstream.parse("1.1.1.1"), Upstream("1.1.1.1", 53))
        self.assertEqual(Upstream.parse("1.1.1.1:5300"), Upstream("1.1.1.1", 5300))
        self.assertEqual(Upstream.parse("[::1]:53"), Upstream("::1", 53))
        self.assertEqual(str(Upstream.parse("2606:4700::1111")), "[2606:4700::1111]:53")
        for bad in ("dns.google", "[::1", "[::1]x", "1.1.1.1:0", "1.1.1.1:99999"):
            with self.assertRaises(ValueError, msg=bad):
                Upstream.parse(bad)


class SourcePortTests(unittest.TestCase):
    def test_port_comes_from_secrets(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            free = probe.getsockname()[1]
        offset = free - upstream_mod.SOURCE_PORT_MIN
        with (
            mock.patch.object(upstream_mod.secrets, "randbelow", return_value=offset) as rb,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock,
        ):
            self.assertEqual(bind_random_port(sock, socket.AF_INET), free)
        rb.assert_called()

    def test_falls_back_to_os_port_when_busy(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
            busy.bind(("0.0.0.0", 0))
            taken = busy.getsockname()[1]
            offset = taken - upstream_mod.SOURCE_PORT_MIN
            with (
                mock.patch.object(upstream_mod.secrets, "randbelow", return_value=offset),
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock,
            ):
                port = bind_random_port(sock, socket.AF_INET)
        self.assertNotEqual(port, taken)
        self.assertGreater(port, 0)


class ForwarderTests(unittest.TestCase):
    def test_spoofed_answer_is_ignored(self) -> None:
        with FakeUpstream(spoof=True) as up:
            fwd = Forwarder([Upstream.parse(up.spec)], timeout=2.0)
            query = build_query("www.example.org", TYPE_A, 0xABCD)
            result = fwd.forward(query, QUESTION)
        msg = parse_message(result.response)
        self.assertEqual(msg.header.id, 0xABCD)
        self.assertEqual(len(msg.answers), 1)
        self.assertEqual(msg.answers[0].rdata, socket.inet_aton(FAKE_ADDRESS))
        self.assertEqual(fwd.rejected, 1)

    def test_each_query_uses_a_new_source_port_and_id(self) -> None:
        ids: list[int] = []
        real_with_id = upstream_mod.with_id

        def spy(data: bytes, txid: int) -> bytes:
            ids.append(txid)
            return real_with_id(data, txid)

        with FakeUpstream() as up, mock.patch.object(upstream_mod, "with_id", spy):
            fwd = Forwarder([Upstream.parse(up.spec)], timeout=2.0)
            for _ in range(4):
                fwd.forward(build_query("www.example.org", TYPE_A, 7), QUESTION)
            ports = {port for _, port in up.sources}
        self.assertGreaterEqual(len(ports), 3)  # random 16-bit ports; collisions are rare
        self.assertGreaterEqual(len(set(ids[::2])), 3)  # outbound IDs (every other call restores 7)

    def test_all_upstreams_failing(self) -> None:
        with FakeUpstream(silent=True, tcp=False) as dead:
            fwd = Forwarder([Upstream.parse(dead.spec)], timeout=0.3)
            with self.assertRaises(UpstreamError):
                fwd.forward(build_query("www.example.org"), QUESTION)
            self.assertEqual(fwd._ordered(), [Upstream.parse(dead.spec)])
        with self.assertRaises(UpstreamError):
            fwd.forward(b"\x00", QUESTION)
        with self.assertRaises(ValueError):
            Forwarder([])


if __name__ == "__main__":
    unittest.main()
