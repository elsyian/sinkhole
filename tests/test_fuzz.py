"""Fuzz-style tests: random bytes must never crash the parser, renderer or resolver.

Seeded so failures are reproducible. Every outcome other than a clean parse
or a :class:`DNSParseError` (or a ``None``/bytes reply from the resolver) is a bug.
"""

import random
import struct
import tempfile
import unittest
from pathlib import Path

from sinkhole.dnspacket import (
    RCODE_FORMERR,
    DNSParseError,
    build_query,
    error_response,
    parse_message,
    rdata_to_text,
    truncate_response,
)
from sinkhole.resolver import Sinkhole

from helpers import make_config

SEED = 20261217


def random_packets(rng: random.Random, count: int) -> list[bytes]:
    packets = []
    for i in range(count):
        kind = i % 3
        if kind == 0:  # pure noise of any length
            packets.append(rng.randbytes(rng.randint(0, 600)))
        elif kind == 1:  # a plausible header with random counts, then noise
            header = struct.pack(
                "!HHHHHH",
                rng.randrange(65536),
                rng.choice((0x0100, 0x8180, rng.randrange(65536))),
                *(rng.randrange(4) for _ in range(4)),
            )
            packets.append(header + rng.randbytes(rng.randint(0, 300)))
        else:  # noise dense in compression-pointer-looking bytes
            body = bytes(
                rng.choice((0xC0, 0xC0, 0x0C, 0x00, 0x3F, rng.randrange(256)))
                for _ in range(rng.randint(0, 200))
            )
            packets.append(struct.pack("!HHHHHH", 1, 0x8180, 1, 2, 1, 1) + body)
    return packets


class ParserFuzzTests(unittest.TestCase):
    def test_random_bytes_never_crash_the_parser(self) -> None:
        rng = random.Random(SEED)
        parsed = 0
        for data in random_packets(rng, 6000):
            reply = error_response(data, RCODE_FORMERR)
            self.assertTrue(reply is None or len(reply) >= 12)
            try:
                msg = parse_message(data)
            except DNSParseError:
                continue
            parsed += 1
            for rr in msg.records():
                self.assertIsInstance(rdata_to_text(rr, data), str)
            if msg.header.qr:
                self.assertGreaterEqual(len(truncate_response(data)), 12)
            # Anything that parsed must re-encode without error.
            self.assertGreaterEqual(len(msg.to_bytes()), 12)
        self.assertGreater(parsed, 0)  # the generator does reach the "valid" paths

    def test_mutated_answers_never_crash(self) -> None:
        rng = random.Random(SEED + 1)
        query = parse_message(build_query("www.example.com", edns_payload=1232))
        query.header.flags |= 0x8000
        base = query.to_bytes()
        for _ in range(3000):
            data = bytearray(base + rng.randbytes(rng.randint(0, 64)))
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            try:
                msg = parse_message(bytes(data))
            except DNSParseError:
                continue
            for rr in msg.records():
                rdata_to_text(rr, bytes(data))


class ResolverFuzzTests(unittest.TestCase):
    def test_resolver_survives_random_packets(self) -> None:
        rng = random.Random(SEED + 2)
        with tempfile.TemporaryDirectory() as tmp:
            # Port 9 (discard) on loopback: anything forwarded fails fast and locally.
            hole = Sinkhole(
                make_config(Path(tmp), dns={"upstream_timeout": 0.05, "rate_limit_qps": 0})
            )
            for data in random_packets(rng, 1500):
                reply = hole.handle(data, "127.0.0.1")
                self.assertTrue(reply is None or isinstance(reply, bytes))


if __name__ == "__main__":
    unittest.main()
