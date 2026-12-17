import struct
import unittest

from sinkhole.dnspacket import (
    FLAG_QR,
    FLAG_RD,
    FLAG_TC,
    RCODE_FORMERR,
    RCODE_NXDOMAIN,
    TYPE_A,
    TYPE_AAAA,
    TYPE_MX,
    TYPE_OPT,
    DNSParseError,
    Header,
    Message,
    Question,
    a_record,
    aaaa_record,
    adjust_ttls,
    blocked_response,
    build_query,
    decode_name,
    edns_payload_size,
    encode_name,
    error_response,
    parse_message,
    qtype_code,
    qtype_name,
    rdata_to_text,
    truncate_response,
    ttl_offsets,
)


class RoundTripTests(unittest.TestCase):
    def test_query_round_trip(self):
        packet = build_query("www.Example.com", TYPE_AAAA, txid=0xBEEF)
        msg = parse_message(packet)
        self.assertEqual(msg.header.id, 0xBEEF)
        self.assertTrue(msg.header.rd)
        self.assertFalse(msg.header.qr)
        self.assertEqual(msg.questions, [Question("www.Example.com", TYPE_AAAA, 1)])
        self.assertEqual(msg.to_bytes(), packet)

    def test_response_round_trip_with_answers(self):
        query = parse_message(build_query("a.example.com", TYPE_A, txid=7))
        msg = Message(Header(id=7, flags=FLAG_QR | FLAG_RD), query.questions,
                      [a_record("a.example.com", "192.0.2.1", 300), aaaa_record("a.example.com", "2001:db8::1", 60)])
        parsed = parse_message(msg.to_bytes())
        self.assertEqual(parsed.answers, msg.answers)
        self.assertEqual(rdata_to_text(parsed.answers[0]), "192.0.2.1")
        self.assertEqual(rdata_to_text(parsed.answers[1]), "2001:db8::1")

    def test_edns_payload(self):
        self.assertEqual(edns_payload_size(parse_message(build_query("x.com"))), 512)
        msg = parse_message(build_query("x.com", edns_payload=1232))
        self.assertEqual(msg.additionals[0].rtype, TYPE_OPT)
        self.assertEqual(edns_payload_size(msg), 1232)

    def test_qtype_helpers(self):
        self.assertEqual(qtype_code("aaaa"), 28)
        self.assertEqual(qtype_code("TYPE65"), 65)
        self.assertEqual(qtype_name(99), "TYPE99")
        with self.assertRaises(ValueError):
            qtype_code("BOGUS")


class CompressionTests(unittest.TestCase):
    def test_encoder_compresses_repeated_suffixes(self):
        compress = {}
        first = encode_name("www.example.com", compress, 12)
        second = encode_name("mail.example.com", compress, 12 + len(first))
        self.assertEqual(len(first), 17)
        # "mail" label + pointer to "example.com" at offset 16
        self.assertEqual(second, b"\x04mail" + struct.pack("!H", 0xC000 | 16))

    def test_decode_follows_pointers(self):
        header = b"\x00" * 12
        name1 = b"\x03www\x07example\x03com\x00"          # offset 12
        name2 = b"\x04mail" + struct.pack("!H", 0xC000 | 16)  # -> example.com
        data = header + name1 + name2
        self.assertEqual(decode_name(data, 12), ("www.example.com", 12 + len(name1)))
        name, end = decode_name(data, 12 + len(name1))
        self.assertEqual(name, "mail.example.com")
        self.assertEqual(end, len(data))

    def test_mx_rdata_with_compressed_name(self):
        question = build_query("example.com", TYPE_MX, txid=1)[12:]
        # Hand-built MX answer whose owner and exchange both point at the question name (offset 12).
        rdata = struct.pack("!H", 10) + b"\x04mail" + struct.pack("!H", 0xC00C)
        hdr = struct.pack("!HHHHHH", 1, FLAG_QR, 1, 1, 0, 0)
        body = question + struct.pack("!H", 0xC00C) + struct.pack("!HHIH", TYPE_MX, 1, 60, len(rdata)) + rdata
        packet = hdr + body
        msg = parse_message(packet)
        self.assertEqual(rdata_to_text(msg.answers[0], packet), "10 mail.example.com.")


class MalformedPacketTests(unittest.TestCase):
    def assertRejected(self, data):
        with self.assertRaises(DNSParseError):
            parse_message(data)

    def test_too_short(self):
        self.assertRejected(b"\x00\x01\x02")

    def test_pointer_loop(self):
        # Question name is a pointer to itself.
        data = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + struct.pack("!H", 0xC00C) + b"\x00\x01\x00\x01"
        self.assertRejected(data)

    def test_two_pointer_loop(self):
        data = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + struct.pack("!HH", 0xC00E, 0xC00C)
        self.assertRejected(data)

    def test_pointer_outside_packet(self):
        data = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + struct.pack("!H", 0xC0FF) + b"\x00\x01\x00\x01"
        self.assertRejected(data)

    def test_label_past_end(self):
        self.assertRejected(struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x3fabc")

    def test_counts_lie(self):
        packet = bytearray(build_query("example.com"))
        struct.pack_into("!H", packet, 6, 5)  # claims 5 answers that are not there
        self.assertRejected(bytes(packet))

    def test_rdlength_lies(self):
        query = parse_message(build_query("example.com"))
        msg = Message(Header(1, FLAG_QR), query.questions, [a_record("example.com", "192.0.2.1", 1)])
        packet = bytearray(msg.to_bytes())
        struct.pack_into("!H", packet, len(packet) - 6, 200)
        self.assertRejected(bytes(packet))

    def test_name_too_long(self):
        labels = b"".join(b"\x3f" + b"a" * 63 for _ in range(5)) + b"\x00"
        self.assertRejected(struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + labels + b"\x00\x01\x00\x01")

    def test_reserved_label_type(self):
        self.assertRejected(struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x80abc\x00\x00\x01\x00\x01")

    def test_control_characters_in_label(self):
        self.assertRejected(struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x03a\x00b\x00\x00\x01\x00\x01")

    def test_random_garbage_never_crashes(self):
        import random

        rng = random.Random(1234)
        valid = build_query("fuzz.example.com", edns_payload=1232)
        for _ in range(3000):
            data = bytearray(valid)
            for _ in range(rng.randint(1, 6)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            data = bytes(data[: rng.randint(0, len(data))])
            try:
                parse_message(data)
            except DNSParseError:
                pass
            error_response(data, RCODE_FORMERR)  # must not raise either

    def test_encoder_rejects_bad_names(self):
        with self.assertRaises(ValueError):
            encode_name("a" * 64 + ".com")
        with self.assertRaises(ValueError):
            encode_name(".".join(["abcdefghij"] * 30))


class ResponseBuilderTests(unittest.TestCase):
    def test_null_block_for_a_and_aaaa(self):
        q = parse_message(build_query("ads.example.com", TYPE_A, txid=42))
        r = parse_message(blocked_response(q, "null", 60))
        self.assertEqual(r.header.id, 42)
        self.assertTrue(r.header.qr)
        self.assertEqual(rdata_to_text(r.answers[0]), "0.0.0.0")
        q6 = parse_message(build_query("ads.example.com", TYPE_AAAA))
        self.assertEqual(rdata_to_text(parse_message(blocked_response(q6, "null", 60)).answers[0]), "::")

    def test_null_block_other_types_is_nodata(self):
        q = parse_message(build_query("ads.example.com", TYPE_MX))
        r = parse_message(blocked_response(q, "null", 60))
        self.assertEqual(r.header.rcode, 0)
        self.assertEqual(r.answers, [])

    def test_nxdomain_block(self):
        q = parse_message(build_query("ads.example.com"))
        self.assertEqual(parse_message(blocked_response(q, "nxdomain", 60)).header.rcode, RCODE_NXDOMAIN)

    def test_error_response_from_garbage(self):
        self.assertIsNone(error_response(b"\x01", RCODE_FORMERR))
        resp = error_response(b"\x12\x34\x01\x00" + b"\x00" * 8 + b"\xff", RCODE_FORMERR)
        msg = parse_message(resp)
        self.assertEqual((msg.header.id, msg.header.rcode), (0x1234, RCODE_FORMERR))

    def test_error_response_ignores_responses(self):
        self.assertIsNone(error_response(struct.pack("!HHHHHH", 1, FLAG_QR, 0, 0, 0, 0), RCODE_FORMERR))

    def test_truncate(self):
        q = parse_message(build_query("big.example.com"))
        resp = Message(Header(q.header.id, FLAG_QR), q.questions,
                       [a_record("big.example.com", f"10.0.0.{i}", 60) for i in range(1, 50)]).to_bytes()
        t = parse_message(truncate_response(resp))
        self.assertTrue(t.header.flags & FLAG_TC)
        self.assertEqual(t.answers, [])
        self.assertEqual(t.questions, q.questions)

    def test_ttl_rewrite(self):
        q = parse_message(build_query("example.com"))
        resp = Message(Header(1, FLAG_QR), q.questions, [a_record("example.com", "192.0.2.1", 100)]).to_bytes()
        parsed = parse_message(resp)
        older = parse_message(adjust_ttls(resp, ttl_offsets(parsed), 30))
        self.assertEqual(older.answers[0].ttl, 70)
        expired = parse_message(adjust_ttls(resp, ttl_offsets(parsed), 1000))
        self.assertEqual(expired.answers[0].ttl, 0)


if __name__ == "__main__":
    unittest.main()
