"""DNS wire-format encoding and decoding (RFC 1035), written defensively.

Everything a sinkhole receives on port 53 is untrusted, so the parser in this
module never trusts a length or count field: every read is bounds-checked,
compression pointers are followed with a hop limit *and* a visited set (so a
pointer loop cannot spin forever), and decoded names are capped at 255 octets.
Any problem raises :class:`DNSParseError`, which callers turn into FORMERR or
simply drop.

Only the pieces a forwarding resolver needs are modelled. Resource record
RDATA is kept as opaque bytes; :func:`rdata_to_text` can render common types
for humans when the original packet is available.
"""

from __future__ import annotations

import ipaddress
import struct
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

HEADER = struct.Struct("!HHHHHH")
QUESTION_FIXED = struct.Struct("!HH")
RR_FIXED = struct.Struct("!HHIH")

MAX_NAME_LENGTH = 255
MAX_LABEL_LENGTH = 63
MAX_POINTER_HOPS = 32
DEFAULT_UDP_PAYLOAD = 512

# The "null" sinkhole answers. These are DNS answer data, not bind addresses.
NULL_IPV4 = "0.0.0.0"  # noqa: S104
NULL_IPV6 = "::"

# Header flag bits
FLAG_QR = 0x8000
FLAG_AA = 0x0400
FLAG_TC = 0x0200
FLAG_RD = 0x0100
FLAG_RA = 0x0080

# Response codes
RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4
RCODE_REFUSED = 5

RCODE_NAMES = {
    RCODE_NOERROR: "NOERROR",
    RCODE_FORMERR: "FORMERR",
    RCODE_SERVFAIL: "SERVFAIL",
    RCODE_NXDOMAIN: "NXDOMAIN",
    RCODE_NOTIMP: "NOTIMP",
    RCODE_REFUSED: "REFUSED",
}

CLASS_IN = 1

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_PTR = 12
TYPE_HINFO = 13
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_SRV = 33
TYPE_OPT = 41
TYPE_SVCB = 64
TYPE_HTTPS = 65
TYPE_ANY = 255

QTYPE_NAMES: dict[int, str] = {
    TYPE_A: "A",
    TYPE_NS: "NS",
    TYPE_CNAME: "CNAME",
    TYPE_SOA: "SOA",
    TYPE_PTR: "PTR",
    TYPE_HINFO: "HINFO",
    TYPE_MX: "MX",
    TYPE_TXT: "TXT",
    TYPE_AAAA: "AAAA",
    TYPE_SRV: "SRV",
    TYPE_OPT: "OPT",
    TYPE_SVCB: "SVCB",
    TYPE_HTTPS: "HTTPS",
    TYPE_ANY: "ANY",
}
QTYPE_CODES: dict[str, int] = {v: k for k, v in QTYPE_NAMES.items()}


class DNSParseError(ValueError):
    """Raised when a packet is malformed, truncated or otherwise unsafe to use."""


def qtype_name(code: int) -> str:
    """Return the mnemonic for a record type, e.g. ``1 -> "A"``."""
    return QTYPE_NAMES.get(code, f"TYPE{code}")


def qtype_code(name: str) -> int:
    """Return the numeric code for a record type mnemonic (``"AAAA" -> 28``)."""
    upper = name.strip().upper()
    if upper in QTYPE_CODES:
        return QTYPE_CODES[upper]
    if upper.startswith("TYPE") and upper[4:].isdigit():
        value = int(upper[4:])
        if 0 <= value <= 0xFFFF:
            return value
    raise ValueError(f"unknown record type: {name!r}")


@dataclass
class Header:
    """The fixed 12-byte DNS header."""

    id: int = 0
    flags: int = 0
    qdcount: int = 0
    ancount: int = 0
    nscount: int = 0
    arcount: int = 0

    @property
    def qr(self) -> bool:
        return bool(self.flags & FLAG_QR)

    @property
    def opcode(self) -> int:
        return (self.flags >> 11) & 0xF

    @property
    def tc(self) -> bool:
        return bool(self.flags & FLAG_TC)

    @property
    def rd(self) -> bool:
        return bool(self.flags & FLAG_RD)

    @property
    def rcode(self) -> int:
        return self.flags & 0xF

    def pack(self) -> bytes:
        return HEADER.pack(
            self.id, self.flags, self.qdcount, self.ancount, self.nscount, self.arcount
        )


@dataclass
class Question:
    """A single entry of the question section."""

    name: str
    qtype: int = TYPE_A
    qclass: int = CLASS_IN


@dataclass
class ResourceRecord:
    """A resource record. ``rdata`` is opaque wire data.

    ``ttl_offset`` and ``rdata_offset`` record where in the *original* packet
    the TTL field and RDATA started (``-1`` for records we built ourselves).
    They let the cache rewrite TTLs in place and let :func:`rdata_to_text`
    follow compression pointers inside RDATA.
    """

    name: str
    rtype: int
    rclass: int
    ttl: int
    rdata: bytes
    ttl_offset: int = field(default=-1, compare=False, repr=False)
    rdata_offset: int = field(default=-1, compare=False, repr=False)


@dataclass
class Message:
    """A parsed or to-be-built DNS message."""

    header: Header = field(default_factory=Header)
    questions: list[Question] = field(default_factory=list)
    answers: list[ResourceRecord] = field(default_factory=list)
    authorities: list[ResourceRecord] = field(default_factory=list)
    additionals: list[ResourceRecord] = field(default_factory=list)

    @property
    def question(self) -> Question | None:
        return self.questions[0] if self.questions else None

    def records(self) -> Iterable[ResourceRecord]:
        yield from self.answers
        yield from self.authorities
        yield from self.additionals

    def to_bytes(self) -> bytes:
        """Serialise the message, compressing repeated names."""
        header = Header(
            id=self.header.id,
            flags=self.header.flags,
            qdcount=len(self.questions),
            ancount=len(self.answers),
            nscount=len(self.authorities),
            arcount=len(self.additionals),
        )
        buf = bytearray(header.pack())
        compress: dict[str, int] = {}
        for q in self.questions:
            buf += encode_name(q.name, compress, len(buf))
            buf += QUESTION_FIXED.pack(q.qtype, q.qclass)
        for rr in self.records():
            buf += encode_name(rr.name, compress, len(buf))
            buf += RR_FIXED.pack(rr.rtype, rr.rclass, rr.ttl & 0xFFFFFFFF, len(rr.rdata))
            buf += rr.rdata
        return bytes(buf)


# --------------------------------------------------------------------------
# Names
# --------------------------------------------------------------------------


def encode_name(name: str, compress: dict[str, int] | None = None, offset: int = 0) -> bytes:
    """Encode ``name`` as a sequence of length-prefixed labels.

    If ``compress`` is given it maps lower-cased name suffixes to offsets of
    names already written; matching suffixes are replaced by a pointer and new
    suffixes are recorded. ``offset`` is where this name will start in the
    final packet.
    """
    name = name.rstrip(".")
    if not name:
        return b"\x00"
    labels = name.split(".")
    wire_length = sum(len(label) + 1 for label in labels) + 1
    if wire_length > MAX_NAME_LENGTH:
        raise ValueError(f"name too long ({wire_length} octets): {name[:40]}...")
    out = bytearray()
    for i, label in enumerate(labels):
        suffix = ".".join(labels[i:]).lower()
        if compress is not None and suffix in compress:
            out += struct.pack("!H", 0xC000 | compress[suffix])
            return bytes(out)
        try:
            raw = label.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError(f"non-ASCII label {label!r}; use IDNA/punycode") from exc
        if not 1 <= len(raw) <= MAX_LABEL_LENGTH:
            raise ValueError(f"invalid label length {len(raw)} in {name!r}")
        position = offset + len(out)
        if compress is not None and position < 0x4000:
            compress[suffix] = position
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a possibly-compressed name starting at ``offset``.

    Returns ``(name, next_offset)`` where ``next_offset`` is the position just
    after the name *in the original location* (i.e. after the first pointer
    if one was followed). The returned name has no trailing dot; the root is
    returned as ``""``.
    """
    labels: list[str] = []
    pos = offset
    end_offset: int | None = None
    visited = set()
    hops = 0
    wire_length = 1  # the terminating zero octet

    while True:
        if pos >= len(data):
            raise DNSParseError("name runs past end of packet")
        length = data[pos]
        kind = length & 0xC0
        if kind == 0xC0:
            if pos + 1 >= len(data):
                raise DNSParseError("truncated compression pointer")
            target = ((length & 0x3F) << 8) | data[pos + 1]
            hops += 1
            if target in visited or hops > MAX_POINTER_HOPS:
                raise DNSParseError("compression pointer loop")
            if target >= len(data):
                raise DNSParseError("compression pointer outside packet")
            visited.add(target)
            if end_offset is None:
                end_offset = pos + 2
            pos = target
            continue
        if kind != 0:
            raise DNSParseError(f"unsupported label type 0x{kind:02x}")
        if length == 0:
            pos += 1
            break
        start = pos + 1
        stop = start + length
        if stop > len(data):
            raise DNSParseError("label runs past end of packet")
        wire_length += length + 1
        if wire_length > MAX_NAME_LENGTH:
            raise DNSParseError("name longer than 255 octets")
        raw = bytes(data[start:stop])
        if any(b <= 0x20 or b >= 0x7F or b == 0x2E for b in raw):
            raise DNSParseError("label contains unsupported characters")
        labels.append(raw.decode("ascii"))
        pos = stop

    return ".".join(labels), (end_offset if end_offset is not None else pos)


# --------------------------------------------------------------------------
# Messages
# --------------------------------------------------------------------------


def parse_message(data: bytes) -> Message:
    """Parse a complete DNS message. Raises :class:`DNSParseError`."""
    if len(data) < HEADER.size:
        raise DNSParseError("packet shorter than DNS header")
    header = Header(*HEADER.unpack_from(data, 0))
    offset = HEADER.size

    questions: list[Question] = []
    for _ in range(header.qdcount):
        name, offset = decode_name(data, offset)
        if offset + QUESTION_FIXED.size > len(data):
            raise DNSParseError("truncated question")
        qtype, qclass = QUESTION_FIXED.unpack_from(data, offset)
        offset += QUESTION_FIXED.size
        questions.append(Question(name, qtype, qclass))

    sections: list[list[ResourceRecord]] = []
    for count in (header.ancount, header.nscount, header.arcount):
        records: list[ResourceRecord] = []
        for _ in range(count):
            name, offset = decode_name(data, offset)
            if offset + RR_FIXED.size > len(data):
                raise DNSParseError("truncated resource record")
            rtype, rclass, ttl, rdlength = RR_FIXED.unpack_from(data, offset)
            ttl_offset = offset + 4
            offset += RR_FIXED.size
            if offset + rdlength > len(data):
                raise DNSParseError("RDATA runs past end of packet")
            rdata = bytes(data[offset : offset + rdlength])
            records.append(ResourceRecord(name, rtype, rclass, ttl, rdata, ttl_offset, offset))
            offset += rdlength
        sections.append(records)

    return Message(header, questions, sections[0], sections[1], sections[2])


def build_query(
    name: str,
    qtype: int = TYPE_A,
    txid: int = 0,
    recursion_desired: bool = True,
    edns_payload: int | None = None,
) -> bytes:
    """Build a standard query packet (used by tests and ``sinkhole query``)."""
    msg = Message(
        header=Header(id=txid & 0xFFFF, flags=FLAG_RD if recursion_desired else 0),
        questions=[Question(name, qtype, CLASS_IN)],
    )
    if edns_payload:
        msg.additionals.append(ResourceRecord("", TYPE_OPT, edns_payload, 0, b""))
    return msg.to_bytes()


def make_response(
    query: Message,
    rcode: int = RCODE_NOERROR,
    answers: Sequence[ResourceRecord] = (),
    authoritative: bool = False,
) -> Message:
    """Create a response skeleton that echoes the query's ID, opcode, RD and question."""
    flags = FLAG_QR | FLAG_RA | (query.header.flags & (0x7800 | FLAG_RD)) | (rcode & 0xF)
    if authoritative:
        flags |= FLAG_AA
    return Message(
        header=Header(id=query.header.id, flags=flags),
        questions=list(query.questions[:1]),
        answers=list(answers),
    )


def a_record(name: str, address: str, ttl: int) -> ResourceRecord:
    """Build an A record."""
    return ResourceRecord(name, TYPE_A, CLASS_IN, ttl, ipaddress.IPv4Address(address).packed)


def aaaa_record(name: str, address: str, ttl: int) -> ResourceRecord:
    """Build an AAAA record."""
    return ResourceRecord(name, TYPE_AAAA, CLASS_IN, ttl, ipaddress.IPv6Address(address).packed)


def blocked_response(query: Message, mode: str, ttl: int) -> bytes:
    """Answer a blocked query.

    ``mode == "nxdomain"`` claims the name does not exist. ``mode == "null"``
    answers A queries with ``0.0.0.0`` and AAAA with ``::`` and returns an
    empty NOERROR (NODATA) for every other type, which makes apps fail fast
    instead of retrying.
    """
    q = query.question
    if q is None:
        return make_response(query, RCODE_FORMERR).to_bytes()
    if mode == "nxdomain":
        return make_response(query, RCODE_NXDOMAIN, authoritative=True).to_bytes()
    answers: list[ResourceRecord] = []
    if q.qtype == TYPE_A:
        answers.append(a_record(q.name, NULL_IPV4, ttl))
    elif q.qtype == TYPE_AAAA:
        answers.append(aaaa_record(q.name, NULL_IPV6, ttl))
    return make_response(query, RCODE_NOERROR, answers, authoritative=True).to_bytes()


def any_response(query: Message, ttl: int) -> bytes:
    """Minimal answer to an ANY query, as recommended by RFC 8482.

    ANY answers can be huge, which makes them a favourite for reflection
    attacks. Instead we return a single synthesised HINFO record whose CPU
    field is ``"RFC8482"`` and whose OS field is empty.
    """
    q = query.question
    if q is None:
        return make_response(query, RCODE_FORMERR).to_bytes()
    rdata = bytes([7]) + b"RFC8482" + bytes([0])
    hinfo = ResourceRecord(q.name, TYPE_HINFO, q.qclass, ttl, rdata)
    return make_response(query, RCODE_NOERROR, [hinfo]).to_bytes()


def error_response(data: bytes, rcode: int) -> bytes | None:
    """Build an error reply from a raw (possibly malformed) query.

    Returns ``None`` if not even a header could be read, or if the packet is
    itself a response (never answer responses: that is how reflection loops
    start).
    """
    if len(data) < HEADER.size:
        return None
    txid, flags = struct.unpack_from("!HH", data, 0)
    if flags & FLAG_QR:
        return None
    questions: list[Question] = []
    try:
        name, offset = decode_name(data, HEADER.size)
        if offset + QUESTION_FIXED.size <= len(data):
            qtype, qclass = QUESTION_FIXED.unpack_from(data, offset)
            questions.append(Question(name, qtype, qclass))
    except DNSParseError:
        pass
    reply_flags = FLAG_QR | FLAG_RA | (flags & (0x7800 | FLAG_RD)) | (rcode & 0xF)
    return Message(Header(id=txid, flags=reply_flags), questions).to_bytes()


def truncate_response(data: bytes) -> bytes:
    """Reduce a response to header + question with the TC bit set.

    Sent to UDP clients when the full answer exceeds their payload limit; the
    client then retries over TCP.
    """
    msg = parse_message(data)
    msg.header.flags |= FLAG_TC
    msg.answers, msg.authorities, msg.additionals = [], [], []
    return msg.to_bytes()


def with_id(data: bytes, txid: int) -> bytes:
    """Return ``data`` with its transaction ID replaced."""
    return struct.pack("!H", txid & 0xFFFF) + data[2:]


def ttl_offsets(message: Message) -> tuple[int, ...]:
    """Offsets of rewritable TTL fields (OPT pseudo-records excluded)."""
    return tuple(
        rr.ttl_offset for rr in message.records() if rr.rtype != TYPE_OPT and rr.ttl_offset >= 0
    )


def adjust_ttls(data: bytes, offsets: Iterable[int], elapsed: int) -> bytes:
    """Decrease each TTL at ``offsets`` by ``elapsed`` seconds (floored at 0)."""
    if elapsed <= 0:
        return data
    buf = bytearray(data)
    for off in offsets:
        if off >= 0 and off + 4 <= len(buf):
            (ttl,) = struct.unpack_from("!I", buf, off)
            struct.pack_into("!I", buf, off, max(0, ttl - elapsed))
    return bytes(buf)


def cacheable_ttl(message: Message) -> int | None:
    """Return how long a response may be cached, or ``None`` if unknown.

    Positive answers use the smallest answer TTL. Negative answers (NXDOMAIN
    or NODATA) use ``min(SOA TTL, SOA MINIMUM)`` per RFC 2308.
    """
    ttls = [rr.ttl for rr in message.answers if rr.rtype != TYPE_OPT]
    if ttls:
        return min(ttls)
    for rr in message.authorities:
        if rr.rtype == TYPE_SOA and len(rr.rdata) >= 20:
            (minimum,) = struct.unpack("!I", rr.rdata[-4:])
            return min(rr.ttl, minimum)
    return None


def edns_payload_size(message: Message, cap: int = 65535) -> int:
    """The client's advertised UDP payload size (512 without EDNS), at most ``cap``."""
    for rr in message.additionals:
        if rr.rtype == TYPE_OPT:
            return max(DEFAULT_UDP_PAYLOAD, min(rr.rclass, cap))
    return DEFAULT_UDP_PAYLOAD


def rdata_to_text(rr: ResourceRecord, packet: bytes | None = None) -> str:
    """Render common RDATA types for display. Falls back to hex."""
    try:
        if rr.rtype == TYPE_A and len(rr.rdata) == 4:
            return str(ipaddress.IPv4Address(rr.rdata))
        if rr.rtype == TYPE_AAAA and len(rr.rdata) == 16:
            return str(ipaddress.IPv6Address(rr.rdata))
        if rr.rtype in (TYPE_CNAME, TYPE_NS, TYPE_PTR) and packet and rr.rdata_offset >= 0:
            return decode_name(packet, rr.rdata_offset)[0] + "."
        if rr.rtype == TYPE_MX and packet and rr.rdata_offset >= 0 and len(rr.rdata) >= 3:
            (pref,) = struct.unpack("!H", rr.rdata[:2])
            return f"{pref} {decode_name(packet, rr.rdata_offset + 2)[0]}."
        if rr.rtype == TYPE_SOA and packet and rr.rdata_offset >= 0 and len(rr.rdata) >= 22:
            mname, pos = decode_name(packet, rr.rdata_offset)
            rname, pos = decode_name(packet, pos)
            if pos + 20 <= len(packet):
                serial, refresh, retry, expire, minimum = struct.unpack_from("!IIIII", packet, pos)
                return f"{mname}. {rname}. {serial} {refresh} {retry} {expire} {minimum}"
        if rr.rtype in (TYPE_TXT, TYPE_HINFO):
            parts, i = [], 0
            while i < len(rr.rdata):
                n = rr.rdata[i]
                parts.append(rr.rdata[i + 1 : i + 1 + n].decode("ascii", "replace"))
                i += 1 + n
            return " ".join(f'"{p}"' for p in parts)
    except (DNSParseError, ValueError):
        pass
    return "\\# " + rr.rdata.hex()
