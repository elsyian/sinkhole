# Building a DNS sinkhole from scratch

Almost every connection a device makes starts with a DNS lookup. That makes
the resolver a cheap place to watch a network from, and a cheap place to say
"no". sinkhole is a small DNS server, written with nothing but the Python
standard library, that does both. This note walks through the parts that
turned out to matter: the wire format, parsing it safely, why sinkholing
works, how a forwarder resists cache poisoning, spotting machine-generated
names, and the ways clients get around all of it.

## DNS wire format essentials

A DNS message is a 12-byte header followed by four sections. The header holds
a 16-bit transaction ID, a flags word (QR for query/response, an opcode, AA,
TC for "truncated", RD/RA for recursion, and a 4-bit response code) and four
16-bit counts: questions, answers, authority records and additional records.

A question is a name followed by a 16-bit type (A = 1, AAAA = 28 and so on)
and a 16-bit class (IN = 1). A resource record is a name, type, class, a
32-bit TTL, a 16-bit RDATA length and then RDATA. Names are sequences of
length-prefixed labels (`\x03www\x07example\x03com\x00`); each label is at
most 63 octets and a whole name at most 255.

Everything else follows from those few structures. EDNS(0) hides in the
additional section as an `OPT` pseudo-record whose class field carries the
client's UDP payload size. UDP answers that do not fit set TC, and the client
retries over TCP, where each message has a 2-byte length prefix.

## Compression pointers and parser safety

To save space, a name may end in a *pointer*: two bytes whose top bits are
`11`, followed by a 14-bit offset into the message where the rest of the name
continues. `\x04mail\xc0\x10` means "mail, then whatever name starts at
offset 16".

Pointers are where naive parsers get hurt. A pointer can point at itself, two
pointers can point at each other, a pointer can point past the end of the
packet, and a label length can claim 63 bytes when two remain. Every count in
the header is also a claim, not a fact: a 30-byte packet can announce 65,535
answers.

sinkhole's parser treats every field as hostile:

- every read is bounds-checked against the packet length before it happens;
- pointers are followed with both a hop limit and a set of visited offsets, so
  a loop is detected on its second visit, not after thousands of iterations;
- the decoded name length is tracked as labels are appended and the parse
  stops at 255 octets;
- the reserved label types (`01` and `10` prefixes) are rejected rather than
  guessed at, and so are control characters and dots inside labels;
- counts are never used to pre-allocate anything; the loop simply runs out of
  bytes and raises.

Any problem raises a single `DNSParseError`, which the server turns into
`FORMERR` or silence. The test suite throws thousands of seeded random and
mutated packets at the parser, the record renderer and the resolver; the only
acceptable outcomes are a clean parse or that one exception.

## Why sinkholing works

On a typical home network the router's DHCP server tells every device which
resolver to use. Point that setting at the sinkhole and every lookup in the
house passes through it. For names on a blocklist it does not forward the
question; it answers itself, either with `0.0.0.0`/`::` (the "null"
answer) or with `NXDOMAIN`. The ad request has nowhere to go and fails at
once, the ad slot stays empty, and no packet leaves the network.

Because the rule is a domain suffix, blocking `doubleclick.net` also covers
`stats.doubleclick.net`. It works for devices that cannot run an ad blocker
(televisions, consoles, IoT), and as a side effect it produces a log of what
every device is trying to reach, which is often the more interesting part.

The null answer is usually the better default: applications fail fast
instead of retrying, and some software treats `NXDOMAIN` as a reason to try
another resolver. The exception is covered below.

## Cache poisoning defences

A forwarding resolver asks an upstream and caches the answer for its TTL. An
off-path attacker who can get a forged answer accepted first poisons that
cache for everyone. Since UDP has no handshake, the defence is to make a
forgery hard to match. The Kaminsky attack showed that a 16-bit transaction
ID alone is not enough: the attacker can trigger many queries and spray
guesses.

sinkhole's forwarder layers the standard defences:

- **Unpredictable transaction IDs** from the `secrets` module, fresh for every
  upstream query, never derived from the client's ID.
- **Source port randomisation.** Every UDP query gets its own socket bound to
  a port chosen with `secrets`, adding roughly 16 bits the attacker must also
  guess.
- **Strict matching.** A reply is accepted only if it comes from the exact
  upstream address and port, has QR set and a standard opcode, carries our ID
  and echoes exactly our question: name, type and class. A connected socket
  makes the kernel drop most strays; the explicit checks hold even if it does
  not.
- **Patience with junk.** Invalid packets are counted and ignored, and the
  forwarder keeps waiting for the real answer until its deadline, with a cap
  so a flood cannot pin a worker forever.
- **Truncation goes to TCP**, where blind spoofing needs the sequence numbers
  as well.

Further steps exist: DNS 0x20 (randomising letter case in the query and
requiring it to be echoed) and DNSSEC validation. sinkhole does neither; it
relies on the upstream to validate, which is a documented limitation.

The same thinking applies to being abused rather than fooled. A resolver that
answers anyone is an amplifier for reflection attacks, so sinkhole only
answers configured client networks (private ranges by default), rate-limits
each client, answers `ANY` with a tiny RFC 8482 record, and caps UDP answers
at 1232 bytes whatever size a client claims.

## DGA detection with entropy

Some malware does not hard-code its command server's name; it runs a domain
generation algorithm (DGA) that produces hundreds of names a day, and the
operator registers one. The names look like `x7k2qp9vmz4tlw8rj3n.com`.

Shannon entropy measures how evenly characters are spread:
`H = -sum(p_i * log2(p_i))` over the character frequencies of a label.
English-ish labels reuse letters and score lower; random strings over
`[a-z0-9]` score higher. `x7k2qp9vmz4tlw8rj3n` scores 4.25 bits per
character, `googleusercontent` 3.18.

Entropy alone is noisy. Short labels never have the room to score high, so
only labels of 12+ characters count. Long hyphenated English such as
`use-application-dns` also crosses 3.6 bits, so sinkhole requires a low vowel
ratio as well: random alphanumerics are about 14% vowels, English about 40%.
Other weak signals add to a score: labels near the 63-octet limit
(typical of DNS tunnelling), TLDs that are cheap and disproportionately
abused, and a client that suddenly looks up many never-seen domains. An alert
fires when the score crosses a threshold, and auto-blocking is optional
because the detector is a heuristic. Dictionary-based DGAs that glue real
words together defeat it, and some CDNs use random-looking hostnames, which
is why there is an ignore list.

## Bypasses and mitigations

A DNS sinkhole only sees lookups that are sent to it. Clients can avoid it in
three common ways.

**DNS-over-HTTPS (DoH).** Browsers and some apps can resolve names over HTTPS
to a public resolver. To the network this is ordinary port-443 traffic.
Mitigations, roughly from easiest:

- Answer `NXDOMAIN` for `use-application-dns.net`. Firefox checks this canary
  before enabling DoH by default and stays on the system resolver if it does
  not resolve. A null `0.0.0.0` answer would *not* work, which is why sinkhole
  always answers the canary with `NXDOMAIN`.
- Block the hostnames of well-known DoH resolvers. sinkhole ships an optional
  list. Clients that cannot resolve their DoH server usually fall back.
- Turn secure DNS off with browser enterprise policy on managed machines.
- Clients that hard-code a resolver's IP address (`https://1.1.1.1/dns-query`)
  can only be stopped at the router, by blocking those IPs on port 443.

**DNS-over-TLS (DoT)** uses port 853, so a router rule that blocks outbound
853 is enough; Android's "Private DNS" falls back to normal DNS when it
cannot connect in automatic mode.

**Hard-coded plain DNS.** Some devices ignore DHCP and send queries straight
to `8.8.8.8`. A router NAT rule that redirects all outbound port 53 traffic
to the sinkhole catches them, and blocking outbound 53 for everything except
the sinkhole makes the policy explicit.

None of these make DNS filtering airtight, and it is not meant to be. A
sinkhole is a low-cost, network-wide filter and a very good source of
visibility; for adversarial software, it is one layer among several.
