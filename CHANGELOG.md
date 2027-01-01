# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `GET /metrics` on the dashboard port, in the Prometheus text format. It exposes totals only, never
  domain names or client addresses. When `admin_token` is set it is required here too, as
  `X-Sinkhole-Token` or `Authorization: Bearer`.

## [0.5.0] - 2026-12-17

Security hardening, packaging and tooling.

### Added

- **Client ACL** (`[dns] allowed_clients`): only loopback and private ranges
  (RFC 1918, IPv6 ULA and link-local) get answers by default; everyone else
  gets `REFUSED` before the packet is parsed. sinkhole is no longer an open
  resolver when bound to `0.0.0.0`.
- **Per-client rate limiting** (`rate_limit_qps`, `rate_limit_burst`): a token
  bucket per client; excess queries are dropped silently.
- **Amplification limits**: `ANY` queries get a minimal RFC 8482 `HINFO`
  answer (`refuse_any`), and UDP answers are capped at `max_udp_payload`
  (1232 bytes) whatever EDNS size a client advertises.
- **DoH canary**: `use-application-dns.net` always gets `NXDOMAIN`
  (`doh_canary`), so Firefox keeps DNS-over-HTTPS off by default.
- Optional bundled list of public DNS-over-HTTPS resolver hostnames
  (`blocklists/doh-resolvers.txt`).
- Dashboard `allowed_hosts` setting and DNS-rebinding protection.
- Dockerfile (non-root, healthcheck) and a least-privilege `docker-compose.yml`.
- Seeded fuzz tests (random bytes through the parser, renderer and resolver),
  plus tests for every fix below. 130 tests, 91% branch coverage.
- ruff, mypy (strict options), coverage gate, `py.typed` marker.
- CI jobs for lint, tests, build and Docker; a tag-driven release workflow
  with PyPI trusted publishing; Dependabot; issue templates; `SECURITY.md`.
- Technical write-up: [docs/WRITEUP.md](docs/WRITEUP.md).

### Changed

- **Python 3.10 or newer is required** (3.9 is end-of-life).
- Upstream responses must come from the exact upstream address and port, be
  a response to a standard query, carry our transaction ID and exactly one
  question matching ours. Junk packets are counted and capped per query.
- Each UDP query to an upstream binds a source port chosen with `secrets`.
- With `admin_token` set, **every** dashboard API call needs the token (reads
  too, since the query log is sensitive); tokens must be at least 16
  characters. The page keeps the token in session storage and removes it
  from the URL.
- Dashboard POSTs must be `application/json` with `X-Sinkhole: 1`, and a
  cross-site `Origin` is refused. A strict Content-Security-Policy with a
  per-response nonce is sent with the page.
- `sinkhole run` warns when the dashboard is reachable from the network
  without a token.

### Fixed

- The UDP worker pool queued packets without limit, so a flood could exhaust
  memory; at most `workers x 8` packets are now in flight.
- TCP connections were unlimited (one thread each); at most 64 are served at
  once.
- The detector's auto-block set could grow without limit; it is capped.
- The dashboard accepted form-encoded POST bodies.
- `sinkhole query` accepted any UDP reply, including one with the wrong ID.
- `check --at` and `stats --minutes/--top` crashed with a traceback on bad
  input; `query` crashed on a bad `--server` or `--type`.
- The fallback TOML parser leaked `ValueError` on malformed `\u` escapes and
  did not support `\U`.
- `sinkhole run` left its signal handlers installed after returning.
- Range checks for numeric config values (workers, TTLs, timeouts, limits).

## [0.4.0] - 2026-12-17

Initial public release.

### Added

- DNS server from scratch (UDP and TCP) with a defensive wire-format parser.
- Forwarding with failover, random transaction IDs and TCP retry.
- TTL-honouring LRU cache with negative caching.
- Hosts, plain-domain and AdBlock-style blocklists with suffix matching and
  allowlist precedence; `null` and `nxdomain` block modes.
- Suspicious-domain detector (entropy, long labels, unusual TLDs, bursts).
- Per-client quiet hours by domain category.
- SQLite query log, `sinkhole stats`, and a single-page web dashboard.
- `sinkhole check`, `allow`, `block`, `update` and `query` commands.
- Raspberry Pi installer and a hardened systemd unit.

[Unreleased]: https://github.com/elsyian/sinkhole/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/elsyian/sinkhole/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/elsyian/sinkhole/releases/tag/v0.4.0
