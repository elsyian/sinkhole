# sinkhole

**A small DNS sinkhole for your home network. It blocks ads and trackers, flags lookups that look machine-generated, and runs on a Raspberry Pi with nothing but the Python standard library.**

[![CI](https://github.com/elsyian/sinkhole/actions/workflows/ci.yml/badge.svg)](https://github.com/elsyian/sinkhole/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
![type checked: mypy](https://img.shields.io/badge/type%20checked-mypy-blue)
![coverage ≥ 90%](https://img.shields.io/badge/coverage-%E2%89%A590%25-brightgreen)

![sinkhole check explaining that www.tiktok.com is blocked for one client by a bedtime quiet-hours rule](docs/img/check-quiet-hours.svg)

**[Read the write-up: Building a DNS sinkhole from scratch](docs/WRITEUP.md)**

---

## Why I built this

I wanted to know what the devices in my house actually talk to. The TV, the doorbell, the tablets, a "smart" plug: all of them reach out to the internet, and I had very little idea where to.

Every one of those conversations starts with a DNS lookup, so DNS is a cheap place to watch from, and to say "no" from. Well-known tools already do this (Pi-hole and AdGuard Home are the obvious ones, and they inspired the idea). I wanted to build my own so I would understand every byte of it: parse the packets myself, decide how blocking behaves, and add the things I was curious about, like a detector for lookups that look machine-generated and bedtime rules for some devices.

It started as a learning project. The aim is for it to be good enough to run as the DNS server for my own network, while staying small and dependency-free so it is easy to read and audit.

## Features

- **DNS server from scratch.** `socket` + `struct`, UDP and TCP. The parser is defensive: bounds-checked reads, compression-pointer loop detection, a 255-octet name cap, and seeded fuzz tests that throw thousands of random and mutated packets at it.
- **Not an open resolver.** Only clients on `allowed_clients` networks (loopback and private ranges by default) get answers; everyone else gets `REFUSED`. Per-client rate limiting, minimal RFC 8482 answers to `ANY`, and a 1232-byte cap on UDP answers limit abuse for reflection attacks.
- **Forwarding with failover and anti-spoofing.** Upstreams are tried in order, failing ones are demoted for 30 s. Every forwarded query gets a fresh `secrets`-random transaction ID and source port, and a reply is only accepted from the exact upstream address and port with our ID and our question. Truncated answers are retried over TCP.
- **TTL-honouring cache.** LRU with negative caching (RFC 2308); TTLs count down on cache hits.
- **Blocklists in three formats.** Hosts files, plain domain lists and AdBlock `||domain^` rules (including `@@` exceptions), merged and de-duplicated. Rules DNS cannot enforce (paths, cosmetic filters, `$third-party`) are skipped and counted.
- **Subdomain matching.** Blocking `doubleclick.net` also blocks `stats.doubleclick.net`. The allowlist overrides blocklists.
- **Two block modes.** `null` answers `0.0.0.0` / `::` so apps fail fast; `nxdomain` says the name does not exist.
- **DoH bypass resistance.** The Firefox canary `use-application-dns.net` always gets `NXDOMAIN`, and an optional bundled list blocks well-known DNS-over-HTTPS resolvers so clients fall back to the sinkhole.
- **Suspicious-domain detector.** Flags random-looking (DGA-style) labels using entropy plus vowel ratio, tunnel-length labels, abused TLDs, and bursts of never-seen domains from one client. Alerts are logged; auto-blocking is optional.
- **Quiet hours per client.** For example: block the `social` category for two tablets from 21:00 to 07:00 on school nights. Clients can be IPs or CIDRs; windows can cross midnight.
- **SQLite query log** with batched writes off the hot path and retention pruning.
- **Web dashboard** with no external assets: queries per minute, % blocked, top lists, alerts, a live log, and allow/block buttons. Protected against CSRF and DNS rebinding, with an optional token for every API call and a strict Content-Security-Policy.
- **`sinkhole check`** explains why a domain is or isn't blocked: which rule, from which list, at which stage.
- **Raspberry Pi and Docker ready.** An installer with a hardened systemd unit (binds port 53 as an unprivileged user via `CAP_NET_BIND_SERVICE`), and a non-root container image.

## Install

### Raspberry Pi (recommended)

Written for Raspberry Pi OS (Bookworm). Any Debian-like Linux with Python 3.10+ and systemd works the same way.

1. **Give the Pi a fixed IP**, ideally with a DHCP reservation on your router (for example `192.168.1.2`). Devices will be told to use this address for DNS.
2. **Install:**

   ```bash
   git clone https://github.com/elsyian/sinkhole && cd sinkhole
   sudo ./deploy/install.sh
   ```

   The script creates a locked-down `sinkhole` system user, installs into `/opt/sinkhole/venv`, writes the config to `/etc/sinkhole/sinkhole.toml`, keeps data in `/var/lib/sinkhole`, downloads the blocklists, adds a weekly list refresh to `/etc/cron.weekly`, and installs and starts [`deploy/sinkhole.service`](deploy/sinkhole.service). The unit runs as the unprivileged user with only `CAP_NET_BIND_SERVICE`, plus `ProtectSystem=strict` and other sandboxing options.
3. **Check it answers** from another machine: `nslookup doubleclick.net 192.168.1.2` should return `0.0.0.0`, and `nslookup example.com 192.168.1.2` a real address.
4. **Point your network at it.** In the router's DHCP settings set **Primary DNS** to the Pi's IP and **leave secondary DNS empty** (devices use the secondary whenever they like, so a public one leaks). Devices pick it up when their lease renews; reconnecting to Wi-Fi speeds that up. If your router can't change DHCP DNS, run a DHCP server on the Pi (e.g. `dnsmasq` with `port=0`) or set DNS on the devices you care about.

**Freeing port 53.** If the installer reports something already on port 53, it's usually `systemd-resolved`:

```bash
sudo ss -lnup 'sport = :53'                     # who is it?
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/no-stub.conf
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
sudo systemctl enable --now sinkhole
```

If it's `dnsmasq`, set `port=0` in its config to keep its DHCP but drop its DNS.

### Docker

```bash
git clone https://github.com/elsyian/sinkhole && cd sinkhole
docker compose up -d
docker compose exec sinkhole sinkhole update     # download the large blocklists
docker compose exec sinkhole sinkhole stats
```

The [Dockerfile](Dockerfile) builds on `python:3.12-slim`, runs as a non-root user, exposes `53/udp`, `53/tcp` and `8053`, keeps config in `/etc/sinkhole` and data in `/var/lib/sinkhole` (both volumes), and has a `HEALTHCHECK` that runs `sinkhole query` against the locally answered DoH canary, so it doesn't depend on any upstream.

[`docker-compose.yml`](docker-compose.yml) drops all capabilities, runs read-only with `no-new-privileges`, and publishes the dashboard on `127.0.0.1` only. Binding port 53 as non-root relies on the `net.ipv4.ip_unprivileged_port_start` sysctl, which Docker 20.10+ allows per container. If your engine refuses that sysctl, the compose file explains the alternative: run as root with `cap_drop: [ALL]` and `cap_add: [NET_BIND_SERVICE]`, so the process holds only the right to bind low ports. Client IPs are preserved for traffic from other machines with Docker's default iptables port publishing; if they show up as the Docker gateway instead, use `network_mode: host` so per-client rules and rate limits work.

### pip

```bash
pip install git+https://github.com/elsyian/sinkhole
sinkhole --config /path/to/sinkhole.toml run
```

Python 3.10 or newer, no third-party dependencies.

## Quick start (any machine)

```bash
git clone https://github.com/elsyian/sinkhole && cd sinkhole
python -m sinkhole --config config/sinkhole.toml run --bind 127.0.0.1 --port 5354
```

In another terminal:

```bash
python -m sinkhole query stats.doubleclick.net -s 127.0.0.1:5354
python -m sinkhole query example.com -s 127.0.0.1:5354
python -m sinkhole --config config/sinkhole.toml check stats.doubleclick.net
```

Then open the dashboard at <http://127.0.0.1:8053/>. Port 5354 avoids needing root; don't use 5353, which is mDNS and usually taken.

## Usage

All of the following was captured from a local run of the quick start above.

**Blocked names get a null answer, and never leave the house.**

```
$ sinkhole query stats.doubleclick.net -s 127.0.0.1:5354
;; ->>HEADER<<- status: NOERROR, id: 40957, flags: qr aa rd ra
;; QUESTION: stats.doubleclick.net A
;; ANSWER:
stats.doubleclick.net.               60  IN  A      0.0.0.0
;; 55 bytes from 127.0.0.1:5354 in 1.7 ms via udp

$ sinkhole query www.google-analytics.com -t AAAA -s 127.0.0.1:5354
;; ->>HEADER<<- status: NOERROR, id: 22428, flags: qr aa rd ra
;; QUESTION: www.google-analytics.com AAAA
;; ANSWER:
www.google-analytics.com.            60  IN  AAAA   ::
;; 70 bytes from 127.0.0.1:5354 in 1.1 ms via udp
```

**Allowed names are forwarded; the second lookup comes from the cache.**

```
$ sinkhole query example.com -s 127.0.0.1:5354
;; ->>HEADER<<- status: NOERROR, id: 19794, flags: qr rd ra
;; QUESTION: example.com A
;; ANSWER:
example.com.                         33  IN  A      172.66.147.243
example.com.                         33  IN  A      104.20.23.154
;; 72 bytes from 127.0.0.1:5354 in 11.0 ms via udp

$ sinkhole query example.com -s 127.0.0.1:5354
...
;; 72 bytes from 127.0.0.1:5354 in 1.5 ms via udp
```

**An AdBlock `@@` exception punches a hole in a blocked domain.**

```
$ sinkhole query cdn.taboola.com -s 127.0.0.1:5354
;; ->>HEADER<<- status: NOERROR, id: 26050, flags: qr rd ra
;; QUESTION: cdn.taboola.com A
;; ANSWER:
cdn.taboola.com.                  86341  IN  CNAME  tls13.taboola.map.fastly.net.
tls13.taboola.map.fastly.net.         1  IN  A      151.101.65.44
...
```

**Large answers are truncated over UDP and retried over TCP.**

```
$ sinkhole query github.com -t TXT -s 127.0.0.1:5354
;; truncated over UDP, retrying over TCP
;; ->>HEADER<<- status: NOERROR, id: 2448, flags: qr rd ra
...
;; 1991 bytes from 127.0.0.1:5354 in 5.2 ms via tcp
```

**The DoH canary gets NXDOMAIN, and ANY gets a tiny RFC 8482 answer.**

```
$ sinkhole query use-application-dns.net -s 127.0.0.1:5354
;; ->>HEADER<<- status: NXDOMAIN, id: 48896, flags: qr rd ra
;; QUESTION: use-application-dns.net A
;; 41 bytes from 127.0.0.1:5354 in 1.3 ms via udp

$ sinkhole query example.com -t ANY -s 127.0.0.1:5354
;; ->>HEADER<<- status: NOERROR, id: 19118, flags: qr rd ra
;; QUESTION: example.com ANY
;; ANSWER:
example.com.                         60  IN  HINFO  "RFC8482" ""
;; 50 bytes from 127.0.0.1:5354 in 1.1 ms via udp
```

**`sinkhole check` says exactly why**, including the detector's view of a random-looking name:

![sinkhole check output for a blocklisted tracker, the DoH canary and a random-looking domain](docs/img/check.svg)

**The server log shows the detector firing:**

```
2026-12-17 23:14:30 INFO    sinkhole.server: DNS listening on 127.0.0.1:5354 (udp+tcp)
2026-12-17 23:14:30 INFO    sinkhole.dashboard: dashboard on http://127.0.0.1:8053/
2026-12-17 23:14:34 WARNING sinkhole.resolver: ALERT 127.0.0.1 x7k2qp9vmz4tlw8rj3n.com [entropy] label 'x7k2qp9vmz4tlw8rj3n' has high entropy (4.25 bits/char)
```

**`sinkhole stats` summarises the query log:**

![sinkhole stats output: query totals, top blocked and allowed domains, top clients and recent alerts](docs/img/stats.svg)

### Day to day on the Pi

```bash
sudo nano /etc/sinkhole/sinkhole.toml      # e.g. [dashboard] bind = "192.168.1.2"
sudo systemctl restart sinkhole
journalctl -u sinkhole -f                  # live log, including ALERT lines
sudo -u sinkhole sinkhole allow some-site-that-broke.com
sudo -u sinkhole sinkhole block annoying-telemetry.example
sinkhole check some.domain.com
sudo -u sinkhole sinkhole stats --minutes 1440
```

`allow`/`block` edits from the CLI are picked up by the running service within a second.

### Configuration

Everything lives in one TOML file; see the commented example at [`config/sinkhole.toml`](config/sinkhole.toml). Highlights:

```toml
[dns]
block_mode = "null"              # or "nxdomain"
upstreams = ["1.1.1.1", "9.9.9.9", "[2606:4700:4700::1111]:53"]
allowed_clients = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                   "::1/128", "fc00::/7", "fe80::/10"]
rate_limit_qps = 50

[dashboard]
admin_token = ""                 # 16+ chars; required for every API call when set

[[blocklist]]
name = "stevenblack-unified"
url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"

[[blocklist]]                    # optional: stop browsers bypassing via DoH
name = "doh-resolvers"
path = "../blocklists/doh-resolvers.txt"

[categories]
social = ["../blocklists/category-social.txt"]

[[quiet_hours]]
name = "kids-bedtime"
clients = ["192.168.1.48/29"]
category = "social"
start = "21:00"
end = "07:00"
days = ["sun", "mon", "tue", "wed", "thu"]
```

On Python 3.11+ the config is parsed with `tomllib`; on 3.10 a small built-in parser handles the subset the config uses. Unknown keys and out-of-range values are errors, because typos in a security tool's config should fail loudly.

## Architecture

```mermaid
flowchart LR
    C[Phone / TV / laptop] -- "DNS query :53 (UDP/TCP)" --> S[server.py<br/>bounded UDP pool + capped TCP]
    S --> G{guard.py<br/>client ACL + rate limit}
    G -- stranger --> X[REFUSED / drop]
    G --> P{dnspacket.py<br/>parse + validate}
    P -- malformed --> F[FORMERR / drop]
    P --> POL{policy.py}
    POL -- "1. quiet hours (per client)" --> B[blocked response<br/>0.0.0.0 / :: / NXDOMAIN]
    POL -- "2. allowlist" --> D
    POL -- "3. blocklists" --> B
    POL -- "4. detector auto-block" --> B
    POL -- allowed --> D[detector.py<br/>entropy / TLD / burst]
    D --> CA{cache.py<br/>TTL LRU}
    CA -- hit --> R[answer]
    CA -- miss --> U[upstream.py<br/>failover, random IDs + ports,<br/>strict reply matching, TCP retry]
    U --> UP[(1.1.1.1 / 9.9.9.9)]
    U --> R
    B --> R
    R --> C
    S -. every query .-> L[(querylog.py<br/>SQLite)]
    D -. alerts .-> L
    L --> W[dashboard.py<br/>http.server + JSON API]
```

| Module | Job |
|---|---|
| `dnspacket.py` | Wire-format encode/decode, name compression, safe parsing, response builders |
| `guard.py` | Client ACL and per-client token-bucket rate limiting |
| `blocklist.py` | Hosts/plain/AdBlock parsing, `DomainSet` suffix matching, list downloads |
| `policy.py` | The decision: quiet hours, then allowlist, then blocklists, then detector blocks |
| `detector.py` | Entropy, vowel ratio and other heuristics, per-client burst tracking |
| `schedule.py` | Quiet-hours rules (wrap past midnight, per-day, CIDR clients) |
| `cache.py` | TTL-aware LRU of raw responses |
| `upstream.py` | Forwarding, failover, anti-spoofing checks, TCP fallback |
| `resolver.py` | Ties it together: bytes in, bytes out |
| `server.py` | Bounded UDP thread pool + capped TCP listener |
| `querylog.py` | Batched SQLite writer, stats queries, pruning |
| `dashboard.py` | Single-page dashboard + JSON API |
| `metrics.py` | In-memory counters and the Prometheus text format |

## Prometheus metrics

The dashboard port also serves `/metrics`: queries by outcome, cache hits and misses, upstream
latency, detector alerts, refused and rate-limited clients, and the number of rules loaded.

```yaml
scrape_configs:
  - job_name: sinkhole
    static_configs:
      - targets: ["192.168.1.2:8053"]
    authorization:                   # only if admin_token is set
      credentials: "your-admin-token"
```

To graph the share of queries blocked:

```text
sum(rate(sinkhole_queries_total{action="blocked"}[5m])) / sum(rate(sinkhole_queries_total[5m]))
```

There are no per-domain or per-client metrics on purpose, because they would copy everyone's
browsing history into another system. Use the dashboard or `sinkhole stats` for that detail. If
Prometheus connects by hostname rather than IP address, add the name to `allowed_hosts`. Counters
start from zero when sinkhole restarts, which `rate()` allows for.

## Security model

What sinkhole defends against, and how:

- **Hostile packets.** Everything on port 53 is untrusted. The parser bounds-checks every read, detects pointer loops, caps names at 255 octets, and is fuzzed with seeded random input. Malformed queries get `FORMERR` or nothing; responses sent to the server are never answered.
- **Cache poisoning.** Per-query `secrets`-random transaction IDs and source ports; replies must come from the exact upstream address/port, be a response to a standard query, and echo our ID and question. Junk packets are ignored (and counted) up to a cap. Truncated answers go to TCP.
- **Being used as an amplifier.** Only `allowed_clients` networks are answered (private ranges by default) and strangers get `REFUSED` before parsing; per-client rate limiting drops floods silently; `ANY` gets a ~50-byte RFC 8482 answer; UDP answers are capped at 1232 bytes.
- **Resource exhaustion.** Bounded UDP backlog, at most 64 TCP connections, idle timeouts, a bounded detector auto-block set, bounded rate-limiter state, and a non-blocking log queue.
- **Dashboard attacks.** CSRF (JSON-only POSTs with a custom header, cross-site `Origin` refused), DNS rebinding (`Host` must be an IP, `localhost` or an `allowed_hosts` name), optional token on every API call and on `/metrics`, strict CSP with per-response nonces, `X-Frame-Options: DENY`, and no data inserted as HTML.
- **Least privilege.** systemd unit and container run unprivileged with only the ability to bind port 53, a read-only filesystem except the data directory, and sandboxing options.

If you expose the dashboard on the LAN, set `admin_token` (generate one with `python -c "import secrets; print(secrets.token_urlsafe(24))"`) and open `http://192.168.1.2:8053/?token=...` once; the page keeps the token for that tab and removes it from the address bar. `sinkhole run` warns if the dashboard is reachable from the network without a token.

## Limitations

- **DoH/DoT can still bypass it.** The canary and the DoH list stop the common cases, but clients that hard-code resolver IPs over HTTPS, or use DNS-over-TLS, need router firewall rules (block outbound 853, and known DoH IPs on 443). See the [write-up](docs/WRITEUP.md#bypasses-and-mitigations).
- **Hard-coded plain DNS.** Some devices ignore DHCP and use `8.8.8.8` directly; only a router rule redirecting port 53 to the Pi catches them.
- **No DNSSEC validation or DNS 0x20.** Responses are forwarded as received (the upstream may validate). The answers sinkhole synthesises for blocked names are, by design, unsigned.
- **Ads served from the same domain as the content** (e.g. video and social feed ads) cannot be blocked by DNS without breaking the site.
- **The detector is heuristic.** Dictionary-based DGAs evade it and some CDNs use random-looking hostnames (add them to `ignore_suffixes`). "New domain" counting uses the last two labels rather than the Public Suffix List, so `foo.co.uk` counts as `co.uk`.
- **Memory.** Very large lists (1M+ domains) use a few hundred MB of RAM: fine on a Pi 4, tight on a Pi Zero.
- **Client identity is the source IP.** Quiet hours and rate limits need stable IPs (use DHCP reservations); IPv6 privacy addresses make per-client rules harder.

## Roadmap

- [ ] DNS-over-HTTPS *upstream*, so lookups leaving the house are encrypted too
- [ ] Conditional forwarding of `*.lan` and reverse lookups to the router, so the dashboard shows hostnames instead of IPs
- [ ] A per-client "what is this device talking to" page
- [ ] Optional regex rules
- [ ] Public Suffix List support in the detector

## Contributing

Issues and pull requests are welcome. Please keep the project dependency-free at runtime.

```bash
python -m pip install ruff mypy coverage
python -m ruff check . && python -m ruff format --check .
python -m mypy
python -m coverage run -m unittest discover -s tests && python -m coverage report
```

The 132 tests use only the standard library and never touch the external network: end-to-end tests start the real server on `127.0.0.1` with a fake upstream resolver on another local socket (including one that sends forged answers). CI runs the same checks on Python 3.10 and 3.12, plus `shellcheck`, a package build with `twine check`, and a Docker build.

### Releasing

1. Update `version` in `pyproject.toml` and `sinkhole/__init__.py`, and move the `Unreleased` notes in [CHANGELOG.md](CHANGELOG.md) under the new version.
2. Tag and push: `git tag v0.5.0 && git push origin v0.5.0`.
3. [`release.yml`](.github/workflows/release.yml) checks the tag matches the version, builds the sdist and wheel, runs `twine check`, creates a GitHub Release with the files attached, and publishes to PyPI.

PyPI publishing uses [trusted publishing](https://docs.pypi.org/trusted-publishers/), so no API token is stored in the repository. Before the first release the project owner must add a trusted publisher on pypi.org for this repository (workflow `release.yml`, environment `pypi`), and create the `pypi` environment in the GitHub repository settings.

## Security

Please report vulnerabilities privately through [GitHub's private vulnerability reporting](https://github.com/elsyian/sinkhole/security/advisories/new). See [SECURITY.md](SECURITY.md) for scope and what to expect.

## Licence

[MIT](LICENSE) © 2026 Benjamin Norris
