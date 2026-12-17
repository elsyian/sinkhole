# sinkhole

**A tiny DNS sinkhole for your home network. Blocks ads and trackers, flags dodgy lookups, and runs on a Raspberry Pi with nothing but the Python standard library.**

[![CI](https://github.com/elsyian/sinkhole/actions/workflows/ci.yml/badge.svg)](https://github.com/elsyian/sinkhole/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

---

## Why I built this

I work in network security, and at some point I realised I could tell you more about the traffic on a client's network than on my own. The TV, the doorbell, the kids' tablets, a "smart" plug: all of them talk to the internet, and I had no idea who to.

Every one of those conversations starts with a DNS lookup, so DNS is a cheap place to watch from, and to say "no" from. Well-known tools already do this (Pi-hole and AdGuard Home are the obvious ones, and they inspired the idea). I wanted to build my own so I'd understand every byte of it: parse the packets myself, choose the blocking behaviour myself, and add the things I actually wanted, like a detector for lookups that look machine-generated and bedtime rules for the kids' devices.

It started as a learning project, and the aim is for it to be good enough to run as the DNS server for my house. It is deliberately small (under 3,000 lines, no dependencies) so it's easy to read and audit.

## Features

- **DNS server from scratch.** `socket` + `struct`, UDP and TCP. The packet parser is defensive: bounds-checked reads, compression-pointer loop detection, 255-octet name cap. A fuzz test throws thousands of mangled packets at it.
- **Forwarding with failover.** Upstreams are tried in order, with a timeout. Failing upstreams are demoted for 30 s. Each forwarded query gets a fresh random transaction ID and source port, and responses must echo the question. Truncated upstream answers are retried over TCP.
- **TTL-honouring cache.** LRU, with negative caching (RFC 2308). On a cache hit the TTLs count down in place.
- **Blocklists in three formats.** Hosts files, plain domain lists and AdBlock `||domain^` rules (including `@@` exceptions) can be mixed freely. They are merged and de-duplicated, and anything DNS can't enforce (paths, cosmetic filters, `$third-party`) is skipped and counted.
- **Subdomain matching.** Blocking `doubleclick.net` also blocks `stats.doubleclick.net`. The allowlist overrides blocklists.
- **Two block modes.** `null` answers `0.0.0.0` / `::` so apps fail fast. `nxdomain` says the name doesn't exist.
- **Suspicious-domain detector.** Flags high-entropy (DGA-looking) labels, tunnel-length labels, abused TLDs, and clients that suddenly look up lots of never-seen domains. Alerts are logged, and auto-blocking is optional.
- **Quiet hours per client.** For example: block the `social` category for the kids' tablets from 21:00 to 07:00 on school nights. Clients can be IPs or CIDRs, and windows can cross midnight.
- **SQLite query log.** Records time, client, name, type, action, reason, upstream and latency. Writes are batched off the hot path, and old rows are pruned on a retention schedule.
- **Web dashboard.** One self-contained page with no external assets. It shows queries per minute, % blocked, top blocked domains, top clients, alerts and a live log, and has allow/block buttons. JSON API included.
- **`sinkhole check`.** Explains why a domain is or isn't blocked: which rule, from which list, and in which stage.
- **Raspberry Pi ready.** Includes an install script and a hardened systemd unit. It binds port 53 as an unprivileged user via `CAP_NET_BIND_SERVICE`.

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

Then open the dashboard at <http://127.0.0.1:8053/>.

(Port 5354 avoids needing root. Don't use 5353, which is mDNS and usually taken.)

## Real output

These were captured from a local run of the commands above.

**Blocked names get a null answer, and never leave the house.**

```
$ sinkhole query stats.doubleclick.net -s 127.0.0.1:5354
;; ->>HEADER<<- status: NOERROR, id: 35600, flags: qr aa rd ra
;; QUESTION: stats.doubleclick.net A
;; ANSWER:
stats.doubleclick.net.               60  IN  A      0.0.0.0
;; 55 bytes from 127.0.0.1:5354 in 1.9 ms via udp

$ sinkhole query www.google-analytics.com -t AAAA -s 127.0.0.1:5354
;; ->>HEADER<<- status: NOERROR, id: 42051, flags: qr aa rd ra
;; QUESTION: www.google-analytics.com AAAA
;; ANSWER:
www.google-analytics.com.            60  IN  AAAA   ::
;; 70 bytes from 127.0.0.1:5354 in 1.6 ms via udp
```

**Allowed names are forwarded. The second lookup comes from the cache.**

```
$ sinkhole query example.com -s 127.0.0.1:5354
;; ->>HEADER<<- status: NOERROR, id: 15289, flags: qr rd ra
;; QUESTION: example.com A
;; ANSWER:
example.com.                         49  IN  A      172.66.147.243
example.com.                         49  IN  A      104.20.23.154
;; 72 bytes from 127.0.0.1:5354 in 22.9 ms via udp

$ sinkhole query example.com -s 127.0.0.1:5354
...
;; 72 bytes from 127.0.0.1:5354 in 1.2 ms via udp
```

**An AdBlock `@@` exception punches a hole in a blocked domain.**

```
$ sinkhole query cdn.taboola.com -s 127.0.0.1:5354
;; ->>HEADER<<- status: NOERROR, id: 9460, flags: qr rd ra
;; QUESTION: cdn.taboola.com A
;; ANSWER:
cdn.taboola.com.                  86353  IN  CNAME  tls13.taboola.map.fastly.net.
tls13.taboola.map.fastly.net.        13  IN  A      151.101.129.44
...
```

**Large answers are truncated over UDP, and the client retries over TCP.**

```
$ sinkhole query github.com -t TXT -s 127.0.0.1:5354
;; truncated over UDP, retrying over TCP
;; ->>HEADER<<- status: NOERROR, id: 12228, flags: qr rd ra
```

**`sinkhole check` says exactly why.**

```
$ sinkhole check stats.doubleclick.net s.youtube.com x7k2qp9vmz4tlw8rj3n.com
stats.doubleclick.net
  verdict  : BLOCKED (blocklist)
  reason   : matched rule 'doubleclick.net' from list 'sample-ads'
  answer   : A 0.0.0.0 / AAAA :: (NODATA for other types)
  detector : score 0 - nothing suspicious about the name itself
  lists    : 23 block rules, 3 allow rules loaded
s.youtube.com
  verdict  : ALLOWED (allowlist)
  reason   : allowlisted by rule 's.youtube.com' from 'config-allowlist'
  note     : would otherwise match 's.youtube.com' from 'sample-ads'
  answer   : forwarded to 1.1.1.1, 9.9.9.9
  detector : score 0 - nothing suspicious about the name itself
  lists    : 23 block rules, 3 allow rules loaded
x7k2qp9vmz4tlw8rj3n.com
  verdict  : ALLOWED (default)
  reason   : not on any blocklist
  answer   : forwarded to 1.1.1.1, 9.9.9.9
  detector : score 2 - label 'x7k2qp9vmz4tlw8rj3n' has high entropy (4.25 bits/char)
  lists    : 23 block rules, 3 allow rules loaded

$ sinkhole check www.tiktok.com --client 192.168.1.50 --at 22:30
www.tiktok.com
  verdict  : BLOCKED (quiet-hours)
  reason   : quiet hours rule 'kids-bedtime' blocks category 'social' (21:00-07:00) via 'tiktok.com'
  answer   : A 0.0.0.0 / AAAA :: (NODATA for other types)
  detector : score 0 - nothing suspicious about the name itself
  client   : 192.168.1.50; quiet-hours rules: kids-bedtime: block 'social' for 192.168.1.50, 192.168.1.51 21:00-07:00 (mon,tue,wed,thu,sun)
  lists    : 23 block rules, 3 allow rules loaded
```

**The server log shows the detector firing on the random-looking name.**

```
2026-12-17 01:49:53 INFO    sinkhole.server: DNS listening on 127.0.0.1:5354 (udp+tcp)
2026-12-17 01:49:53 INFO    sinkhole.dashboard: dashboard on http://127.0.0.1:8053/
2026-12-17 01:49:58 WARNING sinkhole.resolver: ALERT 127.0.0.1 x7k2qp9vmz4tlw8rj3n.com [entropy] label 'x7k2qp9vmz4tlw8rj3n' has high entropy (4.25 bits/char)
```

**`sinkhole stats` summarises the query log.**

```
$ sinkhole stats
Last 60 min: 7 queries, 2 blocked (28.6%), 0.1 q/min avg, upstream avg 24.1 ms
  by action: blocked=2, cached=1, forwarded=4

Top blocked:
       1  stats.doubleclick.net
       1  www.google-analytics.com
...
Recent alerts:
  2026-12-17 01:49:58  127.0.0.1       x7k2qp9vmz4tlw8rj3n.com  [entropy] label 'x7k2qp9vmz4tlw8rj3n' has high entropy (4.25 bits/char)
```

## How DNS sinkholing works

Before a device connects to `ads.example.com`, it asks a DNS resolver for the address. On most home networks the router hands every device a resolver address via DHCP. If you hand out the sinkhole's address instead, every lookup in the house goes through it, and it can do one of two things:

1. **Lie, politely.** For names on a blocklist it answers `0.0.0.0` (or `NXDOMAIN`). The ad request has nowhere to go, so it fails instantly and the ad slot stays empty. No traffic leaves your network.
2. **Forward.** For everything else it asks a real upstream resolver, caches the answer for its TTL, and passes it back.

This works for every device, including ones you can't install an ad blocker on (TVs, consoles, IoT), and it gives you a log of what every device is looking up.

```mermaid
flowchart LR
    C[Phone / TV / laptop] -- "DNS query :53 (UDP/TCP)" --> S[server.py<br/>thread-pool UDP + TCP]
    S --> P{dnspacket.py<br/>parse + validate}
    P -- malformed --> F[FORMERR / drop]
    P --> POL{policy.py}
    POL -- "1. quiet hours (per client)" --> B[blocked response<br/>0.0.0.0 / :: / NXDOMAIN]
    POL -- "2. allowlist" --> D
    POL -- "3. blocklists" --> B
    POL -- "4. detector auto-block" --> B
    POL -- allowed --> D[detector.py<br/>entropy / TLD / burst]
    D --> CA{cache.py<br/>TTL LRU}
    CA -- hit --> R[answer]
    CA -- miss --> U[upstream.py<br/>failover, random IDs, TCP retry]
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
| `blocklist.py` | Hosts/plain/AdBlock parsing, `DomainSet` suffix matching, list downloads |
| `policy.py` | The decision: quiet hours, then allowlist, then blocklists, then detector blocks |
| `detector.py` | Entropy and heuristics, per-client burst tracking |
| `schedule.py` | Quiet-hours rules (wrap past midnight, per-day, CIDR clients) |
| `cache.py` | TTL-aware LRU of raw responses |
| `upstream.py` | Forwarding, failover, anti-spoofing checks, TCP fallback |
| `resolver.py` | Ties it together: bytes in, bytes out |
| `server.py` | UDP thread pool + TCP listener |
| `querylog.py` | Batched SQLite writer, stats queries, pruning |
| `dashboard.py` | Single-page dashboard + JSON API |

## Raspberry Pi setup

Written for Raspberry Pi OS (Bookworm). Any Debian-ish Linux with Python 3.9+ and systemd should work the same way.

### 1. Give the Pi a fixed IP

Your devices will be told to use this address for DNS, so it must not change. The easiest way is a **DHCP reservation** on your router (look for "Address reservation" or "Static lease", and tie an IP to the Pi's MAC address). For example: `192.168.1.2`.

### 2. Install

```bash
git clone https://github.com/elsyian/sinkhole && cd sinkhole
sudo ./deploy/install.sh
```

The script:

- creates a locked-down `sinkhole` system user
- installs into `/opt/sinkhole/venv`
- writes the config to `/etc/sinkhole/sinkhole.toml`
- puts data in `/var/lib/sinkhole`
- downloads the blocklists
- adds a weekly list refresh to `/etc/cron.weekly`
- installs and starts [`deploy/sinkhole.service`](deploy/sinkhole.service)

The unit runs as the unprivileged user and gets only `CAP_NET_BIND_SERVICE`, so it can bind port 53 without root. It also uses `ProtectSystem=strict` and a few other sandboxing options.

### 3. Check that it answers

From another machine on the LAN:

```bash
nslookup doubleclick.net 192.168.1.2     # should answer 0.0.0.0
nslookup example.com 192.168.1.2         # should answer a real address
```

### 4. Point your network at it

In your router's admin page, find the **DHCP server** settings (sometimes under "LAN") and set **Primary DNS** to the Pi's IP (`192.168.1.2`).

- **Leave secondary DNS empty**, or set it to the Pi again. Devices use the secondary whenever they like, not only when the primary is down, so a public secondary means ads sometimes leak through.
- Devices pick up the new DNS server when their DHCP lease renews. To speed that up, reconnect to Wi-Fi or reboot them.
- Some ISP routers don't let you change DHCP DNS. In that case, disable the router's DHCP and run a DHCP server on the Pi (e.g. `dnsmasq` with `port=0`), or set DNS manually on the devices you care about.

### 5. Freeing port 53

If the install script says something already listens on port 53, it's usually `systemd-resolved` (the default on Ubuntu, and on some Pi images):

```bash
sudo ss -lnup 'sport = :53'                     # who is it?
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/no-stub.conf
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
sudo systemctl enable --now sinkhole
```

If it's `dnsmasq` (some images ship it for other services), set `port=0` in its config to keep its DHCP but drop its DNS.

### 6. Dashboard and day-to-day use

```bash
sudo nano /etc/sinkhole/sinkhole.toml      # [dashboard] bind = "192.168.1.2" to reach it from the LAN
sudo systemctl restart sinkhole
journalctl -u sinkhole -f                  # live log, including ALERT lines
sudo -u sinkhole sinkhole allow some-site-that-broke.com
sudo -u sinkhole sinkhole block annoying-telemetry.example
sinkhole check some.domain.com
sudo -u sinkhole sinkhole stats --minutes 1440
```

`allow`/`block` edits from the CLI are picked up by the running service within a second. If you expose the dashboard on the LAN, set `admin_token` and open `http://192.168.1.2:8053/?token=...`. Anyone on the network can otherwise view it, and without a token anyone can allow or block domains.

## Configuration

Everything lives in one TOML file. See the commented example at [`config/sinkhole.toml`](config/sinkhole.toml). Highlights:

```toml
[dns]
block_mode = "null"              # or "nxdomain"
upstreams = ["1.1.1.1", "9.9.9.9", "[2606:4700:4700::1111]:53"]

[[blocklist]]
name = "stevenblack-unified"
url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"

[categories]
social = ["/etc/sinkhole/blocklists/category-social.txt"]

[[quiet_hours]]
name = "kids-bedtime"
clients = ["192.168.1.48/29"]
category = "social"
start = "21:00"
end = "07:00"
days = ["sun", "mon", "tue", "wed", "thu"]
```

On Python 3.11+ the config is parsed with `tomllib`. On 3.9 and 3.10 a small built-in parser handles the subset the config uses. Unknown keys are an error, because typos in a security tool's config should fail loudly.

## Tests

```bash
python -m unittest discover -s tests -v
```

88 tests, stdlib only, no network access. They cover:

- DNS encode/decode round trips, name compression and pointer loops
- truncated and lying length fields, plus a 3,000-packet mutation fuzz
- all three list formats, subdomain matching and allowlist precedence
- quiet-hours logic with an injected clock
- the entropy and burst detector
- the cache's TTL arithmetic, the TOML fallback parser and the SQLite log

There are also end-to-end tests. They start the real server on `127.0.0.1` on an ephemeral port, with a **fake upstream resolver** on another local socket, and check:

- blocked names get `0.0.0.0` / `NXDOMAIN` and never reach the upstream
- allowed names are forwarded, then served from cache
- failover works, and `SERVFAIL` is returned when every upstream is dead
- UDP truncation and the TCP retry work
- malformed packets are handled
- quiet hours, detector auto-block, and the dashboard API with its CSRF/token checks all work

## Limitations

- **DoH/DoT bypass it.** Browsers and apps using DNS-over-HTTPS (Firefox, Chrome "secure DNS", many apps) or DNS-over-TLS talk to their own resolvers over 443/853, and sinkhole never sees those lookups. Mitigations: disable secure DNS via browser policy, block well-known DoH endpoints by name (Firefox honours the `use-application-dns.net` canary, so you can add it to a blocklist), or block outbound 853 on the router.
- **Hardcoded DNS.** Some devices (Chromecasts and some smart TVs) ignore DHCP and use `8.8.8.8` directly. Only a router firewall rule redirecting port 53 to the Pi catches them.
- **No DNSSEC validation.** Responses are forwarded as-is from the upstream (which may validate). The answers sinkhole forges for blocked names are, by design, unsigned.
- **Ads served from the same domain as the content** (YouTube, Facebook feed ads) cannot be blocked by DNS without breaking the site.
- **The detector is heuristic.** Expect the occasional false positive on CDNs with random-looking hostnames (add them to `ignore_suffixes`). "New domain" counting uses the last two labels instead of the Public Suffix List, so `foo.co.uk` counts as `co.uk`.
- **Memory.** Very large lists (1M+ domains) use a few hundred MB of RAM. That's fine on a Pi 4, but tight on a Pi Zero.
- **Client identity is the source IP.** Quiet hours need stable IPs (use DHCP reservations). IPv6 privacy addresses make per-client rules harder.

## Roadmap

- [ ] DNS-over-HTTPS *upstream* (so lookups leaving the house are encrypted too)
- [ ] Conditional forwarding of `*.lan` / reverse lookups to the router, so the dashboard shows hostnames instead of IPs
- [ ] Per-client "what is this device talking to" page, to make the original itch easier to scratch
- [ ] Optional regex rules
- [ ] Prometheus `/metrics` endpoint
- [ ] Public Suffix List support in the detector

## License

[MIT](LICENSE) © 2026 Benjamin Norris
