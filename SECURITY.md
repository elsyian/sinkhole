# Security policy

sinkhole sits in the path of every DNS lookup on the network it serves, so
security reports are very welcome and are treated as a priority.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.5.x   | Yes       |
| < 0.5   | No (please upgrade: 0.5.0 added the client ACL, rate limiting and dashboard hardening) |

Fixes are released as a new patch version and noted in [CHANGELOG.md](CHANGELOG.md).

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Use GitHub's private vulnerability reporting instead:
<https://github.com/elsyian/sinkhole/security/advisories/new>

Include, where you can:

- the sinkhole version (`sinkhole --version`) and how it is installed
  (Raspberry Pi installer, Docker, pip);
- the relevant part of your configuration (remove `admin_token` and anything private);
- steps or a packet capture / script that reproduces the issue;
- what an attacker gains, and from where (same LAN, off-path on the internet, a web page in a browser).

## What to expect

This is a personal open-source project maintained in spare time, so these are
targets rather than guarantees:

- acknowledgement within **5 days**;
- an initial assessment (confirmed / not reproducible / out of scope) within **14 days**;
- for confirmed issues, a fix or mitigation as soon as practical, coordinated
  disclosure through a GitHub security advisory, and credit if you want it.

## Scope

In scope:

- the DNS server: packet parsing, response handling, cache poisoning,
  amplification or reflection, denial of service with small inputs;
- the upstream forwarder's anti-spoofing checks;
- the web dashboard and JSON API: CSRF, DNS rebinding, authentication bypass, XSS;
- the installer, systemd unit, Dockerfile and compose example as shipped.

Out of scope:

- clients bypassing the sinkhole with DNS-over-HTTPS/TLS or hard-coded
  resolvers (a documented limitation; see the README and
  [docs/WRITEUP.md](docs/WRITEUP.md));
- domains missing from, or wrongly present in, third-party blocklists (report
  those to the list maintainer);
- problems that need an attacker who already controls the host, the config
  file or the configured upstream resolver;
- exposing the dashboard or DNS port to the internet against the documented
  defaults.

## Safe use

sinkhole is meant for networks you own or administer. It is a filtering
resolver for a home or lab network, not a hardened public DNS service: keep
port 53 and the dashboard off the internet, keep `allowed_clients` limited to
your own networks, and set `admin_token` before exposing the dashboard on the
LAN. Its suspicious-domain detector is a heuristic aid, not a malware
detection product.
