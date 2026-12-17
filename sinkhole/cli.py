"""Command-line interface: ``sinkhole run | update | check | stats | allow | block | query``."""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import logging
import secrets
import signal
import socket
import struct
import sys
import threading
import time
from datetime import datetime

from . import __version__
from .blocklist import ALLOW, BLOCK, BlocklistManager, update_lists
from .config import Config, ConfigError, find_config, load_config
from .dnspacket import (
    CLASS_IN,
    RCODE_NAMES,
    DNSParseError,
    build_query,
    parse_message,
    qtype_code,
    qtype_name,
    rdata_to_text,
)
from .policy import ANY_CLIENT
from .querylog import QueryLog
from .resolver import Sinkhole
from .upstream import Upstream, UpstreamError, recv_exact, same_endpoint, validate_response

log = logging.getLogger("sinkhole")


def _load(args: argparse.Namespace) -> Config:
    return load_config(find_config(args.config))


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


# ---------------------------------------------------------------------- run


def cmd_run(args: argparse.Namespace) -> int:
    from .dashboard import DashboardServer
    from .server import DNSServer

    cfg = _load(args)
    _setup_logging(args.verbose)
    bind = args.bind or cfg.dns.bind
    port = cfg.dns.port if args.port is None else args.port

    qlog = QueryLog(cfg.database_path)
    qlog.start()
    sinkhole = Sinkhole(cfg, qlog)
    dns = DNSServer(sinkhole, bind, port, tcp=cfg.dns.tcp, workers=cfg.dns.workers)
    try:
        dns.start()
    except PermissionError:
        log.error(
            "permission denied binding %s:%d. Ports below 1024 need root or "
            "CAP_NET_BIND_SERVICE (the systemd unit grants it).",
            bind,
            port,
        )
        qlog.close()
        return 1
    except OSError as exc:
        hint = (
            " Is systemd-resolved or another DNS server using port 53? See README 'Freeing port 53'."
            if port == 53
            else " Is something else listening on that port?"
        )
        log.error("cannot bind %s:%d: %s.%s", bind, port, exc, hint)
        qlog.close()
        return 1

    dashboard: DashboardServer | None = None
    if cfg.dashboard.enabled:
        try:
            dashboard = DashboardServer(
                (cfg.dashboard.bind, cfg.dashboard.port),
                sinkhole,
                qlog,
                cfg.dashboard.admin_token,
                cfg.dashboard.allowed_hosts,
            )
            dashboard.start()
            if not cfg.dashboard.admin_token and not _is_loopback(cfg.dashboard.bind):
                log.warning(
                    "dashboard is reachable from the network without an admin_token: "
                    "anyone on the LAN can read the query log and change lists"
                )
        except OSError as exc:
            log.error(
                "dashboard disabled: cannot bind %s:%d: %s",
                cfg.dashboard.bind,
                cfg.dashboard.port,
                exc,
            )

    stop = threading.Event()

    def _stop(signum: int, _frame: object) -> None:
        log.info("received signal %d, shutting down", signum)
        stop.set()

    previous = {sig: signal.signal(sig, _stop) for sig in (signal.SIGINT, signal.SIGTERM)}

    started = time.monotonic()
    last_prune = 0.0
    try:
        while not stop.wait(1.0):
            sinkhole.reload_if_changed()
            if time.monotonic() - last_prune > 3600:
                removed = qlog.prune(cfg.log.retention_days)
                if removed:
                    log.info("pruned %d old log rows", removed)
                last_prune = time.monotonic()
            if args.exit_after and time.monotonic() - started >= args.exit_after:
                break
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        dns.stop()
        if dashboard is not None:
            dashboard.stop()
        qlog.close()
    log.info("stopped")
    return 0


# ------------------------------------------------------------------- update


def cmd_update(args: argparse.Namespace) -> int:
    cfg = _load(args)
    remote = [(s.name, s.url) for s in cfg.blocklists if s.url]
    if not remote:
        print("No [[blocklist]] entries with a url; nothing to download.")
    else:
        print(f"Downloading {len(remote)} list(s) into {cfg.lists_dir} ...")
        failures = 0
        for res in update_lists(remote, cfg.lists_dir):
            if res.ok:
                print(f"  ok    {res.name:<24} {res.entries:>8} rules")
            else:
                failures += 1
                print(f"  FAIL  {res.name:<24} {res.message}")
        if failures:
            print(f"{failures} list(s) failed; previous copies (if any) were kept.")
    manager = BlocklistManager()
    for source in cfg.blocklists:
        path = source.local_path(cfg.lists_dir)
        if path.exists():
            manager.load_file(path, source.name)
    print(
        f"Merged: {len(manager.blocked)} unique block rules "
        f"({manager.blocked.redundant_count()} already covered by a parent domain), "
        f"{sum(s.duplicates for s in manager.load_stats)} duplicates dropped."
    )
    print("A running sinkhole picks up the new lists automatically within a few seconds.")
    return 0


# -------------------------------------------------------------------- check


def _parse_at(value: str) -> datetime:
    """``--at``: ``HH:MM`` (today) or an ISO datetime."""
    value = value.strip()
    try:
        if len(value) <= 5:
            hh, mm = value.split(":")
            return datetime.now().replace(hour=int(hh), minute=int(mm), second=0, microsecond=0)
        return datetime.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"expected HH:MM or an ISO datetime, got {value!r}"
        ) from None


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        number = 0
    if number < 1:
        raise argparse.ArgumentTypeError(f"expected a positive integer, got {value!r}")
    return number


def cmd_check(args: argparse.Namespace) -> int:
    cfg = _load(args)
    sinkhole = Sinkhole(cfg, querylog=None)
    now: datetime | None = args.at
    for domain in args.domain:
        info = sinkhole.explain(domain, args.client, now)
        if args.json:
            print(json.dumps(info, indent=2))
            continue
        verdict = "BLOCKED" if info["blocked"] else "ALLOWED"
        print(f"{info['domain']}")
        print(f"  verdict  : {verdict} ({info['stage']})")
        print(f"  reason   : {info['reason']}")
        if info["shadowed_block"]:
            print(f"  note     : {info['shadowed_block']}")
        print(f"  answer   : {info['answer']}")
        if info["detector_reasons"]:
            print(
                f"  detector : score {info['detector_score']} - "
                + "; ".join(info["detector_reasons"])
            )
        else:
            print("  detector : score 0 - nothing suspicious about the name itself")
        if args.client != ANY_CLIENT:
            rules = info["quiet_hours"] or ["none"]
            print(f"  client   : {args.client}; quiet-hours rules: " + " | ".join(rules))
        print(
            f"  lists    : {info['rules_loaded']['block']} block rules, {info['rules_loaded']['allow']} allow rules loaded"
        )
    if sinkhole.missing_lists:
        print(
            f"(missing lists not loaded: {', '.join(sinkhole.missing_lists)} - run `sinkhole update`)"
        )
    return 0


# -------------------------------------------------------------------- stats


def cmd_stats(args: argparse.Namespace) -> int:
    cfg = _load(args)
    if not cfg.database_path.exists():
        print(f"No query log yet at {cfg.database_path}. Start the server with `sinkhole run`.")
        return 1
    qlog = QueryLog(cfg.database_path)
    try:
        s = qlog.summary(args.minutes, top=args.top)
    finally:
        qlog.close()
    if args.json:
        s.pop("series", None)
        print(json.dumps(s, indent=2))
        return 0
    print(
        f"Last {args.minutes} min: {s['total']} queries, {s['blocked']} blocked ({s['blocked_pct']}%), "
        f"{s['qpm_avg']} q/min avg, upstream avg {s['avg_upstream_ms']} ms"
    )
    print("  by action: " + ", ".join(f"{k}={v}" for k, v in sorted(s["by_action"].items())))
    sections = (
        ("Top blocked", s["top_blocked"], "qname"),
        ("Top allowed", s["top_domains"], "qname"),
        ("Top clients", s["top_clients"], "client"),
    )
    for title, rows, key in sections:
        print(f"\n{title}:")
        if not rows:
            print("  (none)")
        for row in rows:
            print(f"  {row['n']:>6}  {row[key]}")
    print("\nRecent alerts:")
    if not s["alerts"]:
        print("  (none)")
    for a in s["alerts"]:
        when = datetime.fromtimestamp(a["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        print(f"  {when}  {a['client']:<15} {a['qname']}  [{a['kind']}] {a['detail']}")
    return 0


# --------------------------------------------------------------- allow/block


def cmd_list_edit(args: argparse.Namespace) -> int:
    cfg = _load(args)
    kind = ALLOW if args.command == "allow" else BLOCK
    path = cfg.user_allow_path if kind == ALLOW else cfg.user_block_path
    from .blocklist import add_to_domain_file, normalize_domain, remove_from_domain_file

    status = 0
    for raw in args.domain:
        domain = normalize_domain(raw)
        if not domain:
            print(f"error: not a valid domain: {raw!r}", file=sys.stderr)
            status = 2
            continue
        if args.remove:
            changed = remove_from_domain_file(path, domain)
            print(f"{domain}: {'removed from' if changed else 'was not in'} {path}")
        else:
            changed = add_to_domain_file(path, domain)
            print(f"{domain}: {'added to' if changed else 'already in'} {path}")
    print("A running sinkhole reloads user lists automatically.")
    return status


# -------------------------------------------------------------------- query


def _udp_exchange(
    server: Upstream, packet: bytes, txid: int, question: tuple[str, int, int], timeout: float
) -> bytes:
    """Send ``packet`` and wait for the matching reply, ignoring strays and spoofs."""
    deadline = time.monotonic() + timeout
    with socket.socket(server.family, socket.SOCK_DGRAM) as sock:
        sock.connect((server.host, server.port))
        sock.send(packet)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out")
            sock.settimeout(remaining)
            data, peer = sock.recvfrom(65535)
            if same_endpoint(peer, server) and validate_response(data, txid, question) is None:
                return data


def cmd_query(args: argparse.Namespace) -> int:
    """A tiny ``dig`` for testing the sinkhole from machines without one."""
    try:
        server = Upstream.parse(args.server)
        qtype = qtype_code(args.type)
        build_query(args.name, qtype)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    question = (args.name.lower().rstrip("."), qtype, CLASS_IN)
    use_tcp = args.tcp
    while True:
        txid = secrets.randbits(16)
        packet = build_query(args.name, qtype, txid, edns_payload=None if use_tcp else 1232)
        started = time.perf_counter()
        try:
            if use_tcp:
                with socket.create_connection(
                    (server.host, server.port), timeout=args.timeout
                ) as sock:
                    sock.sendall(struct.pack("!H", len(packet)) + packet)
                    (length,) = struct.unpack("!H", recv_exact(sock, 2))
                    data = recv_exact(sock, length)
            else:
                data = _udp_exchange(server, packet, txid, question, args.timeout)
        except (OSError, UpstreamError) as exc:
            print(f";; query to {server} failed: {exc}", file=sys.stderr)
            return 1
        elapsed = (time.perf_counter() - started) * 1000
        try:
            msg = parse_message(data)
        except DNSParseError as exc:
            print(f";; malformed response: {exc}", file=sys.stderr)
            return 1
        if msg.header.tc and not use_tcp:
            print(";; truncated over UDP, retrying over TCP")
            use_tcp = True
            continue
        break
    flags = [
        n
        for n, bit in (
            ("qr", 0x8000),
            ("aa", 0x0400),
            ("tc", 0x0200),
            ("rd", 0x0100),
            ("ra", 0x0080),
        )
        if msg.header.flags & bit
    ]
    print(
        f";; ->>HEADER<<- status: {RCODE_NAMES.get(msg.header.rcode, msg.header.rcode)}, id: {msg.header.id}, flags: {' '.join(flags)}"
    )
    print(f";; QUESTION: {args.name} {qtype_name(qtype)}")
    sections = (("ANSWER", msg.answers), ("AUTHORITY", msg.authorities))
    for title, records in sections:
        if records:
            print(f";; {title}:")
            for rr in records:
                print(
                    f"{rr.name + '.':<32} {rr.ttl:>6}  IN  {qtype_name(rr.rtype):<6} {rdata_to_text(rr, data)}"
                )
    print(
        f";; {len(data)} bytes from {server} in {elapsed:.1f} ms via {'tcp' if use_tcp else 'udp'}"
    )
    return 0


# ------------------------------------------------------------------- parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sinkhole",
        description="Home-network DNS sinkhole for ads, trackers and suspicious lookups.",
    )
    parser.add_argument("--version", action="version", version=f"sinkhole {__version__}")
    parser.add_argument(
        "-c",
        "--config",
        help="config file (default: $SINKHOLE_CONFIG, /etc/sinkhole/sinkhole.toml, ./config/sinkhole.toml)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("run", help="run the DNS server and dashboard")
    p.add_argument("--bind", help="override [dns] bind")
    p.add_argument(
        "--port",
        type=int,
        help="override [dns] port (e.g. 5354 to test without root; avoid 5353, that's mDNS)",
    )
    p.add_argument(
        "--exit-after",
        type=float,
        default=0,
        metavar="SECONDS",
        help="stop after N seconds (smoke tests)",
    )
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("update", help="download the configured blocklists")
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("check", help="explain whether a domain is blocked and why")
    p.add_argument("domain", nargs="+")
    p.add_argument(
        "--client", default=ANY_CLIENT, help="evaluate as this client IP (for quiet-hours rules)"
    )
    p.add_argument(
        "--at", type=_parse_at, help="evaluate at this time: HH:MM today or ISO datetime"
    )
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("stats", help="summarise the query log")
    p.add_argument("--minutes", type=_positive_int, default=60)
    p.add_argument("--top", type=_positive_int, default=10)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_stats)

    for name, verb in (("allow", "allowlist"), ("block", "blocklist")):
        p = sub.add_parser(name, help=f"add a domain (and its subdomains) to your {verb}")
        p.add_argument("domain", nargs="+")
        p.add_argument("--remove", action="store_true", help=f"remove from your {verb} instead")
        p.set_defaults(func=cmd_list_edit)

    p = sub.add_parser("query", help="send a DNS query (a tiny dig) to test a server")
    p.add_argument("name")
    p.add_argument("-t", "--type", default="A")
    p.add_argument("-s", "--server", default="127.0.0.1:53")
    p.add_argument("--tcp", action="store_true")
    p.add_argument("--timeout", type=float, default=3.0)
    p.set_defaults(func=cmd_query)
    return parser


def main(argv: list[str] | None = None) -> int:
    # Never crash on a console that cannot print a character (e.g. Windows cp1252).
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with contextlib.suppress(ValueError, OSError):
                reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
