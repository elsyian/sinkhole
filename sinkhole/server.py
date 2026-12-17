"""UDP and TCP DNS listeners.

UDP datagrams are handed to a fixed-size thread pool, and the number of
datagrams waiting for a worker is capped too: when the Pi is saturated (a
flood, or every upstream timing out) new packets are dropped instead of
queueing without limit. TCP connections get a thread each, with an idle
timeout and a cap on concurrent connections, and may carry several
length-prefixed queries (RFC 7766).
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import socketserver
import struct
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .resolver import Sinkhole

log = logging.getLogger(__name__)

TCP_IDLE_TIMEOUT = 10.0
MAX_UDP_PACKET = 4096
UDP_BACKLOG_PER_WORKER = 8
MAX_TCP_CONNECTIONS = 64
PORT_ZERO_ATTEMPTS = 20


def _client_ip(address: tuple[Any, ...]) -> str:
    """Normalise ``::ffff:192.0.2.1`` to ``192.0.2.1``."""
    host = str(address[0])
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return str(ip)


def _family(host: str) -> int:
    return socket.AF_INET6 if ":" in host else socket.AF_INET


class _UDPHandler(socketserver.BaseRequestHandler):
    server: _PooledUDPServer

    def handle(self) -> None:
        data, sock = self.request
        response = self.server.sinkhole.handle(data, _client_ip(self.client_address), "udp")
        if response:
            sock.sendto(response, self.client_address)


class _PooledUDPServer(socketserver.UDPServer):
    max_packet_size = MAX_UDP_PACKET

    def __init__(
        self,
        address: tuple[str, int],
        sinkhole: Sinkhole,
        workers: int,
        backlog: int | None = None,
    ):
        self.address_family = _family(address[0])
        self.sinkhole = sinkhole
        self.pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dns-udp")
        # Packets being handled or waiting for a worker.
        self._slots = threading.BoundedSemaphore(backlog or workers * UDP_BACKLOG_PER_WORKER)
        self.dropped = 0
        super().__init__(address, _UDPHandler)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            self.dropped += 1
            return
        try:
            self.pool.submit(self._work, request, client_address)
        except RuntimeError:  # pool already shut down
            self._slots.release()

    def _work(self, request: Any, client_address: Any) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:  # one bad packet must never kill the server
            log.exception("error handling UDP query from %s", client_address)
        finally:
            self._slots.release()

    def server_close(self) -> None:
        super().server_close()
        self.pool.shutdown(wait=False)


class _TCPHandler(socketserver.StreamRequestHandler):
    server: _TCPServer
    timeout = TCP_IDLE_TIMEOUT

    def handle(self) -> None:
        client = _client_ip(self.client_address)
        try:
            while True:
                prefix = self.rfile.read(2)
                if len(prefix) < 2:
                    return
                (length,) = struct.unpack("!H", prefix)
                data = self.rfile.read(length)
                if len(data) < length:
                    return
                response = self.server.sinkhole.handle(data, client, "tcp")
                if response is None:
                    return
                self.wfile.write(struct.pack("!H", len(response)) + response)
                self.wfile.flush()
        except (TimeoutError, ConnectionError):
            return


class _TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    # SO_REUSEADDR means "let others steal this port" on Windows; only use it elsewhere.
    allow_reuse_address = sys.platform != "win32"

    def __init__(
        self,
        address: tuple[str, int],
        sinkhole: Sinkhole,
        max_connections: int = MAX_TCP_CONNECTIONS,
    ):
        self.address_family = _family(address[0])
        self.sinkhole = sinkhole
        self._slots = threading.BoundedSemaphore(max_connections)
        self.rejected = 0
        super().__init__(address, _TCPHandler)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            self.rejected += 1
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class DNSServer:
    """Runs the UDP (and optionally TCP) listeners in background threads."""

    def __init__(
        self,
        sinkhole: Sinkhole,
        bind: str = "0.0.0.0",  # noqa: S104 - LAN resolver; access is enforced by the client ACL
        port: int = 53,
        tcp: bool = True,
        workers: int = 32,
    ) -> None:
        self.sinkhole = sinkhole
        self.bind = bind
        self.port = port
        self.tcp_enabled = tcp
        self.workers = workers
        self._udp: _PooledUDPServer | None = None
        self._tcp: _TCPServer | None = None
        self._threads: list[threading.Thread] = []

    @property
    def address(self) -> tuple[str, int]:
        """The bound UDP address (useful when ``port=0`` picked an ephemeral port)."""
        if self._udp is None:
            raise RuntimeError("server not started")
        host, port = self._udp.server_address[:2]
        return str(host), int(port)

    def _bind_ephemeral_pair(self) -> int:
        """Bind UDP and TCP to the same OS-chosen port (``port=0``, used by tests).

        A port that is free for one protocol is not always usable for the
        other (Windows reserves different ranges per protocol), so alternate
        which protocol picks the number and retry.
        """
        for attempt in range(PORT_ZERO_ATTEMPTS):
            udp: _PooledUDPServer | None = None
            tcp: _TCPServer | None = None
            try:
                if attempt % 2 == 0:
                    udp = _PooledUDPServer((self.bind, 0), self.sinkhole, self.workers)
                    tcp = _TCPServer((self.bind, int(udp.server_address[1])), self.sinkhole)
                else:
                    tcp = _TCPServer((self.bind, 0), self.sinkhole)
                    udp = _PooledUDPServer(
                        (self.bind, int(tcp.server_address[1])), self.sinkhole, self.workers
                    )
            except OSError:
                for srv in (udp, tcp):
                    if srv is not None:
                        srv.server_close()
                continue
            self._udp, self._tcp = udp, tcp
            return int(udp.server_address[1])
        raise OSError("could not find an ephemeral port free for both UDP and TCP")

    def start(self) -> None:
        if self.port == 0 and self.tcp_enabled:
            port = self._bind_ephemeral_pair()
        else:
            self._udp = _PooledUDPServer((self.bind, self.port), self.sinkhole, self.workers)
            port = int(self._udp.server_address[1])
            if self.tcp_enabled:
                try:
                    self._tcp = _TCPServer((self.bind, port), self.sinkhole)
                except OSError:
                    self._udp.server_close()
                    raise
        for srv, name in ((self._udp, "dns-udp"), (self._tcp, "dns-tcp")):
            if srv is not None:
                t = threading.Thread(
                    target=srv.serve_forever, kwargs={"poll_interval": 0.2}, name=name, daemon=True
                )
                t.start()
                self._threads.append(t)
        log.info("DNS listening on %s:%d (udp%s)", self.bind, port, "+tcp" if self._tcp else "")

    def stop(self) -> None:
        for srv in (self._udp, self._tcp):
            if srv is not None:
                srv.shutdown()
                srv.server_close()
        for t in self._threads:
            t.join(timeout=5)
        self._threads.clear()
