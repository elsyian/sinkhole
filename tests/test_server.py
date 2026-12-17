"""Server back-pressure: bounded UDP backlog and a cap on concurrent TCP connections."""

import socket
import struct
import threading
import time
import unittest
from typing import Any, cast

from sinkhole.dnspacket import build_query
from sinkhole.resolver import Sinkhole
from sinkhole.server import _client_ip, _PooledUDPServer, _TCPServer


class StubSinkhole:
    """Echoes the query back; optionally blocks until released."""

    def __init__(self, block: bool = False) -> None:
        self.release = threading.Event()
        if not block:
            self.release.set()
        self.calls = 0

    def handle(self, data: bytes, client: str, transport: str = "udp") -> bytes | None:
        self.calls += 1
        self.release.wait(5)
        return data


class UDPBacklogTests(unittest.TestCase):
    def test_excess_packets_are_dropped_not_queued(self) -> None:
        stub = StubSinkhole(block=True)
        server = _PooledUDPServer(("127.0.0.1", 0), cast(Sinkhole, stub), workers=1, backlog=2)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink:
                sink.bind(("127.0.0.1", 0))
                for _ in range(5):
                    server.process_request((b"query", server.socket), sink.getsockname())
                self.assertEqual(server.dropped, 3)
                stub.release.set()
                deadline = time.monotonic() + 5
                while stub.calls < 2 and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(stub.calls, 2)
        finally:
            stub.release.set()
            server.server_close()


class TCPLimitTests(unittest.TestCase):
    def ask(self, port: int) -> bytes:
        packet = build_query("example.org")
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            try:
                sock.sendall(struct.pack("!H", len(packet)) + packet)
                return sock.recv(4096)
            except (ConnectionResetError, BrokenPipeError):
                return b""  # a refused connection may surface as a reset

    def test_connection_cap(self) -> None:
        server = _TCPServer(("127.0.0.1", 0), cast(Sinkhole, StubSinkhole()), max_connections=1)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        port = server.server_address[1]
        try:
            idle = socket.create_connection(("127.0.0.1", port), timeout=3)
            time.sleep(0.2)  # let the server accept it and take the only slot
            self.assertEqual(self.ask(port), b"")  # second connection is closed straight away
            self.assertEqual(server.rejected, 1)
            idle.close()
            deadline = time.monotonic() + 5
            reply = b""
            while not reply and time.monotonic() < deadline:
                time.sleep(0.05)
                reply = self.ask(port)
            self.assertGreater(len(reply), 2)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)


class ClientIPTests(unittest.TestCase):
    def test_normalisation(self) -> None:
        addr: tuple[Any, ...] = ("::ffff:192.0.2.1", 53, 0, 0)
        self.assertEqual(_client_ip(addr), "192.0.2.1")
        self.assertEqual(_client_ip(("2001:db8::1", 53)), "2001:db8::1")
        self.assertEqual(_client_ip(("weird", 53)), "weird")


if __name__ == "__main__":
    unittest.main()
