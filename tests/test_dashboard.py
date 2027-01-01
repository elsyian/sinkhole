"""Dashboard over real HTTP on 127.0.0.1: API, CSRF, DNS-rebinding and token checks."""

import http.client
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from sinkhole.dashboard import DashboardServer, same_origin, split_host
from sinkhole.dnspacket import build_query
from sinkhole.querylog import QueryLog
from sinkhole.resolver import Sinkhole

from helpers import make_config

TOKEN = "test-token-0123456789abcdef"  # noqa: S105 - dummy token for local tests
JSON_POST = {"Content-Type": "application/json", "X-Sinkhole": "1"}


class DashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.qlog = QueryLog(":memory:")
        self.hole = Sinkhole(make_config(Path(self.tmp.name)), self.qlog)
        self.servers: list[DashboardServer] = []

    def tearDown(self) -> None:
        for server in self.servers:
            server.stop()
        self.qlog.close()
        self.tmp.cleanup()

    def serve(self, token: str = "", allowed_hosts: tuple[str, ...] = ()) -> int:
        server = DashboardServer(("127.0.0.1", 0), self.hole, self.qlog, token, allowed_hosts)
        server.start()
        self.servers.append(server)
        return int(server.server_address[1])

    def request(
        self,
        port: int,
        method: str,
        path: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, Any, http.client.HTTPResponse]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
            conn.request(method, path, body=data, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read()
        finally:
            conn.close()
        try:
            payload: Any = json.loads(raw)
        except ValueError:
            payload = raw.decode("utf-8", "replace")
        return resp.status, payload, resp

    def test_page_and_read_api(self) -> None:
        self.hole.handle(build_query("ad.doubleclick.net"), "127.0.0.1")
        self.hole.handle(build_query("use-application-dns.net"), "127.0.0.1")
        self.qlog.flush()
        port = self.serve()
        status, page, resp = self.request(port, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("<title>sinkhole</title>", page)
        csp = resp.getheader("Content-Security-Policy") or ""
        self.assertIn("script-src 'nonce-", csp)
        nonce = csp.split("'nonce-", 1)[1].split("'", 1)[0]
        self.assertIn(f'<script nonce="{nonce}">', page)
        self.assertNotIn("onclick=", page)
        self.assertEqual(resp.getheader("X-Frame-Options"), "DENY")

        status, summary, _ = self.request(port, "GET", "/api/summary?minutes=5")
        self.assertEqual((status, summary["total"], summary["blocked"]), (200, 2, 2))
        self.assertEqual(
            self.request(port, "GET", "/api/queries?limit=1")[1][0]["action"], "blocked"
        )
        self.assertEqual(self.request(port, "GET", "/api/alerts")[0], 200)
        self.assertIn("abuse", self.request(port, "GET", "/api/status")[1])
        check = self.request(port, "GET", "/api/check?domain=ad.doubleclick.net")[1]
        self.assertTrue(check["blocked"])
        self.assertEqual(self.request(port, "GET", "/api/check")[0], 400)
        self.assertEqual(self.request(port, "GET", "/nope")[0], 404)

    def test_token_protects_every_api_call(self) -> None:
        port = self.serve(TOKEN)
        self.assertEqual(self.request(port, "GET", "/")[0], 200)  # page holds no data
        self.assertEqual(self.request(port, "GET", "/api/summary")[0], 401)
        self.assertEqual(
            self.request(port, "GET", "/api/status", headers={"X-Sinkhole-Token": "wrong"})[0], 401
        )
        auth = {"X-Sinkhole-Token": TOKEN}
        self.assertEqual(self.request(port, "GET", "/api/status", headers=auth)[0], 200)
        body = {"domain": "example.org"}
        self.assertEqual(self.request(port, "POST", "/api/block", body, JSON_POST)[0], 401)
        status, reply, _ = self.request(port, "POST", "/api/block", body, {**JSON_POST, **auth})
        self.assertEqual((status, reply["changed"]), (200, True))
        self.assertTrue(self.hole.explain("www.example.org")["blocked"])
        status, reply, _ = self.request(
            port,
            "POST",
            "/api/block",
            {"domain": "example.org", "remove": True},
            {**JSON_POST, **auth},
        )
        self.assertEqual((status, reply["removed"]), (200, True))
        self.assertFalse(self.hole.explain("www.example.org")["blocked"])

    def test_metrics(self) -> None:
        self.hole.handle(build_query("ad.doubleclick.net"), "127.0.0.1")
        self.hole.handle(build_query("ad.doubleclick.net"), "203.0.113.9")  # not an allowed client
        port = self.serve()
        status, text, resp = self.request(port, "GET", "/metrics")
        self.assertEqual(status, 200)
        self.assertIn("version=0.0.4", resp.getheader("Content-Type") or "")
        self.assertIn('sinkhole_queries_total{action="blocked"} 1\n', text)
        self.assertIn('sinkhole_queries_total{action="forwarded"} 0\n', text)
        self.assertIn("sinkhole_refused_clients_total 1\n", text)
        # Names and addresses would leak browsing history into the monitoring system.
        self.assertNotIn("doubleclick", text)
        self.assertNotIn("127.0.0.1", text)
        self.assertEqual(
            self.request(port, "GET", "/metrics", headers={"Host": "evil.example"})[0], 421
        )

    def test_metrics_token(self) -> None:
        port = self.serve(TOKEN)
        for headers, expected in (
            ({}, 401),
            ({"Authorization": "Bearer wrong"}, 401),
            ({"Authorization": f"Basic {TOKEN}"}, 401),
            ({"Authorization": f"Bearer {TOKEN}"}, 200),
            ({"X-Sinkhole-Token": TOKEN}, 200),
        ):
            with self.subTest(headers=headers):
                self.assertEqual(
                    self.request(port, "GET", "/metrics", headers=headers)[0], expected
                )
        bearer = {"Authorization": f"Bearer {TOKEN}"}
        self.assertEqual(self.request(port, "GET", "/api/status", headers=bearer)[0], 401)

    def test_csrf_defences(self) -> None:
        port = self.serve()
        body = {"domain": "example.org"}
        # A plain HTML form can only send simple content types and no custom headers.
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        self.assertEqual(
            self.request(port, "POST", "/api/allow", b"domain=example.org", form)[0], 403
        )
        self.assertEqual(
            self.request(port, "POST", "/api/allow", body, {"Content-Type": "application/json"})[0],
            403,
        )
        self.assertEqual(
            self.request(
                port, "POST", "/api/allow", body, {**JSON_POST, "Content-Type": "text/plain"}
            )[0],
            403,
        )
        evil = {**JSON_POST, "Origin": "http://evil.example"}
        self.assertEqual(self.request(port, "POST", "/api/allow", body, evil)[0], 403)
        same = {**JSON_POST, "Origin": f"http://127.0.0.1:{port}"}
        self.assertEqual(self.request(port, "POST", "/api/allow", body, same)[0], 200)
        self.assertEqual(self.request(port, "POST", "/api/allow", b"not json", JSON_POST)[0], 400)
        self.assertEqual(self.request(port, "POST", "/api/allow", [1, 2], JSON_POST)[0], 400)
        self.assertEqual(
            self.request(port, "POST", "/api/allow", {"domain": "not a domain"}, JSON_POST)[0], 400
        )
        self.assertEqual(self.request(port, "POST", "/api/other", body, JSON_POST)[0], 404)
        self.assertEqual(self.request(port, "POST", "/api/allow", b"x" * 5000, JSON_POST)[0], 400)

    def test_dns_rebinding_host_check(self) -> None:
        port = self.serve(allowed_hosts=("pi.lan",))
        for host, expected in (
            ("evil.example", 421),
            ("attacker.example:8053", 421),
            ("", 421),
            ("localhost:8053", 200),
            ("PI.LAN:8053", 200),
            ("[::1]:8053", 200),
            ("192.168.1.2:8053", 200),
        ):
            self.assertEqual(
                self.request(port, "GET", "/api/status", headers={"Host": host})[0], expected, host
            )

    def test_helpers(self) -> None:
        self.assertEqual(split_host("[::1]:8053"), "::1")
        self.assertEqual(split_host("[::1"), "")
        self.assertEqual(split_host("Pi.Lan.:80"), "pi.lan")
        self.assertEqual(split_host("::1"), "::1")
        self.assertTrue(same_origin("http://127.0.0.1:8053", "127.0.0.1:8053"))
        self.assertFalse(same_origin("http://127.0.0.1:8054", "127.0.0.1:8053"))
        self.assertFalse(same_origin("null", "127.0.0.1:8053"))


class CliDashboardWarningTests(unittest.TestCase):
    def test_short_token_rejected(self) -> None:
        from sinkhole.config import ConfigError, parse_config

        with self.assertRaises(ConfigError):
            parse_config({"dashboard": {"admin_token": "short"}}, Path("."))
        self.assertEqual(
            parse_config({"dashboard": {"admin_token": TOKEN}}, Path(".")).dashboard.admin_token,
            TOKEN,
        )


if __name__ == "__main__":
    unittest.main()
