import contextlib
import io
import shutil
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sinkhole.blocklist import UpdateResult
from sinkhole.cli import main
from sinkhole.querylog import QueryLog, QueryRecord

from helpers import ROOT, FakeUpstream


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        # Copy the example config + sample lists so data_dir lands in a temp dir.
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        shutil.copytree(ROOT / "blocklists", root / "blocklists")
        (root / "config").mkdir()
        shutil.copy(ROOT / "config" / "sinkhole.toml", root / "config" / "sinkhole.toml")
        self.config = str(root / "config" / "sinkhole.toml")
        self.data = root / "data"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_cli(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(["--config", self.config, *argv])
        return code, out.getvalue()

    def test_check_explains(self) -> None:
        code, out = self.run_cli("check", "stats.doubleclick.net", "example.org")
        self.assertEqual(code, 0)
        self.assertIn("verdict  : BLOCKED (blocklist)", out)
        self.assertIn("matched rule 'doubleclick.net' from list 'sample-ads'", out)
        self.assertIn("verdict  : ALLOWED (default)", out)
        self.assertIn("stevenblack-unified", out)  # not downloaded in tests

    def test_check_quiet_hours(self) -> None:
        code, out = self.run_cli(
            "check", "www.tiktok.com", "--client", "192.168.1.50", "--at", "2026-12-14T22:30"
        )
        self.assertIn("BLOCKED (quiet-hours)", out)
        code, out = self.run_cli(
            "check", "www.tiktok.com", "--client", "192.168.1.50", "--at", "2026-12-14T12:00"
        )
        self.assertIn("ALLOWED", out)

    def test_allow_block_roundtrip(self) -> None:
        self.assertEqual(self.run_cli("block", "Example.ORG")[0], 0)
        self.assertIn("BLOCKED (blocklist)", self.run_cli("check", "www.example.org")[1])
        self.assertIn("already in", self.run_cli("block", "example.org")[1])
        self.run_cli("block", "--remove", "example.org")
        self.assertIn("ALLOWED", self.run_cli("check", "www.example.org")[1])
        self.run_cli("allow", "ads.yahoo.com")
        self.assertIn("allowlisted", self.run_cli("check", "ads.yahoo.com")[1])
        self.assertEqual(self.run_cli("block", "not a domain")[0], 2)

    def test_stats(self) -> None:
        self.assertEqual(self.run_cli("stats")[0], 1)  # no DB yet
        log = QueryLog(self.data / "queries.db")
        import time

        log.log_query(QueryRecord(time.time(), "10.0.0.2", "ads.example.com", "A", "blocked"))
        log.close()
        code, out = self.run_cli("stats")
        self.assertEqual(code, 0)
        self.assertIn("1 queries, 1 blocked (100.0%)", out)

    def test_query_command(self) -> None:
        with FakeUpstream() as up:
            code, out = self.run_cli("query", "www.example.org", "--server", up.spec)
            self.assertEqual(code, 0)
            self.assertIn("status: NOERROR", out)
            self.assertIn("93.184.216.34", out)
            code, out = self.run_cli("query", "big.test", "--server", up.spec, "--tcp")
            self.assertIn("via tcp", out)

    def test_bad_arguments_exit_cleanly(self) -> None:
        for argv in (
            ("check", "x.com", "--at", "25:99"),
            ("check", "x.com", "--at", "tomorrow"),
            ("stats", "--minutes", "0"),
            ("stats", "--top", "-3"),
        ):
            with self.assertRaises(SystemExit) as ctx, contextlib.redirect_stderr(io.StringIO()):
                self.run_cli(*argv)
            self.assertEqual(ctx.exception.code, 2, argv)
        self.assertEqual(self.run_cli("query", "x.com", "--server", "dns.google")[0], 2)
        self.assertEqual(self.run_cli("query", "x.com", "--type", "BOGUS")[0], 2)

    def test_query_ignores_forged_replies(self) -> None:
        with FakeUpstream(spoof=True) as up:
            code, out = self.run_cli("query", "www.example.org", "--server", up.spec)
        self.assertEqual(code, 0)
        self.assertIn("93.184.216.34", out)
        self.assertNotIn("203.0.113.66", out)

    def test_query_timeout(self) -> None:
        with FakeUpstream(silent=True, tcp=False) as up:
            code, _ = self.run_cli("query", "x.example", "--server", up.spec, "--timeout", "0.2")
        self.assertEqual(code, 1)

    def test_run_smoke(self) -> None:
        cfg = Path(self.config)
        cfg.write_text(
            cfg.read_text(encoding="utf-8").replace("port = 8053", "port = 0"), encoding="utf-8"
        )
        with self.assertLogs("sinkhole", "INFO") as logs:
            code = self.run_cli("run", "--bind", "127.0.0.1", "--port", "0", "--exit-after", "1.5")[
                0
            ]
        self.assertEqual(code, 0)
        text = "\n".join(logs.output)
        self.assertIn("DNS listening on 127.0.0.1", text)
        self.assertIn("dashboard on http://127.0.0.1:", text)
        self.assertIn("stopped", text)
        self.assertTrue((self.data / "queries.db").exists())

    def test_run_reports_bind_failure(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
            busy.bind(("127.0.0.1", 0))
            port = busy.getsockname()[1]
            with self.assertLogs("sinkhole", "ERROR"):
                code = self.run_cli(
                    "run", "--bind", "127.0.0.1", "--port", str(port), "--exit-after", "1"
                )[0]
        self.assertEqual(code, 1)

    def test_update_uses_update_lists(self) -> None:
        fake = [
            UpdateResult("stevenblack-unified", True, 3, "url"),
            UpdateResult("other", False, 0, "boom"),
        ]
        with mock.patch("sinkhole.cli.update_lists", return_value=fake) as upd:
            code, out = self.run_cli("update")
        self.assertEqual(code, 0)
        upd.assert_called_once()
        self.assertIn("ok    stevenblack-unified", out)
        self.assertIn("1 list(s) failed", out)
        self.assertIn("unique block rules", out)

    def test_bad_config(self) -> None:
        bad = Path(self.tmp.name) / "bad.toml"
        bad.write_text("[dns]\nblock_mode = 'maybe'\n", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["--config", str(bad), "check", "x.com"]), 2)
        self.assertIn("block_mode", err.getvalue())


if __name__ == "__main__":
    unittest.main()
