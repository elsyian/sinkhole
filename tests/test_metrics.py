"""Prometheus output: format, and counters that do not depend on the query log."""

import re
import tempfile
import threading
import unittest
from pathlib import Path

from sinkhole.dnspacket import build_query
from sinkhole.metrics import QueryCounters, render
from sinkhole.querylog import BLOCKED, FORWARDED
from sinkhole.resolver import Sinkhole

from helpers import make_config

SAMPLE = re.compile(r'^[a-z_]+(\{[a-z]+="[^"]*"\})? -?[0-9.e+-]+$')


class MetricsTests(unittest.TestCase):
    def test_format_and_counting_without_a_query_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hole = Sinkhole(make_config(Path(tmp)))
            hole.handle(build_query("ad.doubleclick.net"), "127.0.0.1")
            text = render(hole)
        self.assertIn('sinkhole_queries_total{action="blocked"} 1\n', text)
        self.assertTrue(text.endswith("\n"))
        typed = re.findall(r"^# TYPE (\S+) (\S+)$", text, re.MULTILINE)
        self.assertEqual(len(typed), len({name for name, _ in typed}))
        for name, kind in typed:
            self.assertEqual(name.endswith("_total"), kind == "counter", name)
        for line in text.splitlines():
            if not line.startswith("#"):
                self.assertRegex(line, SAMPLE)

    def test_latency_is_reported_in_seconds(self) -> None:
        counters = QueryCounters()
        counters.query(FORWARDED, 250.0)
        counters.query(FORWARDED, 750.0)
        counters.query(BLOCKED)
        _, _, seconds, count = counters.snapshot()
        self.assertEqual((seconds, count), (1.0, 2))

    def test_no_lost_updates_between_threads(self) -> None:
        counters = QueryCounters()

        def work() -> None:
            for _ in range(2000):
                counters.query(BLOCKED)
                counters.alert()

        threads = [threading.Thread(target=work) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        actions, alerts, _, _ = counters.snapshot()
        self.assertEqual((actions[BLOCKED], alerts), (16000, 16000))


if __name__ == "__main__":
    unittest.main()
