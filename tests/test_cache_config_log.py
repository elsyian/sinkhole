"""Cache TTL handling, config parsing (incl. the TOML fallback) and the SQLite query log."""

import unittest
from pathlib import Path

from sinkhole.cache import DNSCache
from sinkhole.config import ConfigError, load_config, parse_config
from sinkhole.detector import Alert
from sinkhole.dnspacket import (
    FLAG_QR,
    FLAG_TC,
    RCODE_NXDOMAIN,
    RCODE_SERVFAIL,
    Header,
    Message,
    a_record,
    build_query,
    make_response,
    parse_message,
)
from sinkhole.querylog import QueryLog, QueryRecord
from sinkhole.tomlcompat import TomlError, _tomllib, mini_loads

from helpers import ROOT, soa_record


def answer(name: str, ttl: int, flags: int = FLAG_QR) -> bytes:
    q = parse_message(build_query(name, txid=1))
    return Message(Header(1, flags), q.questions, [a_record(name, "192.0.2.1", ttl)]).to_bytes()


class CacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self.t = [100.0]
        self.cache = DNSCache(max_entries=2, max_ttl=3600, negative_ttl=60, clock=lambda: self.t[0])

    def put(self, name: str, ttl: int, flags: int = FLAG_QR) -> bool:
        data = answer(name, ttl, flags)
        return self.cache.put(DNSCache.key(name, 1, 1), data, parse_message(data))

    def test_hit_counts_down_ttl_and_restamps_id(self) -> None:
        self.assertTrue(self.put("a.example", 300))
        self.t[0] += 100
        cached = self.cache.get(DNSCache.key("A.Example.", 1, 1), 0x4242)
        assert cached is not None
        hit = parse_message(cached)
        self.assertEqual(hit.header.id, 0x4242)
        self.assertEqual(hit.answers[0].ttl, 200)

    def test_expiry(self) -> None:
        self.put("a.example", 10)
        self.t[0] += 11
        self.assertIsNone(self.cache.get(DNSCache.key("a.example", 1, 1), 1))
        self.assertEqual(self.cache.stats()["misses"], 1)

    def test_lru_eviction(self) -> None:
        self.put("a.example", 300)
        self.put("b.example", 300)
        self.cache.get(DNSCache.key("a.example", 1, 1), 1)  # a is now most recent
        self.put("c.example", 300)
        self.assertIsNone(self.cache.get(DNSCache.key("b.example", 1, 1), 1))
        self.assertIsNotNone(self.cache.get(DNSCache.key("a.example", 1, 1), 1))

    def test_not_cached(self) -> None:
        self.assertFalse(self.put("tc.example", 300, FLAG_QR | FLAG_TC))
        self.assertFalse(self.put("zero.example", 0))
        q = parse_message(build_query("fail.example"))
        fail = make_response(q, RCODE_SERVFAIL).to_bytes()
        self.assertFalse(
            self.cache.put(DNSCache.key("fail.example", 1, 1), fail, parse_message(fail))
        )

    def test_negative_caching_uses_soa_minimum_capped(self) -> None:
        q = parse_message(build_query("nx.example"))
        resp = make_response(q, RCODE_NXDOMAIN)
        resp.authorities.append(soa_record("example"))  # min(900, 120) = 120, capped to 60
        data = resp.to_bytes()
        self.assertTrue(self.cache.put(DNSCache.key("nx.example", 1, 1), data, parse_message(data)))
        self.t[0] += 61
        self.assertIsNone(self.cache.get(DNSCache.key("nx.example", 1, 1), 1))


class ConfigTests(unittest.TestCase):
    def test_example_config_loads(self) -> None:
        cfg = load_config(ROOT / "config" / "sinkhole.toml")
        self.assertEqual(cfg.dns.port, 53)
        self.assertEqual(cfg.dns.block_mode, "null")
        self.assertEqual(
            [b.name for b in cfg.blocklists][:3],
            ["sample-ads", "sample-trackers", "sample-adblock"],
        )
        path = cfg.blocklists[0].path
        assert path is not None
        self.assertTrue(path.exists())
        self.assertEqual(cfg.data_dir, (ROOT / "data").resolve())
        self.assertEqual(cfg.quiet_hours[0].category, "social")
        self.assertEqual(cfg.database_path.name, "queries.db")

    def test_fallback_parser_matches_tomllib(self) -> None:
        text = (ROOT / "config" / "sinkhole.toml").read_text(encoding="utf-8")
        parsed = mini_loads(text)
        self.assertEqual(parsed["dns"]["upstreams"], ["1.1.1.1", "9.9.9.9"])
        self.assertEqual(parsed["quiet_hours"][0]["days"], ["sun", "mon", "tue", "wed", "thu"])
        if _tomllib is not None:
            self.assertEqual(parsed, _tomllib.loads(text))

    def test_fallback_parser_edge_cases(self) -> None:
        doc = mini_loads(
            'a = "x # not a comment" # comment\n'
            "b = 'lit\\eral'\n"
            "c = [\n  1, 2,  # trailing\n  3,\n]\n"
            "d = 1_000\ne = -2.5\nf = true\n"
            '[t.u]\nk = "\\u00e9\\n"\n'
            "[[arr]]\nx = 1\n[[arr]]\nx = 2\n"
        )
        self.assertEqual(doc["a"], "x # not a comment")
        self.assertEqual(doc["b"], "lit\\eral")
        self.assertEqual(doc["c"], [1, 2, 3])
        self.assertEqual((doc["d"], doc["e"], doc["f"]), (1000, -2.5, True))
        self.assertEqual(doc["t"]["u"]["k"], "é\n")
        self.assertEqual(doc["arr"], [{"x": 1}, {"x": 2}])
        self.assertEqual(mini_loads('a = "\\U0001F600"')["a"], "\U0001f600")
        for bad in (
            "a = {x = 1}",
            "a = 1\na = 2",
            "[broken",
            "a = nope",
            'a = """x"""',
            'a = "\\uZZZZ"',
            'a = "\\u12"',
            'a = "\\UFFFFFFFF"',
        ):
            with self.assertRaises(TomlError, msg=bad):
                mini_loads(bad)

    def test_validation_errors(self) -> None:
        base = Path(".")
        for data in (
            {"dns": {"block_mode": "sometimes"}},
            {"dns": {"port": "53"}},
            {"dns": {"upstreams": ["dns.google"]}},
            {"dns": {"typo_key": 1}},
            {"surprise": 1},
            {"blocklist": [{"name": "x"}]},
            {"blocklist": [{"name": "x", "url": "u", "path": "p"}]},
            {
                "quiet_hours": [
                    {"clients": ["1.2.3.4"], "category": "nope", "start": "21:00", "end": "07:00"}
                ]
            },
        ):
            with self.assertRaises(ConfigError, msg=str(data)):
                parse_config(data, base)


class QueryLogTests(unittest.TestCase):
    def test_log_summary_and_prune(self) -> None:
        log = QueryLog(":memory:")
        now = 1_700_000_000.0
        rows = [
            ("10.0.0.2", "ads.example.com", "blocked"),
            ("10.0.0.2", "ads.example.com", "blocked"),
            ("10.0.0.2", "www.example.org", "forwarded"),
            ("10.0.0.3", "www.example.org", "cached"),
            ("10.0.0.3", "any.example.org", "refused"),
        ]
        for i, (client, qname, action) in enumerate(rows):
            log.log_query(
                QueryRecord(now - 30 + i, client, qname, "A", action, "", "1.1.1.1:53", 12.0)
            )
        log.log_query(QueryRecord(now - 10 * 86400, "10.0.0.9", "old.example", "A", "forwarded"))
        log.log_alert(
            Alert(now - 5, "10.0.0.3", "x7k2qp9vmz4tlw8rj3n.com", "entropy", "high entropy", 2)
        )
        self.assertEqual(log.flush(), 7)

        s = log.summary(60, now=now)
        self.assertEqual((s["total"], s["blocked"], s["blocked_pct"]), (5, 2, 40.0))
        # Refused queries are neither "blocked" nor "allowed".
        self.assertEqual([r["qname"] for r in s["top_domains"]], ["www.example.org"])
        self.assertEqual(s["top_blocked"], [{"qname": "ads.example.com", "n": 2}])
        self.assertEqual(s["top_clients"][0], {"client": "10.0.0.2", "n": 3, "blocked": 2})
        self.assertEqual(s["alerts"][0]["kind"], "entropy")
        self.assertEqual(sum(p["total"] for p in s["series"]), 5)
        self.assertEqual(s["avg_upstream_ms"], 12.0)

        self.assertEqual(log.prune(7, now=now), 1)
        self.assertEqual(len(log.recent_queries(100)), 5)
        log.close()


if __name__ == "__main__":
    unittest.main()
