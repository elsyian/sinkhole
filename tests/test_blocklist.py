import tempfile
import unittest
from pathlib import Path

from sinkhole.blocklist import (
    ALLOW,
    BLOCK,
    BlocklistManager,
    DomainSet,
    ListEntry,
    RuleMatch,
    add_to_domain_file,
    normalize_domain,
    parse_line,
    parse_list,
    read_domain_file,
    remove_from_domain_file,
    update_lists,
)

from helpers import BLOCKLISTS, FIXTURES


def _hit(domains: DomainSet, name: str) -> RuleMatch:
    match = domains.match(name)
    assert match is not None, name
    return match


class DoHListTests(unittest.TestCase):
    def test_bundled_doh_list_parses_cleanly(self) -> None:
        manager = BlocklistManager()
        stats = manager.load_file(BLOCKLISTS / "doh-resolvers.txt", "doh-resolvers")
        self.assertEqual(stats.skipped, 0)
        self.assertGreaterEqual(stats.added, 20)
        for name in ("mozilla.cloudflare-dns.com", "dns.google", "dns.quad9.net", "dns.nextdns.io"):
            self.assertIsNotNone(manager.match_block(name), name)
        self.assertIsNone(manager.match_block("google.com"))  # dns.google must not over-block


class ParseTests(unittest.TestCase):
    def test_hosts_format(self) -> None:
        self.assertEqual(
            parse_line("0.0.0.0 ads.example.com tracker.example.net # comment"),
            [ListEntry("ads.example.com"), ListEntry("tracker.example.net")],
        )
        self.assertEqual(parse_line("127.0.0.1 localhost"), [])
        self.assertEqual(parse_line(":: ads6.example.com"), [ListEntry("ads6.example.com")])

    def test_plain_format(self) -> None:
        self.assertEqual(parse_line("Ads.Example.COM."), [ListEntry("ads.example.com")])
        self.assertEqual(parse_line("*.wild.example.com"), [ListEntry("wild.example.com")])
        self.assertEqual(parse_line("# just a comment"), [])
        self.assertEqual(parse_line("two words"), [])

    def test_adblock_format(self) -> None:
        self.assertEqual(parse_line("||ads.example.com^"), [ListEntry("ads.example.com", BLOCK)])
        self.assertEqual(parse_line("@@||cdn.example.com^"), [ListEntry("cdn.example.com", ALLOW)])
        self.assertEqual(parse_line("||ads.example.com^$important"), [ListEntry("ads.example.com")])
        # Rules DNS cannot honour are skipped rather than over-blocking.
        self.assertEqual(parse_line("||example.com/ads/banner.png"), [])
        self.assertEqual(parse_line("||example.com^$third-party"), [])
        self.assertEqual(parse_line("example.com##.ad"), [])
        self.assertEqual(parse_line("! comment"), [])

    def test_normalize(self) -> None:
        self.assertEqual(normalize_domain("münchen.example"), "xn--mnchen-3ya.example")
        self.assertIsNone(normalize_domain("-bad-.example"))
        self.assertIsNone(normalize_domain("localhost"))  # single label
        self.assertIsNone(normalize_domain("a" * 64 + ".com"))

    def test_mixed_fixture(self) -> None:
        lines = (FIXTURES / "mixed-list.txt").read_text(encoding="utf-8").splitlines()
        entries, count, skipped = parse_list(lines)
        blocks = [e.domain for e in entries if e.kind == BLOCK]
        allows = [e.domain for e in entries if e.kind == ALLOW]
        self.assertEqual(
            blocks,
            [
                "hosts-one.example",
                "hosts-two.example",
                "tabbed.example",
                "plain.example",
                "upper.case.example",
                "wild.example",
                "adblock.example",
                "adblock-important.example",
                "xn--mnchen-3ya.example",
                "plain.example",
            ],
        )
        self.assertEqual(allows, ["allowed.adblock.example"])
        self.assertEqual(count, len(lines))
        self.assertEqual(skipped, 7)  # path, options, cosmetic, prose, bad label, 2 localhost lines


class DomainSetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.s = DomainSet()
        self.s.add("example.com", "list-a")
        self.s.add("ads.other.net", "list-b")

    def test_subdomain_matching(self) -> None:
        self.assertEqual(_hit(self.s, ("example.com")).rule, "example.com")
        self.assertEqual(_hit(self.s, ("ads.example.com")).rule, "example.com")
        self.assertEqual(_hit(self.s, ("a.b.c.EXAMPLE.com.")).source, "list-a")
        self.assertIsNone(self.s.match("notexample.com"))
        self.assertIsNone(self.s.match("other.net"))
        self.assertEqual(_hit(self.s, ("x.ads.other.net")).rule, "ads.other.net")

    def test_duplicates_and_redundancy(self) -> None:
        self.assertFalse(self.s.add("example.com", "list-c"))
        self.assertEqual(self.s.source_of("example.com"), "list-a")  # first source wins
        self.s.add("deep.example.com", "list-c")
        self.assertEqual(self.s.redundant_count(), 1)
        self.assertTrue(self.s.discard("deep.example.com"))
        self.assertEqual(len(self.s), 2)


class ManagerTests(unittest.TestCase):
    def test_merge_and_allowlist_precedence(self) -> None:
        m = BlocklistManager()
        a = m.load_lines(["0.0.0.0 ads.example.com", "tracker.example.com"], "a")
        b = m.load_lines(["||ads.example.com^", "@@||good.tracker.example.com^"], "b")
        self.assertEqual((a.added, a.duplicates), (2, 0))
        self.assertEqual((b.added, b.duplicates, b.allow_rules), (1, 1, 1))
        self.assertEqual(len(m.blocked), 2)
        self.assertIsNotNone(m.match_block("good.tracker.example.com"))
        self.assertIsNotNone(m.match_allow("good.tracker.example.com"))
        self.assertIsNone(m.match_allow("bad.tracker.example.com"))

    def test_force_kind(self) -> None:
        m = BlocklistManager()
        m.load_lines(["allowed.example.com"], "user-allow", force_kind=ALLOW)
        self.assertIn("allowed.example.com", m.allowed)
        self.assertEqual(len(m.blocked), 0)


class UserFileAndUpdateTests(unittest.TestCase):
    def test_add_remove_user_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "block.txt"
            self.assertTrue(add_to_domain_file(path, "a.example.com"))
            self.assertFalse(add_to_domain_file(path, "a.example.com"))
            self.assertTrue(add_to_domain_file(path, "b.example.com"))
            self.assertEqual(read_domain_file(path), ["a.example.com", "b.example.com"])
            self.assertTrue(remove_from_domain_file(path, "a.example.com"))
            self.assertFalse(remove_from_domain_file(path, "a.example.com"))
            self.assertEqual(read_domain_file(path), ["b.example.com"])

    def test_update_uses_injected_fetcher_and_rejects_junk(self) -> None:
        fixture = (FIXTURES / "mixed-list.txt").read_bytes()

        def fake_fetch(url: str, timeout: float) -> bytes:
            if "broken" in url:
                raise OSError("connection refused")
            if "html" in url:
                return b"<html><body>404 not found</body></html>"
            return fixture

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            results = update_lists(
                [
                    ("good", "https://lists.invalid/good"),
                    ("broken", "https://lists.invalid/broken"),
                    ("html", "https://lists.invalid/html"),
                ],
                dest,
                fetch=fake_fetch,
            )
            self.assertEqual([r.ok for r in results], [True, False, False])
            self.assertEqual(results[0].entries, 11)
            self.assertTrue((dest / "good.txt").exists())
            self.assertFalse((dest / "html.txt").exists())


if __name__ == "__main__":
    unittest.main()
