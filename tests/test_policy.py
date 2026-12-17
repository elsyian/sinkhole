"""Quiet hours (with an injected clock), policy ordering and allowlist precedence."""

import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from sinkhole.blocklist import BlocklistManager, DomainSet
from sinkhole.policy import Policy
from sinkhole.resolver import Sinkhole
from sinkhole.schedule import QuietHoursRule, parse_hhmm

from helpers import make_config

# 2026-12-14 is a Monday.
MON = datetime(2026, 12, 14)


def at(day_offset: int, hhmm: str) -> datetime:
    t = parse_hhmm(hhmm)
    return MON.replace(day=14 + day_offset, hour=t.hour, minute=t.minute)


class QuietHoursRuleTests(unittest.TestCase):
    def test_overnight_window(self) -> None:
        rule = QuietHoursRule.from_config(
            {
                "name": "bed",
                "clients": ["192.168.1.50"],
                "category": "social",
                "start": "21:00",
                "end": "07:00",
            }
        )
        self.assertFalse(rule.is_active(at(0, "20:59")))
        self.assertTrue(rule.is_active(at(0, "21:00")))
        self.assertTrue(rule.is_active(at(0, "23:59")))
        self.assertTrue(rule.is_active(at(1, "00:30")))
        self.assertTrue(rule.is_active(at(1, "06:59")))
        self.assertFalse(rule.is_active(at(1, "07:00")))
        self.assertFalse(rule.is_active(at(1, "12:00")))

    def test_daytime_window_and_days(self) -> None:
        rule = QuietHoursRule.from_config(
            {
                "clients": ["10.0.0.0/24"],
                "category": "games",
                "start": "09:00",
                "end": "15:00",
                "days": ["mon", "tue", "wed", "thu", "fri"],
            }
        )
        self.assertTrue(rule.is_active(at(0, "10:00")))  # Monday
        self.assertFalse(rule.is_active(at(5, "10:00")))  # Saturday
        self.assertFalse(rule.is_active(at(0, "15:00")))

    def test_overnight_days_refer_to_start_day(self) -> None:
        rule = QuietHoursRule.from_config(
            {
                "clients": ["10.0.0.5"],
                "category": "social",
                "start": "21:00",
                "end": "07:00",
                "days": ["sun"],
            }
        )
        self.assertTrue(rule.is_active(at(-1, "22:00")))  # Sunday night
        self.assertTrue(rule.is_active(at(0, "02:00")))  # early Monday, window began Sunday
        self.assertFalse(rule.is_active(at(0, "22:00")))  # Monday night

    def test_client_matching(self) -> None:
        rule = QuietHoursRule.from_config(
            {
                "clients": ["192.168.1.48/29", "fd00::5"],
                "category": "social",
                "start": "00:00",
                "end": "00:00",
            }
        )
        self.assertTrue(rule.applies_to("192.168.1.50"))
        self.assertTrue(rule.applies_to("::ffff:192.168.1.50"))
        self.assertFalse(rule.applies_to("192.168.1.60"))
        self.assertTrue(rule.applies_to("fd00::5"))
        self.assertFalse(rule.applies_to("not-an-ip"))
        self.assertTrue(rule.is_active(at(3, "13:37")))  # start == end means all day

    def test_bad_rules(self) -> None:
        with self.assertRaises(ValueError):
            QuietHoursRule.from_config(
                {"clients": ["1.2.3.4"], "category": "x", "start": "25:00", "end": "07:00"}
            )
        with self.assertRaises(ValueError):
            QuietHoursRule.from_config(
                {"clients": [], "category": "x", "start": "21:00", "end": "07:00"}
            )
        with self.assertRaises(ValueError):
            QuietHoursRule.from_config(
                {
                    "clients": ["1.2.3.4"],
                    "category": "x",
                    "start": "21:00",
                    "end": "07:00",
                    "days": ["funday"],
                }
            )


class PolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        lists = BlocklistManager()
        lists.load_lines(["doubleclick.net", "tiktok.com", "@@||good.doubleclick.net^"], "test")
        social = DomainSet()
        social.add("tiktok.com", "social")
        social.add("instagram.com", "social")
        rule = QuietHoursRule.from_config(
            {
                "name": "bed",
                "clients": ["192.168.1.50"],
                "category": "social",
                "start": "21:00",
                "end": "07:00",
            }
        )
        self.clock = [at(0, "12:00")]
        self.policy = Policy(lists, {"social": social}, [rule], now=lambda: self.clock[0])

    def test_blocklist_and_allowlist_precedence(self) -> None:
        v = self.policy.decide("192.168.1.10", "ads.doubleclick.net")
        self.assertTrue(v.blocked)
        self.assertEqual((v.stage, v.rule, v.source), ("blocklist", "doubleclick.net", "test"))
        v = self.policy.decide("192.168.1.10", "x.good.doubleclick.net")
        self.assertFalse(v.blocked)
        self.assertEqual(v.stage, "allowlist")

    def test_quiet_hours_use_injected_clock(self) -> None:
        self.assertFalse(self.policy.decide("192.168.1.50", "www.instagram.com").blocked)
        self.clock[0] = at(0, "22:15")
        v = self.policy.decide("192.168.1.50", "www.instagram.com")
        self.assertTrue(v.blocked)
        self.assertEqual(v.stage, "quiet-hours")
        self.assertFalse(
            self.policy.decide("192.168.1.10", "www.instagram.com").blocked
        )  # other client
        self.clock[0] = at(1, "07:30")
        self.assertFalse(self.policy.decide("192.168.1.50", "www.instagram.com").blocked)

    def test_quiet_hours_beat_allowlist(self) -> None:
        self.policy.lists.allow("instagram.com")
        self.clock[0] = at(0, "23:00")
        self.assertEqual(self.policy.decide("192.168.1.50", "instagram.com").stage, "quiet-hours")
        self.assertEqual(self.policy.decide("192.168.1.9", "instagram.com").stage, "allowlist")

    def test_dynamic_blocks(self) -> None:
        self.policy.dynamic.add("xkq3vz9prt7wm2ly.top", "detector")
        self.assertEqual(self.policy.decide("1.2.3.4", "xkq3vz9prt7wm2ly.top").stage, "detector")


class SinkholeListTests(unittest.TestCase):
    """Policy as assembled from config + sample lists + user files."""

    def test_sample_config_lists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hole = Sinkhole(make_config(Path(tmp)), now=lambda: at(0, "12:00"))
            explain = hole.explain
            self.assertTrue(explain("stats.doubleclick.net")["blocked"])
            self.assertEqual(explain("stats.doubleclick.net")["rule"], "doubleclick.net")
            self.assertTrue(explain("eu.mixpanel.com")["blocked"])  # *.mixpanel.com
            self.assertTrue(explain("static.criteo.com")["blocked"])  # ||criteo.com^
            self.assertFalse(explain("cdn.taboola.com")["blocked"])  # @@||cdn.taboola.com^
            info = explain("s.youtube.com")  # config allowlist
            self.assertEqual(info["stage"], "allowlist")
            self.assertIn("sample-ads", info["shadowed_block"])
            self.assertFalse(explain("example.org")["blocked"])
            self.assertTrue(explain("tiktok.com", "192.168.1.50", at(0, "22:00"))["blocked"])

    def test_user_edits_are_live_and_persisted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_config(Path(tmp))
            hole = Sinkhole(cfg)
            changed, dom = hole.set_domain("Ads.Yahoo.com", "allow")
            self.assertTrue(changed)
            self.assertFalse(hole.explain("ads.yahoo.com")["blocked"])
            hole.set_domain("example.org", "block")
            self.assertTrue(hole.explain("www.example.org")["blocked"])
            self.assertIn("example.org", cfg.user_block_path.read_text())
            hole.set_domain("example.org", "block", remove=True)
            self.assertFalse(hole.explain("www.example.org")["blocked"])
            # A fresh instance sees the persisted allow.
            self.assertFalse(Sinkhole(cfg).explain("ads.yahoo.com")["blocked"])
            with self.assertRaises(ValueError):
                hole.set_domain("not a domain", "block")

    def test_reload_if_changed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = make_config(Path(tmp))
            hole = Sinkhole(cfg)
            self.assertFalse(hole.reload_if_changed())
            cfg.user_block_path.write_text("evil.example\n", encoding="utf-8")
            self.assertTrue(hole.reload_if_changed())
            self.assertTrue(hole.explain("evil.example")["blocked"])


if __name__ == "__main__":
    unittest.main()
