import unittest

from sinkhole.detector import (
    DetectorSettings,
    SuspicionDetector,
    base_domain,
    shannon_entropy,
    vowel_ratio,
)


class EntropyTests(unittest.TestCase):
    def test_entropy_values(self) -> None:
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("abcd"), 2.0)
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0)
        self.assertGreater(
            shannon_entropy("x7k2qp9vmz4tlw8r"), shannon_entropy("googleusercontent")
        )

    def test_base_domain(self) -> None:
        self.assertEqual(base_domain("a.b.Example.com."), "example.com")
        self.assertEqual(base_domain("localhost"), "localhost")


class VowelRatioTests(unittest.TestCase):
    def test_vowel_ratio(self) -> None:
        self.assertEqual(vowel_ratio("x7k2qp9vmz4tlw8rj3n"), 0.0)
        self.assertAlmostEqual(vowel_ratio("use-application-dns"), 7 / 17)
        self.assertEqual(vowel_ratio("1234"), 1.0)

    def test_hyphenated_words_are_not_dga(self) -> None:
        det = SuspicionDetector(DetectorSettings(entropy_threshold=3.5))
        for name in ("use-application-dns.net", "privacy-sandbox-attestations.example"):
            self.assertNotIn("entropy", det.analyse_name(name).kinds, name)
        self.assertIn("entropy", det.analyse_name("x7k2qp9vmz4tlw8rj3n.com").kinds)


class DetectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = [1_000_000.0]
        self.det = SuspicionDetector(
            DetectorSettings(warmup_seconds=0, burst_threshold=5, burst_window_seconds=60),
            clock=lambda: self.now[0],
        )

    def test_normal_names_are_quiet(self) -> None:
        for name in (
            "www.google.com",
            "connectivitycheck.gstatic.com",
            "safebrowsing.googleapis.com",
            "clientservices.googleapis.com",
            "d1a2b3c4d5e6f7.cloudfront.net",
            "1.168.192.in-addr.arpa",
            "github.com",
        ):
            self.assertEqual(self.det.analyse_name(name).score, 0, name)
            self.assertIsNone(self.det.observe("10.0.0.2", name), name)

    def test_dga_like_name_alerts(self) -> None:
        alert = self.det.observe("10.0.0.3", "x7k2qp9vmz4tlw8rj3n.com")
        assert alert is not None
        self.assertIn("entropy", alert.kind)
        self.assertEqual(alert.client, "10.0.0.3")
        # Same alert again within the cooldown is suppressed.
        self.assertIsNone(self.det.observe("10.0.0.3", "x7k2qp9vmz4tlw8rj3n.com"))

    def test_tunnel_like_label_with_bad_tld(self) -> None:
        name = "a" * 20 + "b" * 25 + ".xyz"  # long but low entropy
        finding = self.det.analyse_name(name)
        self.assertEqual(sorted(finding.kinds), ["long-label", "tld"])
        self.assertIsNotNone(self.det.observe("10.0.0.4", name))

    def test_unusual_tld_alone_is_not_enough(self) -> None:
        self.assertIsNone(self.det.observe("10.0.0.4", "shop.xyz"))

    def test_burst_of_new_domains(self) -> None:
        alerts = []
        for i in range(6):
            a = self.det.observe("10.0.0.9", f"site{i}.example{i}.com")
            if a:
                alerts.append(a)
            self.now[0] += 1
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "burst")
        # Another client re-visiting known domains does not trigger anything.
        for i in range(6):
            self.assertIsNone(self.det.observe("10.0.0.10", f"site{i}.example{i}.com"))

    def test_burst_window_expires(self) -> None:
        for i in range(4):
            self.det.observe("10.0.0.9", f"a{i}.slow{i}.com")
            self.now[0] += 30  # spread out: never 5 inside 60 s
        self.assertIsNone(self.det.observe("10.0.0.9", "a9.slow9.com"))

    def test_warmup_suppresses_burst(self) -> None:
        det = SuspicionDetector(
            DetectorSettings(warmup_seconds=300, burst_threshold=2), clock=lambda: self.now[0]
        )
        for i in range(10):
            self.assertIsNone(det.observe("10.0.0.9", f"n{i}.warm{i}.com"))

    def test_disabled(self) -> None:
        det = SuspicionDetector(DetectorSettings(enabled=False))
        self.assertIsNone(det.observe("10.0.0.3", "x7k2qp9vmz4tlw8rj3n.com"))


if __name__ == "__main__":
    unittest.main()
