"""Heuristics for spotting suspicious lookups (DGA malware, tunnelling, beacons).

None of these checks is proof of anything on its own; they are tuned to be
quiet on a normal home network and to surface the odd lookup worth a second
look. Each signal adds to a score and an alert fires once the score reaches
``alert_score``:

* **high entropy** (+2): a long label whose characters look random, as
  produced by domain generation algorithms (``xj4k2qv9zpl0w.info``). Random
  strings over ``[a-z0-9]`` are also short of vowels, while hyphenated
  English (``use-application-dns``) has plenty, so a label must have both
  high entropy and a low vowel ratio.
* **very long label** (+1): labels near the 63-octet limit are typical of DNS
  tunnelling / exfiltration.
* **unusual TLD** (+1): TLDs that are cheap and disproportionately abused.
* **burst of new domains** (+2): a client suddenly looks up many domains the
  network has never seen before, within a short window.

Known noisy-but-benign suffixes (reverse DNS, big CDNs) can be ignored.
"""

from __future__ import annotations

import math
import threading
import time
from collections import Counter, OrderedDict, deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from .blocklist import iter_suffixes

DEFAULT_SUSPICIOUS_TLDS = (
    "zip",
    "mov",
    "xyz",
    "top",
    "gq",
    "tk",
    "ml",
    "cf",
    "ga",
    "click",
    "work",
    "rest",
    "cam",
    "monster",
    "quest",
    "sbs",
    "cfd",
)
DEFAULT_IGNORE_SUFFIXES = (
    "in-addr.arpa",
    "ip6.arpa",
    "local",
    "lan",
    "home.arpa",
    "cloudfront.net",
    "akamaiedge.net",
    "akamaihd.net",
    "googlevideo.com",
    "amazonaws.com",
    "azureedge.net",
    "fastly.net",
    "1e100.net",
)


def shannon_entropy(text: str) -> float:
    """Shannon entropy of ``text`` in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


VOWELS = frozenset("aeiou")


def vowel_ratio(text: str) -> float:
    """Share of vowels among the letters of ``text`` (1.0 if it has no letters)."""
    letters = [c for c in text.lower() if c.isalpha()]
    if not letters:
        return 1.0
    return sum(c in VOWELS for c in letters) / len(letters)


def base_domain(name: str) -> str:
    """Approximate registrable domain: the last two labels.

    This is deliberately naive (no Public Suffix List, to stay dependency
    free), so ``a.example.co.uk`` -> ``co.uk``. Good enough for counting
    "new domains"; documented as a limitation.
    """
    labels = name.lower().rstrip(".").split(".")
    return ".".join(labels[-2:])


@dataclass
class Alert:
    """A suspicious lookup."""

    ts: float
    client: str
    qname: str
    kind: str
    detail: str
    score: int


@dataclass
class DetectorSettings:
    enabled: bool = True
    entropy_threshold: float = 3.6
    max_vowel_ratio: float = 0.3  # English text is ~40% vowels; random [a-z0-9] ~14%
    min_label_length: int = 12
    long_label_length: int = 40
    suspicious_tlds: Sequence[str] = DEFAULT_SUSPICIOUS_TLDS
    ignore_suffixes: Sequence[str] = DEFAULT_IGNORE_SUFFIXES
    burst_window_seconds: float = 60.0
    burst_threshold: int = 40
    warmup_seconds: float = 300.0
    alert_score: int = 2
    auto_block: bool = False
    seen_capacity: int = 100_000
    alert_cooldown_seconds: float = 3600.0


@dataclass
class Finding:
    """Analysis of one name, independent of any client history."""

    score: int = 0
    reasons: list[str] = field(default_factory=list)
    kinds: list[str] = field(default_factory=list)


class SuspicionDetector:
    """Stateful detector; thread-safe."""

    def __init__(
        self, settings: DetectorSettings | None = None, clock: Callable[[], float] = time.time
    ):
        self.settings = settings or DetectorSettings()
        self._clock = clock
        self._started = clock()
        self._lock = threading.Lock()
        self._seen: OrderedDict[str, None] = OrderedDict()
        self._new_by_client: dict[str, deque[float]] = {}
        self._burst_alerted: dict[str, float] = {}
        self._recent_alerts: OrderedDict[tuple, float] = OrderedDict()
        self._tlds = {t.lower().lstrip(".") for t in self.settings.suspicious_tlds}
        self._ignore = {s.lower().strip(".") for s in self.settings.ignore_suffixes}

    def is_ignored(self, qname: str) -> bool:
        return any(s in self._ignore for s in iter_suffixes(qname))

    def analyse_name(self, qname: str) -> Finding:
        """Score a name on its own (entropy, label length, TLD)."""
        s = self.settings
        finding = Finding()
        labels = qname.lower().rstrip(".").split(".")
        if len(labels) < 2 or self.is_ignored(qname):
            return finding
        tld, body = labels[-1], labels[:-1]

        worst = max(body, key=lambda lab: (len(lab) >= s.min_label_length, shannon_entropy(lab)))
        entropy = shannon_entropy(worst)
        if (
            len(worst) >= s.min_label_length
            and entropy >= s.entropy_threshold
            and vowel_ratio(worst) <= s.max_vowel_ratio
        ):
            finding.score += 2
            finding.kinds.append("entropy")
            finding.reasons.append(f"label '{worst}' has high entropy ({entropy:.2f} bits/char)")

        longest = max(body, key=len)
        if len(longest) >= s.long_label_length:
            finding.score += 1
            finding.kinds.append("long-label")
            finding.reasons.append(f"label is {len(longest)} characters long")

        if tld in self._tlds:
            finding.score += 1
            finding.kinds.append("tld")
            finding.reasons.append(f"TLD '.{tld}' is on the unusual-TLD list")
        return finding

    def _record_new(self, client: str, qname: str, now: float) -> str | None:
        """Track never-seen base domains per client; return a burst reason if triggered."""
        s = self.settings
        key = base_domain(qname)
        if key in self._seen:
            self._seen.move_to_end(key)
            return None
        self._seen[key] = None
        while len(self._seen) > s.seen_capacity:
            self._seen.popitem(last=False)
        if now - self._started < s.warmup_seconds:
            return None
        window = self._new_by_client.setdefault(client, deque())
        window.append(now)
        while window and window[0] < now - s.burst_window_seconds:
            window.popleft()
        if len(window) >= s.burst_threshold:
            last = self._burst_alerted.get(client, 0.0)
            if now - last >= s.burst_window_seconds:
                self._burst_alerted[client] = now
                return (
                    f"{len(window)} never-seen domains in {int(s.burst_window_seconds)}s "
                    f"from this client"
                )
        return None

    def observe(self, client: str, qname: str) -> Alert | None:
        """Feed one lookup through the detector; returns an :class:`Alert` or ``None``."""
        s = self.settings
        if not s.enabled or not qname:
            return None
        finding = self.analyse_name(qname)
        now = self._clock()
        with self._lock:
            burst = None if self.is_ignored(qname) else self._record_new(client, qname, now)
            if burst:
                finding.score += 2
                finding.kinds.append("burst")
                finding.reasons.append(burst)
            if finding.score < s.alert_score:
                return None
            key = (client, qname.lower(), tuple(finding.kinds))
            last = self._recent_alerts.get(key)
            if (
                last is not None
                and now - last < s.alert_cooldown_seconds
                and "burst" not in finding.kinds
            ):
                return None
            self._recent_alerts[key] = now
            self._recent_alerts.move_to_end(key)
            while len(self._recent_alerts) > 10_000:
                self._recent_alerts.popitem(last=False)
        return Alert(
            ts=now,
            client=client,
            qname=qname.lower(),
            kind="+".join(finding.kinds),
            detail="; ".join(finding.reasons),
            score=finding.score,
        )
