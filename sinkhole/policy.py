"""The blocking decision: given a client and a name, block or allow, and why.

Evaluation order (first match wins):

1. **Quiet hours** - an active per-client rule whose category covers the name.
   Deliberate household policy, so it beats the allowlist.
2. **Allowlist** - config allowlist and ``sinkhole allow`` entries. Exists to
   fix false positives in third-party blocklists.
3. **Blocklists** - every configured list plus ``sinkhole block`` entries.
4. **Detector blocks** - names auto-blocked by the suspicious-domain detector.
5. Otherwise the query is forwarded.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Dict, Optional, Sequence

from .blocklist import BlocklistManager, DomainSet
from .schedule import QuietHoursRule


@dataclass(frozen=True)
class Verdict:
    blocked: bool
    reason: str
    stage: str = "default"
    rule: Optional[str] = None
    source: Optional[str] = None


class Policy:
    """Holds the current lists and rules; :meth:`decide` is safe to call from many threads.

    Reloads swap whole objects (``policy.lists = new_manager``), which is
    atomic in CPython, so readers never see a half-built list.
    """

    def __init__(
        self,
        lists: BlocklistManager,
        categories: Optional[Dict[str, DomainSet]] = None,
        rules: Sequence[QuietHoursRule] = (),
        now: Callable[[], datetime] = datetime.now,
    ) -> None:
        self.lists = lists
        self.categories: Dict[str, DomainSet] = categories or {}
        self.rules = list(rules)
        self.dynamic = DomainSet()
        self._now = now

    def active_rules(self, client: str, now: Optional[datetime] = None) -> Sequence[QuietHoursRule]:
        """Quiet-hours rules that apply to ``client`` right now."""
        when = now or self._now()
        return [r for r in self.rules if r.applies_to(client) and r.is_active(when)]

    def decide(self, client: str, qname: str, now: Optional[datetime] = None) -> Verdict:
        name = qname.lower().rstrip(".")
        if not name:
            return Verdict(False, "root query", "default")

        if self.rules:
            for rule in self.active_rules(client, now):
                category = self.categories.get(rule.category)
                hit = category.match(name) if category is not None else None
                if hit:
                    return Verdict(
                        True,
                        f"quiet hours rule '{rule.name}' blocks category '{rule.category}' "
                        f"({rule.start:%H:%M}-{rule.end:%H:%M}) via '{hit.rule}'",
                        "quiet-hours",
                        hit.rule,
                        rule.category,
                    )

        lists = self.lists
        allow = lists.match_allow(name)
        if allow:
            return Verdict(False, f"allowlisted by rule '{allow.rule}' from '{allow.source}'", "allowlist", allow.rule, allow.source)

        block = lists.match_block(name)
        if block:
            return Verdict(True, f"matched rule '{block.rule}' from list '{block.source}'", "blocklist", block.rule, block.source)

        dyn = self.dynamic.match(name)
        if dyn:
            return Verdict(True, f"auto-blocked by the suspicious-domain detector ('{dyn.rule}')", "detector", dyn.rule, dyn.source)

        return Verdict(False, "not on any blocklist", "default")
