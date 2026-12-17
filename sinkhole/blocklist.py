"""Blocklist parsing, merging and suffix matching.

Three common list formats are understood, and may be mixed in one file:

* hosts files:      ``0.0.0.0 ads.example.com tracker.example.net``
* plain domains:    ``ads.example.com`` (``*.example.com`` is accepted too)
* AdBlock-style:    ``||ads.example.com^`` and exceptions ``@@||cdn.example.com^``

Cosmetic filters, URL-path rules and rules with modifiers that change their
meaning (``$third-party`` and friends) cannot be enforced at the DNS layer, so
they are skipped and counted rather than guessed at.

Matching is by domain suffix: a rule for ``example.com`` also covers
``ads.example.com`` and ``a.b.example.com``.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import os
import re
import tempfile
import urllib.request
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
DOMAIN_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})+$")
_ADBLOCK_RE = re.compile(r"^([^\^/$|*]+)\^?\|?(?:\$(.*))?$")
_SAFE_ADBLOCK_OPTIONS = {"important", "all", "document", "doc"}

HOSTS_IGNORED = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
        "ip6-allhosts",
        "0.0.0.0",  # noqa: S104 - a hosts-file token to skip, not a bind address
    }
)

BLOCK = "block"
ALLOW = "allow"

MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class ListEntry:
    """A single parsed rule."""

    domain: str
    kind: str = BLOCK


@dataclass(frozen=True)
class RuleMatch:
    """Result of a successful lookup: the rule that matched and its source."""

    rule: str
    source: str


@dataclass
class LoadStats:
    """What happened when a list was loaded."""

    source: str
    lines: int = 0
    entries: int = 0
    added: int = 0
    duplicates: int = 0
    skipped: int = 0
    allow_rules: int = 0


def normalize_domain(raw: str) -> str | None:
    """Lower-case, strip and validate a domain. Returns ``None`` if invalid.

    Internationalised names are converted to punycode. A leading ``*.`` is
    dropped because every rule already matches subdomains.
    """
    domain = raw.strip().lower().rstrip(".")
    if domain.startswith("*."):
        domain = domain[2:]
    if not domain:
        return None
    if not domain.isascii():
        try:
            domain = domain.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    return domain if DOMAIN_RE.match(domain) else None


def _is_ip(token: str) -> bool:
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


def parse_line(line: str) -> list[ListEntry]:
    """Parse one line of any supported format into zero or more entries."""
    line = line.strip()
    if not line or line[0] in "#![":
        return []

    if line.startswith("||") or line.startswith("@@||"):
        kind = ALLOW if line.startswith("@@") else BLOCK
        body = line[4:] if kind == ALLOW else line[2:]
        m = _ADBLOCK_RE.match(body)
        if not m:
            return []
        options = m.group(2)
        if options:
            opts = {o.strip().lower() for o in options.split(",") if o.strip()}
            if not opts <= _SAFE_ADBLOCK_OPTIONS:
                return []
        domain = normalize_domain(m.group(1))
        return [ListEntry(domain, kind)] if domain else []

    if "##" in line or "#@#" in line or "#?#" in line:
        return []  # cosmetic (element-hiding) filter, meaningless for DNS

    line = line.split("#", 1)[0].strip()
    if not line:
        return []
    tokens = line.split()

    if _is_ip(tokens[0]):
        entries = []
        for token in tokens[1:]:
            if token.lower() in HOSTS_IGNORED:
                continue
            domain = normalize_domain(token)
            if domain:
                entries.append(ListEntry(domain))
        return entries

    if len(tokens) == 1:
        domain = normalize_domain(tokens[0])
        return [ListEntry(domain)] if domain else []
    return []


def parse_list(lines: Iterable[str]) -> tuple[list[ListEntry], int, int]:
    """Parse many lines. Returns ``(entries, line_count, skipped_count)``.

    Blank lines and comments are not counted as skipped; only lines that
    looked like rules but could not be used are.
    """
    entries: list[ListEntry] = []
    count = skipped = 0
    for line in lines:
        count += 1
        parsed = parse_line(line)
        if parsed:
            entries.extend(parsed)
        else:
            stripped = line.strip()
            if stripped and stripped[0] not in "#![":
                skipped += 1
    return entries, count, skipped


def iter_suffixes(name: str) -> Iterator[str]:
    """``a.b.example.com`` -> ``a.b.example.com``, ``b.example.com``, ``example.com``, ``com``."""
    name = name.lower().rstrip(".")
    while name:
        yield name
        _, _, name = name.partition(".")


class DomainSet:
    """A set of domain rules with suffix matching.

    Rules are stored in a dict keyed by domain with a small integer pointing
    at the source name, which keeps memory reasonable for lists with hundreds
    of thousands of entries on a Raspberry Pi.
    """

    def __init__(self) -> None:
        self._rules: dict[str, int] = {}
        self._sources: list[str] = []
        self._source_ids: dict[str, int] = {}

    def _source_id(self, source: str) -> int:
        sid = self._source_ids.get(source)
        if sid is None:
            sid = len(self._sources)
            self._sources.append(source)
            self._source_ids[source] = sid
        return sid

    def add(self, domain: str, source: str) -> bool:
        """Add a rule. Returns ``False`` if it was already present (first source wins)."""
        if domain in self._rules:
            return False
        self._rules[domain] = self._source_id(source)
        return True

    def discard(self, domain: str) -> bool:
        """Remove a rule; returns whether it existed."""
        return self._rules.pop(domain, None) is not None

    def source_of(self, domain: str) -> str | None:
        """The source of an exact rule, or ``None`` if there is no such rule."""
        sid = self._rules.get(domain)
        return None if sid is None else self._sources[sid]

    def match(self, name: str) -> RuleMatch | None:
        """Return the most specific rule covering ``name``, if any."""
        for suffix in iter_suffixes(name):
            sid = self._rules.get(suffix)
            if sid is not None:
                return RuleMatch(suffix, self._sources[sid])
        return None

    def redundant_count(self) -> int:
        """How many rules are already covered by a broader rule in the set."""
        redundant = 0
        for domain in self._rules:
            parent = domain.partition(".")[2]
            for suffix in iter_suffixes(parent):
                if suffix in self._rules:
                    redundant += 1
                    break
        return redundant

    def __contains__(self, domain: object) -> bool:
        return domain in self._rules

    def __len__(self) -> int:
        return len(self._rules)

    def __iter__(self) -> Iterator[str]:
        return iter(self._rules)


class BlocklistManager:
    """Holds the merged block and allow sets built from many sources."""

    def __init__(self) -> None:
        self.blocked = DomainSet()
        self.allowed = DomainSet()
        self.load_stats: list[LoadStats] = []

    def load_lines(
        self, lines: Iterable[str], source: str, force_kind: str | None = None
    ) -> LoadStats:
        """Merge rules from ``lines``. ``force_kind`` treats every rule as block/allow."""
        entries, count, skipped = parse_list(lines)
        stats = LoadStats(source=source, lines=count, entries=len(entries), skipped=skipped)
        for entry in entries:
            kind = force_kind or entry.kind
            target = self.allowed if kind == ALLOW else self.blocked
            if kind == ALLOW:
                stats.allow_rules += 1
            if target.add(entry.domain, source):
                stats.added += 1
            else:
                stats.duplicates += 1
        self.load_stats.append(stats)
        return stats

    def load_file(self, path: Path, source: str, force_kind: str | None = None) -> LoadStats:
        """Load a list file from disk (UTF-8, undecodable bytes replaced)."""
        with open(path, encoding="utf-8", errors="replace") as fh:
            return self.load_lines(fh, source, force_kind)

    def block(self, domain: str, source: str = "user") -> bool:
        return self.blocked.add(domain, source)

    def allow(self, domain: str, source: str = "user") -> bool:
        return self.allowed.add(domain, source)

    def match_block(self, name: str) -> RuleMatch | None:
        return self.blocked.match(name)

    def match_allow(self, name: str) -> RuleMatch | None:
        return self.allowed.match(name)


# --------------------------------------------------------------------------
# User list files and downloads
# --------------------------------------------------------------------------


def read_domain_file(path: Path) -> list[str]:
    """Read a one-domain-per-line file, ignoring comments and invalid lines."""
    if not path.exists():
        return []
    entries, _, _ = parse_list(path.read_text(encoding="utf-8", errors="replace").splitlines())
    return [e.domain for e in entries]


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def add_to_domain_file(path: Path, domain: str) -> bool:
    """Append ``domain`` to a user list file. Returns ``False`` if already present."""
    existing = read_domain_file(path)
    if domain in existing:
        return False
    header = "" if path.exists() else "# Managed by `sinkhole allow/block` and the dashboard.\n"
    current = path.read_text(encoding="utf-8") if path.exists() else ""
    if current and not current.endswith("\n"):
        current += "\n"
    _atomic_write(path, header + current + domain + "\n")
    return True


def remove_from_domain_file(path: Path, domain: str) -> bool:
    """Remove ``domain`` from a user list file. Returns whether it was present."""
    if not path.exists():
        return False
    kept, removed = [], False
    for line in path.read_text(encoding="utf-8").splitlines():
        parsed = parse_line(line)
        if parsed and parsed[0].domain == domain:
            removed = True
            continue
        kept.append(line)
    if removed:
        _atomic_write(path, "\n".join(kept) + "\n")
    return removed


Fetcher = Callable[[str, float], bytes]


def http_fetch(url: str, timeout: float) -> bytes:
    """Download ``url`` with a size cap. Only http(s) URLs are allowed."""
    if not url.lower().startswith(("https://", "http://")):
        raise ValueError(f"refusing non-HTTP URL: {url}")
    # S310: the scheme is restricted to http(s) just above.
    request = urllib.request.Request(url, headers={"User-Agent": "sinkhole-list-updater"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=timeout) as resp:  # noqa: S310
        data: bytes = resp.read(MAX_DOWNLOAD_BYTES + 1)
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise ValueError(f"list larger than {MAX_DOWNLOAD_BYTES} bytes")
    return data


@dataclass
class UpdateResult:
    name: str
    ok: bool
    entries: int = 0
    message: str = ""


def update_lists(
    sources: Sequence[tuple[str, str]],
    dest_dir: Path,
    fetch: Fetcher = http_fetch,
    timeout: float = 30.0,
) -> list[UpdateResult]:
    """Download each ``(name, url)`` into ``dest_dir/<name>.txt``.

    A download that yields no usable rules (an HTML error page, say) is
    rejected so the previous copy stays in place.
    """
    results: list[UpdateResult] = []
    for name, url in sources:
        try:
            raw = fetch(url, timeout)
            text = raw.decode("utf-8", errors="replace")
            entries, _, _ = parse_list(text.splitlines())
            if not entries:
                raise ValueError("download contained no usable rules")
            _atomic_write(dest_dir / f"{name}.txt", text)
            results.append(UpdateResult(name, True, len(entries), url))
        except Exception as exc:  # noqa: BLE001 - report every failure, keep going
            log.warning("update of %s failed: %s", name, exc)
            results.append(UpdateResult(name, False, 0, str(exc)))
    return results
