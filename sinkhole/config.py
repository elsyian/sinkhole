"""Configuration loading and validation.

Config is TOML (see ``config/sinkhole.toml``). Relative paths inside the file
are resolved against the directory containing the config file, so the example
config works straight from a git checkout and the installed copy works from
``/etc/sinkhole``. Unknown keys are an error: a typo in a security tool's
config should fail loudly, not be silently ignored.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from .detector import DEFAULT_IGNORE_SUFFIXES, DEFAULT_SUSPICIOUS_TLDS, DetectorSettings
from .schedule import QuietHoursRule
from .tomlcompat import TomlError, loads
from .upstream import Upstream

DEFAULT_CONFIG_PATHS = (
    Path("/etc/sinkhole/sinkhole.toml"),
    Path("config/sinkhole.toml"),
)
BLOCK_MODES = ("null", "nxdomain")


class ConfigError(ValueError):
    """Invalid configuration."""


@dataclass
class DNSSettings:
    # All interfaces is the norm for a LAN resolver; [dns] allowed_clients
    # decides who actually gets answers.
    bind: str = "0.0.0.0"  # noqa: S104
    port: int = 53
    tcp: bool = True
    block_mode: str = "null"
    block_ttl: int = 60
    upstreams: list[str] = field(default_factory=lambda: ["1.1.1.1", "9.9.9.9"])
    upstream_timeout: float = 2.0
    cache_size: int = 10_000
    cache_max_ttl: int = 86_400
    cache_min_ttl: int = 0
    negative_ttl: int = 300
    workers: int = 32


@dataclass
class DashboardSettings:
    enabled: bool = True
    bind: str = "127.0.0.1"
    port: int = 8053
    admin_token: str = ""


@dataclass
class LogSettings:
    database: str = "queries.db"
    retention_days: int = 7
    log_queries: bool = True


@dataclass
class BlocklistSource:
    """A blocklist: either a local ``path`` or a downloadable ``url`` (cached in data_dir)."""

    name: str
    url: str | None = None
    path: Path | None = None

    def local_path(self, lists_dir: Path) -> Path:
        return self.path if self.path is not None else lists_dir / f"{self.name}.txt"


@dataclass
class Config:
    data_dir: Path
    dns: DNSSettings = field(default_factory=DNSSettings)
    dashboard: DashboardSettings = field(default_factory=DashboardSettings)
    log: LogSettings = field(default_factory=LogSettings)
    detector: DetectorSettings = field(default_factory=DetectorSettings)
    blocklists: list[BlocklistSource] = field(default_factory=list)
    allowlist: list[str] = field(default_factory=list)
    categories: dict[str, list[Path]] = field(default_factory=dict)
    quiet_hours: list[QuietHoursRule] = field(default_factory=list)
    source_path: Path | None = None

    @property
    def lists_dir(self) -> Path:
        return self.data_dir / "lists"

    @property
    def user_allow_path(self) -> Path:
        return self.data_dir / "allow.txt"

    @property
    def user_block_path(self) -> Path:
        return self.data_dir / "block.txt"

    @property
    def database_path(self) -> Path:
        db = Path(self.log.database)
        return db if db.is_absolute() else self.data_dir / db


def _fill(cls: Any, data: dict[str, Any], section: str) -> Any:
    """Instantiate dataclass ``cls`` from ``data``, rejecting unknown keys and bad types."""
    known = {f.name: f for f in fields(cls)}
    unknown = set(data) - set(known)
    if unknown:
        raise ConfigError(f"[{section}] unknown keys: {', '.join(sorted(unknown))}")
    defaults = cls()
    kwargs = {}
    for key, value in data.items():
        default = getattr(defaults, key)
        if isinstance(default, bool):
            if not isinstance(value, bool):
                raise ConfigError(f"[{section}] {key} must be true/false")
        elif isinstance(default, float):
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise ConfigError(f"[{section}] {key} must be a number")
            value = float(value)
        elif isinstance(default, int):
            if not isinstance(value, int) or isinstance(value, bool):
                raise ConfigError(f"[{section}] {key} must be an integer")
        elif isinstance(default, str):
            if not isinstance(value, str):
                raise ConfigError(f"[{section}] {key} must be a string")
        elif isinstance(default, (list, tuple)) and not isinstance(value, list):
            raise ConfigError(f"[{section}] {key} must be a list")
        kwargs[key] = value
    return cls(**kwargs)


def parse_config(data: dict[str, Any], base_dir: Path, source_path: Path | None = None) -> Config:
    """Build a :class:`Config` from an already-parsed TOML dict."""
    allowed_top = {
        "data_dir",
        "dns",
        "dashboard",
        "log",
        "detector",
        "blocklist",
        "allowlist",
        "categories",
        "quiet_hours",
    }
    unknown = set(data) - allowed_top
    if unknown:
        raise ConfigError(f"unknown top-level keys: {', '.join(sorted(unknown))}")

    def resolve(p: str) -> Path:
        path = Path(os.path.expanduser(p))
        return path if path.is_absolute() else (base_dir / path).resolve()

    cfg = Config(data_dir=resolve(str(data.get("data_dir", "data"))), source_path=source_path)
    cfg.dns = _fill(DNSSettings, data.get("dns", {}), "dns")
    cfg.dashboard = _fill(DashboardSettings, data.get("dashboard", {}), "dashboard")
    cfg.log = _fill(LogSettings, data.get("log", {}), "log")
    detector = dict(data.get("detector", {}))
    detector.setdefault("suspicious_tlds", list(DEFAULT_SUSPICIOUS_TLDS))
    detector.setdefault("ignore_suffixes", list(DEFAULT_IGNORE_SUFFIXES))
    cfg.detector = _fill(DetectorSettings, detector, "detector")

    if cfg.dns.block_mode not in BLOCK_MODES:
        raise ConfigError(f"[dns] block_mode must be one of {BLOCK_MODES}")
    if not cfg.dns.upstreams:
        raise ConfigError("[dns] upstreams must list at least one resolver")
    for spec in cfg.dns.upstreams:
        try:
            Upstream.parse(spec)
        except ValueError as exc:
            raise ConfigError(f"[dns] bad upstream {spec!r}: {exc}") from exc
    for port, name in ((cfg.dns.port, "dns"), (cfg.dashboard.port, "dashboard")):
        if not 0 <= port <= 65535:
            raise ConfigError(f"[{name}] port out of range")

    seen_names = set()
    for item in data.get("blocklist", []):
        if not isinstance(item, dict) or "name" not in item:
            raise ConfigError("each [[blocklist]] needs a name")
        extra = set(item) - {"name", "url", "path"}
        if extra:
            raise ConfigError(f"[[blocklist]] unknown keys: {sorted(extra)}")
        if ("url" in item) == ("path" in item):
            raise ConfigError(f"blocklist {item['name']!r}: give exactly one of url or path")
        name = str(item["name"])
        if name in seen_names or not name.replace("-", "").replace("_", "").isalnum():
            raise ConfigError(f"blocklist name {name!r} must be unique and alphanumeric/-/_")
        seen_names.add(name)
        cfg.blocklists.append(
            BlocklistSource(
                name, item.get("url"), resolve(item["path"]) if "path" in item else None
            )
        )

    allow = data.get("allowlist", {})
    extra = set(allow) - {"domains"}
    if extra:
        raise ConfigError(f"[allowlist] unknown keys: {sorted(extra)}")
    cfg.allowlist = [str(d) for d in allow.get("domains", [])]

    for name, paths in data.get("categories", {}).items():
        if isinstance(paths, str):
            paths = [paths]
        cfg.categories[name] = [resolve(p) for p in paths]

    for rule in data.get("quiet_hours", []):
        try:
            parsed = QuietHoursRule.from_config(rule)
        except (KeyError, ValueError) as exc:
            raise ConfigError(f"bad [[quiet_hours]] rule: {exc}") from exc
        if parsed.category not in cfg.categories:
            raise ConfigError(
                f"quiet_hours rule {parsed.name!r} uses unknown category {parsed.category!r}"
            )
        cfg.quiet_hours.append(parsed)
    return cfg


def load_config(path: Path) -> Config:
    """Read and validate a TOML config file."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc
    try:
        data = loads(text)
    except TomlError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    return parse_config(data, path.resolve().parent, path)


def find_config(explicit: str | None = None) -> Path:
    """Pick the config file: ``--config``, then ``$SINKHOLE_CONFIG``, then defaults."""
    if explicit:
        return Path(explicit)
    env = os.environ.get("SINKHOLE_CONFIG")
    if env:
        return Path(env)
    for candidate in DEFAULT_CONFIG_PATHS:
        if candidate.exists():
            return candidate
    raise ConfigError(
        "no config file found; pass --config, set SINKHOLE_CONFIG, or create /etc/sinkhole/sinkhole.toml"
    )
