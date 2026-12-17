"""TOML loading: ``tomllib`` on Python 3.11+, a small fallback parser on 3.9/3.10.

The fallback supports the subset sinkhole's config uses: comments, ``[table]``
and ``[[array.of.tables]]`` headers, dotted keys, basic and literal strings,
integers, floats, booleans and (multi-line) arrays of those. Inline tables,
dates and multi-line strings are rejected with a clear error rather than
mis-parsed.
"""

from __future__ import annotations

import sys
from typing import Any

if sys.version_info >= (3, 11):  # pragma: no cover - depends on interpreter version
    import tomllib as _tomllib
else:  # pragma: no cover
    _tomllib = None


class TomlError(ValueError):
    """Raised for syntax the fallback parser does not understand."""


def loads(text: str) -> dict[str, Any]:
    """Parse TOML text into a dict."""
    if _tomllib is not None:
        try:
            return _tomllib.loads(text)
        except _tomllib.TOMLDecodeError as exc:
            raise TomlError(str(exc)) from exc
    return mini_loads(text)


# --------------------------------------------------------------------------
# Fallback parser
# --------------------------------------------------------------------------

_ESCAPES = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}


def _strip_comment(line: str) -> str:
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#":
            return line[:i]
        i += 1
    return line


def _bracket_depth(text: str) -> int:
    depth, quote, i = 0, None, 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        i += 1
    return depth


def _split_key(key: str, lineno: int) -> list[str]:
    parts = []
    for part in key.split("."):
        part = part.strip()
        if len(part) >= 2 and part[0] == part[-1] and part[0] in "\"'":
            part = part[1:-1]
        if not part:
            raise TomlError(f"line {lineno}: empty key")
        parts.append(part)
    return parts


class _ValueParser:
    def __init__(self, text: str, lineno: int):
        self.text = text
        self.pos = 0
        self.lineno = lineno

    def error(self, msg: str) -> TomlError:
        return TomlError(f"line {self.lineno}: {msg}")

    def skip_ws(self) -> None:
        while self.pos < len(self.text) and self.text[self.pos] in " \t\r\n":
            self.pos += 1

    def parse(self) -> Any:
        value = self.value()
        self.skip_ws()
        if self.pos != len(self.text):
            raise self.error(f"unexpected trailing text {self.text[self.pos :]!r}")
        return value

    def value(self) -> Any:
        self.skip_ws()
        if self.pos >= len(self.text):
            raise self.error("missing value")
        ch = self.text[self.pos]
        if ch == '"':
            return self.basic_string()
        if ch == "'":
            end = self.text.find("'", self.pos + 1)
            if end == -1:
                raise self.error("unterminated literal string")
            value = self.text[self.pos + 1 : end]
            self.pos = end + 1
            return value
        if ch == "[":
            return self.array()
        if ch == "{":
            raise self.error("inline tables are not supported by the fallback parser")
        return self.scalar()

    def basic_string(self) -> str:
        if self.text.startswith('"""', self.pos):
            raise self.error("multi-line strings are not supported by the fallback parser")
        self.pos += 1
        out: list[str] = []
        while self.pos < len(self.text):
            ch = self.text[self.pos]
            if ch == '"':
                self.pos += 1
                return "".join(out)
            if ch == "\\":
                nxt = self.text[self.pos + 1 : self.pos + 2]
                if nxt in _ESCAPES:
                    out.append(_ESCAPES[nxt])
                    self.pos += 2
                    continue
                if nxt in ("u", "U"):
                    width = 4 if nxt == "u" else 8
                    digits = self.text[self.pos + 2 : self.pos + 2 + width]
                    try:
                        if len(digits) != width:
                            raise ValueError(digits)
                        out.append(chr(int(digits, 16)))
                    except (ValueError, OverflowError):
                        raise self.error(f"bad unicode escape \\{nxt}{digits}") from None
                    self.pos += 2 + width
                    continue
                raise self.error(f"bad escape \\{nxt}")
            out.append(ch)
            self.pos += 1
        raise self.error("unterminated string")

    def array(self) -> list[Any]:
        self.pos += 1
        items: list[Any] = []
        while True:
            self.skip_ws()
            if self.pos >= len(self.text):
                raise self.error("unterminated array")
            if self.text[self.pos] == "]":
                self.pos += 1
                return items
            items.append(self.value())
            self.skip_ws()
            if self.pos < len(self.text) and self.text[self.pos] == ",":
                self.pos += 1
            elif self.pos < len(self.text) and self.text[self.pos] == "]":
                continue
            else:
                raise self.error("expected ',' or ']' in array")

    def scalar(self) -> Any:
        start = self.pos
        while self.pos < len(self.text) and self.text[self.pos] not in ",] \t\r\n":
            self.pos += 1
        word = self.text[start : self.pos]
        if word == "true":
            return True
        if word == "false":
            return False
        cleaned = word.replace("_", "")
        try:
            if cleaned.lower().startswith(("0x", "-0x", "+0x")):
                return int(cleaned, 16)
            return int(cleaned)
        except ValueError:
            pass
        try:
            return float(cleaned)
        except ValueError:
            raise self.error(f"unsupported value {word!r}") from None


def _descend(root: dict[str, Any], keys: list[str], lineno: int) -> dict[str, Any]:
    node = root
    for key in keys:
        child = node.setdefault(key, {})
        if isinstance(child, list):
            if not child or not isinstance(child[-1], dict):
                raise TomlError(f"line {lineno}: {key!r} is not a table")
            child = child[-1]
        if not isinstance(child, dict):
            raise TomlError(f"line {lineno}: {key!r} is not a table")
        node = child
    return node


def mini_loads(text: str) -> dict[str, Any]:
    """Parse the supported TOML subset (see module docstring)."""
    root: dict[str, Any] = {}
    current = root
    lines: list[tuple[int, str]] = list(enumerate(text.splitlines(), start=1))
    i = 0
    while i < len(lines):
        lineno, raw = lines[i]
        i += 1
        line = _strip_comment(raw).strip()
        if not line:
            continue
        if line.startswith("[["):
            if not line.endswith("]]"):
                raise TomlError(f"line {lineno}: malformed array-of-tables header")
            keys = _split_key(line[2:-2], lineno)
            parent = _descend(root, keys[:-1], lineno)
            arr = parent.setdefault(keys[-1], [])
            if not isinstance(arr, list):
                raise TomlError(f"line {lineno}: {keys[-1]!r} already defined as a table")
            current = {}
            arr.append(current)
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                raise TomlError(f"line {lineno}: malformed table header")
            current = _descend(root, _split_key(line[1:-1], lineno), lineno)
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise TomlError(f"line {lineno}: expected key = value")
        value = value.strip()
        while _bracket_depth(value) > 0:
            if i >= len(lines):
                raise TomlError(f"line {lineno}: unterminated array")
            value += " " + _strip_comment(lines[i][1]).strip()
            i += 1
        keys = _split_key(key, lineno)
        target = _descend(current, keys[:-1], lineno)
        if keys[-1] in target:
            raise TomlError(f"line {lineno}: duplicate key {keys[-1]!r}")
        target[keys[-1]] = _ValueParser(value, lineno).parse()
    return root
