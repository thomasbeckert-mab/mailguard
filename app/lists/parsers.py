"""Einlesen externer Listen: TXT, CSV, JSON und der Export von mailguard selbst.

Parser sind tolerant: kaputte Zeilen werden gezählt und übersprungen, nie geraten.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field

from app.i18n import _

FORMATS = ("txt", "csv", "json", "mailguard")
MAILGUARD_FORMAT = "mailguard-lists"
MAX_VALUE = 500

_VALUE_KEYS = ("value", "entry", "eintrag", "domain", "address", "adresse", "email", "e-mail", "mail", "pattern")


class ParseError(Exception):
    pass


@dataclass
class ParsedEntry:
    value: str
    type: str | None = None  # address|domain|wildcard|regex|subject|header
    kind: str | None = None  # white|black
    comment: str | None = None
    header_name: str | None = None
    match_mode: str | None = None


@dataclass
class ParseResult:
    entries: list[ParsedEntry] = field(default_factory=list)
    skipped: int = 0
    errors: list[str] = field(default_factory=list)

    def error(self, msg: str) -> None:
        self.skipped += 1
        if len(self.errors) < 20:
            self.errors.append(msg)


def decode_bytes(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if b"\x00" in data[:1000]:
        raise ParseError(_("Binärdatei – keine Textliste"))
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def detect_format(data: bytes | str, filename: str | None = None) -> str:
    name = (filename or "").lower()
    for ext, fmt in ((".json", "json"), (".csv", "csv"), (".txt", "txt"), (".conf", "txt"), (".list", "txt")):
        if name.endswith(ext):
            fmt_found = fmt
            break
    else:
        fmt_found = None
    text = data if isinstance(data, str) else decode_bytes(data[:4096])
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        return "json"
    return fmt_found or "txt"


def _clean(value: str) -> str:
    return value.strip().strip('"').strip("'").strip()


def parse_txt(text: str) -> ParseResult:
    res = ParseResult()
    for no, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith(("#", ";", "//", "!")):
            continue
        comment = None
        m = re.search(r"\s+#\s?(.*)$", line)
        if m:
            comment = m.group(1).strip() or None
            line = line[: m.start()].strip()
        parts = line.split()
        if len(parts) == 2:
            # hosts-Format: "0.0.0.0 domain.tld"
            try:
                ipaddress.ip_address(parts[0])
                line = parts[1]
            except ValueError:
                res.error(f"Zeile {no}: mehrere Werte")
                continue
        elif len(parts) > 2:
            res.error(f"Zeile {no}: mehrere Werte")
            continue
        value = _clean(line)
        if not value or len(value) > MAX_VALUE:
            res.error(f"Zeile {no}: ungültiger Wert")
            continue
        res.entries.append(ParsedEntry(value=value, comment=comment))
    return res


def parse_csv(text: str) -> ParseResult:
    res = ParseResult()
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    rows = [r for r in rows if any(c.strip() for c in r)]
    if not rows:
        return res
    header = [c.strip().lower() for c in rows[0]]
    idx_value = next((header.index(k) for k in _VALUE_KEYS if k in header), None)
    has_header = idx_value is not None or any(k in header for k in ("type", "typ", "kind", "liste", "comment"))
    if has_header and idx_value is None:
        raise ParseError(_("CSV: keine Spalte für den Wert gefunden (erwartet z. B. 'value' oder 'domain')"))
    idx = {k: (header.index(k) if k in header else None) for k in ("type", "typ", "kind", "liste", "comment", "kommentar", "header_name", "match_mode")}
    body = rows[1:] if has_header else rows
    start = 2 if has_header else 1
    for no, row in enumerate(body, start):
        if row and row[0].lstrip().startswith("#"):
            continue

        def col(*names: str) -> str | None:
            for n in names:
                i = idx.get(n)
                if i is not None and i < len(row) and row[i].strip():
                    return row[i].strip()
            return None

        raw = row[idx_value if has_header else 0] if (idx_value if has_header else 0) < len(row) else ""
        value = _clean(raw)
        if not value or len(value) > MAX_VALUE:
            res.error(f"Zeile {no}: kein Wert")
            continue
        res.entries.append(
            ParsedEntry(
                value=value,
                type=(col("type", "typ") or None),
                kind=_kind(col("kind", "liste")),
                comment=col("comment", "kommentar"),
                header_name=col("header_name"),
                match_mode=col("match_mode"),
            )
        )
    return res


def _kind(value: str | None) -> str | None:
    if not value:
        return None
    v = value.strip().lower()
    if v in ("white", "whitelist", "weiß", "weiss", "allow", "allowlist"):
        return "white"
    if v in ("black", "blacklist", "schwarz", "block", "blocklist", "deny"):
        return "black"
    return None


def _entry_from_obj(obj: dict, res: ParseResult, pos: int) -> ParsedEntry | None:
    value = next((obj[k] for k in _VALUE_KEYS if isinstance(obj.get(k), str)), None)
    if not value or len(value) > MAX_VALUE:
        res.error(f"Eintrag {pos}: kein Wert")
        return None
    return ParsedEntry(
        value=value.strip(),
        type=obj.get("type") if isinstance(obj.get("type"), str) else None,
        kind=_kind(obj.get("kind") if isinstance(obj.get("kind"), str) else None),
        comment=obj.get("comment") if isinstance(obj.get("comment"), str) else None,
        header_name=obj.get("header_name") if isinstance(obj.get("header_name"), str) else None,
        match_mode=obj.get("match_mode") if isinstance(obj.get("match_mode"), str) else None,
    )


def parse_json(text: str) -> ParseResult:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(_("Ungültiges JSON: %(msg)s (Zeile %(lineno)s)", msg=exc.msg, lineno=exc.lineno)) from None
    res = ParseResult()
    if isinstance(data, dict):
        if data.get("format") == MAILGUARD_FORMAT:
            items = data.get("rules", [])
        else:
            items = next((data[k] for k in ("entries", "rules", "domains", "addresses", "list", "items")
                          if isinstance(data.get(k), list)), None)
            if items is None:
                raise ParseError(_("JSON: keine Liste gefunden (erwartet ein Array oder 'entries')"))
    elif isinstance(data, list):
        items = data
    else:
        raise ParseError(_("JSON: erwartet ein Array oder Objekt"))
    for pos, item in enumerate(items, 1):
        if isinstance(item, str):
            v = item.strip()
            if not v or len(v) > MAX_VALUE:
                res.error(f"Eintrag {pos}: ungültiger Wert")
                continue
            res.entries.append(ParsedEntry(value=v))
        elif isinstance(item, dict):
            e = _entry_from_obj(item, res, pos)
            if e:
                res.entries.append(e)
        else:
            res.error(f"Eintrag {pos}: unbekannter Typ")
    return res


def parse(data: bytes | str, fmt: str | None = None, filename: str | None = None) -> ParseResult:
    text = data if isinstance(data, str) else decode_bytes(data)
    fmt = (fmt or "").lower() or detect_format(text, filename)
    if fmt == "txt":
        return parse_txt(text)
    if fmt == "csv":
        return parse_csv(text)
    if fmt in ("json", "mailguard"):
        return parse_json(text)
    raise ParseError(_("Unbekanntes Format: %(fmt)s", fmt=fmt))
