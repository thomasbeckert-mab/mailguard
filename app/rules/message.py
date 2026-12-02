"""Aus Roh-Headern eine einheitliche, robuste Nachrichtensicht machen."""
from __future__ import annotations

import email
import re
from dataclasses import dataclass, field
from email.header import decode_header, make_header
from email.policy import compat32
from email.utils import getaddresses, parseaddr
from typing import Awaitable, Callable

MAX_HEADER_VALUE = 8000  # schützt Regex-Regeln vor riesigen Headern


def decode_value(value: str | None) -> str:
    if value is None:
        return ""
    try:
        text = str(make_header(decode_header(value)))
    except Exception:  # noqa: BLE001 – kaputte Kodierung: Rohwert behalten
        text = value
    return re.sub(r"\s+", " ", text.replace("\r", " ").replace("\n", " ")).strip()


def normalize_address(addr: str | None) -> str:
    addr = (addr or "").strip().strip("<>").strip().lower()
    return addr if "@" in addr else ""


def domain_of(addr: str | None) -> str:
    addr = normalize_address(addr)
    if not addr:
        return ""
    return normalize_domain(addr.rsplit("@", 1)[1])


def normalize_domain(domain: str | None) -> str:
    d = (domain or "").strip().strip(".").lower()
    d = d.strip("[]")
    if not d:
        return ""
    # IDN in Punycode umwandeln, damit Listen (ASCII) und Mails gleich verglichen werden
    if any(ord(c) > 127 for c in d):
        try:
            d = d.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    return d


@dataclass
class ParsedMessage:
    headers: list[tuple[str, str]]  # (Name, Rohwert) in Original-Reihenfolge (oben = zuletzt hinzugefügt)
    from_name: str = ""
    from_addr: str = ""
    from_domain: str = ""
    envelope_from: str = ""
    envelope_domain: str = ""
    reply_to: str = ""
    subject: str = ""
    message_id: str = ""
    multiple_from: bool = False
    uid: int | None = None
    folder: str | None = None
    internal_date: object | None = None
    attachments: list | None = None  # app.imap.bodystructure.Attachment; None = Struktur unbekannt
    _decoded: dict[str, list[str]] = field(default_factory=dict, repr=False)
    body_loader: Callable[[], Awaitable[str]] | None = field(default=None, repr=False)

    def get_all(self, name: str, decoded: bool = True) -> list[str]:
        key = name.lower()
        if decoded:
            if key not in self._decoded:
                self._decoded[key] = [decode_value(v)[:MAX_HEADER_VALUE] for n, v in self.headers if n.lower() == key]
            return self._decoded[key]
        return [v for n, v in self.headers if n.lower() == key]

    def get(self, name: str, default: str = "") -> str:
        values = self.get_all(name)
        return values[0] if values else default

    @property
    def sender_domains(self) -> list[str]:
        """From-Domain und Envelope-Domain (ohne Duplikate) – z. B. für RHSBL."""
        out: list[str] = []
        for d in (self.from_domain, self.envelope_domain):
            if d and d not in out:
                out.append(d)
        return out


def _split_headers(raw: bytes | str) -> list[tuple[str, str]]:
    if isinstance(raw, bytes):
        # Nur den Header-Teil verwenden
        for sep in (b"\r\n\r\n", b"\n\n"):
            idx = raw.find(sep)
            if idx != -1:
                raw = raw[: idx + len(sep)]
                break
        # 8-Bit-Header (SMTPUTF8) sind UTF-8; ältere Mailer schicken Latin-1
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1")
    else:
        text = raw
        for sep in ("\r\n\r\n", "\n\n"):
            idx = text.find(sep)
            if idx != -1:
                text = text[: idx + len(sep)]
                break
    msg = email.message_from_string(text, policy=compat32)
    out: list[tuple[str, str]] = []
    for name, value in msg.items():
        if isinstance(value, email.header.Header):
            value = str(value)
        out.append((name, str(value)))
    return out


def parse_headers(raw: bytes | str, uid: int | None = None, folder: str | None = None) -> ParsedMessage:
    headers = _split_headers(raw)
    msg = ParsedMessage(headers=headers, uid=uid, folder=folder)

    from_values = msg.get_all("From", decoded=False)
    addrs = getaddresses(from_values) if from_values else []
    addrs = [(n, a) for n, a in addrs if a]
    if addrs:
        name, addr = addrs[0]
        msg.from_name = decode_value(name)
        msg.from_addr = normalize_address(addr)
        msg.from_domain = domain_of(msg.from_addr)
        msg.multiple_from = len(addrs) > 1 or len(from_values) > 1
    elif from_values:
        msg.from_name = decode_value(from_values[0])

    rp = msg.get("Return-Path")
    if rp:
        msg.envelope_from = normalize_address(parseaddr(rp)[1] or rp)
        msg.envelope_domain = domain_of(msg.envelope_from)

    reply = msg.get_all("Reply-To", decoded=False)
    if reply:
        msg.reply_to = normalize_address(parseaddr(reply[0])[1])

    msg.subject = msg.get("Subject")
    msg.message_id = msg.get("Message-ID").strip()
    return msg
