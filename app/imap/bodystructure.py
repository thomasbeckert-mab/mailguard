"""Anhänge aus der IMAP-BODYSTRUCTURE – ohne den Inhalt zu laden.

``parse()`` macht aus der von imapclient gelieferten Struktur eine flache Liste der Teile mit Dateinamen,
Typ, Kodierung, Größe und IMAP-Teilnummer (``1``, ``2.1`` …). ``from_message()`` liefert dasselbe aus einer
vollständigen Mail (Regeltester, Tests), ``to_bodydata()`` baut daraus die BODYSTRUCTURE-Antwort (Test-Server).
"""
from __future__ import annotations

import base64
import email
import email.message
import email.policy
from dataclasses import dataclass
from email.header import decode_header, make_header
from typing import Any
from urllib.parse import unquote


@dataclass
class Attachment:
    part: str  # IMAP-Teilnummer, z. B. "2" oder "1.2"
    ctype: str  # "application/zip"
    filename: str | None
    encoding: str  # "base64", "7bit" …
    size: int = 0
    encrypted: bool | None = None  # nur für ZIP ermittelt (Kopf des Teils), sonst None

    @property
    def extension(self) -> str:
        name = (self.filename or "").strip().rstrip(".").lower()
        return name.rsplit(".", 1)[1] if "." in name else ""


def _s(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bytes):
        try:
            return v.decode("utf-8")
        except UnicodeDecodeError:
            return v.decode("latin-1")
    return str(v)


def _decode_name(raw: str) -> str:
    if "=?" in raw:
        try:
            return str(make_header(decode_header(raw)))
        except Exception:  # noqa: BLE001 – kaputte Kodierung: Rohwert
            return raw
    return raw


def _params(value: Any) -> dict[str, str]:
    """(b"NAME", b"x.zip", b"CHARSET", b"utf-8") -> {"name": "x.zip", ...} inkl. RFC 2231 (name*=utf-8''…)."""
    out: dict[str, str] = {}
    if not isinstance(value, (tuple, list)):
        return out
    items = list(value)
    for i in range(0, len(items) - 1, 2):
        key, val = _s(items[i]).lower(), _s(items[i + 1])
        if key.endswith("*"):  # RFC 2231: charset'lang'%XX…
            key = key.rstrip("*")
            if "''" in val:
                charset, _, enc = val.partition("''")
                try:
                    val = unquote(enc, encoding=charset or "utf-8", errors="replace")
                except LookupError:
                    val = unquote(enc)
        out.setdefault(key, _decode_name(val))
    return out


def _leaf(node: Any, part: str) -> Attachment:
    ctype = f"{_s(node[0]).lower()}/{_s(node[1]).lower()}"
    params = _params(node[2])
    encoding = _s(node[5]).lower()
    size = node[6] if len(node) > 6 and isinstance(node[6], int) else 0
    if ctype.startswith("text/"):
        disp_idx = 9
    elif ctype == "message/rfc822":
        disp_idx = 11
    else:
        disp_idx = 8
    filename = None
    if len(node) > disp_idx and isinstance(node[disp_idx], (tuple, list)) and len(node[disp_idx]) >= 2:
        filename = _params(node[disp_idx][1]).get("filename")
    filename = filename or params.get("name")
    return Attachment(part, ctype, filename, encoding, size)


def parse(structure: Any) -> list[Attachment]:
    """Alle Blätter der Struktur (Text, HTML, Anhänge) mit Teilnummer."""
    out: list[Attachment] = []

    def walk(node: Any, prefix: str) -> None:
        if node is None:
            return
        multipart = getattr(node, "is_multipart", None)
        if multipart is None:
            multipart = isinstance(node, (tuple, list)) and node and isinstance(node[0], list)
        if multipart:
            for i, child in enumerate(node[0], 1):
                walk(child, f"{prefix}.{i}" if prefix else str(i))
        elif isinstance(node, (tuple, list)) and len(node) >= 7:
            out.append(_leaf(node, prefix or "1"))

    try:
        walk(structure, "")
    except (IndexError, TypeError, ValueError):
        return out
    return out


def attachments(parts: list[Attachment]) -> list[Attachment]:
    """Nur echte Anhänge: Teile mit Dateinamen (Text-/HTML-Körper ohne Namen zählen nicht)."""
    return [p for p in parts if p.filename]


# ------------------------------------------------------------------ verschlüsselte ZIPs


def zip_encrypted(head: bytes, encoding: str) -> bool | None:
    """Kopf eines ZIP-Teils (wie vom Server geliefert) prüfen: Bit 0 des Flag-Felds = verschlüsselt."""
    data = head
    if encoding == "base64":
        cleaned = b"".join(head.split())
        cleaned = cleaned[: len(cleaned) - len(cleaned) % 4]
        try:
            data = base64.b64decode(cleaned, validate=False)
        except (ValueError, TypeError):
            return None
    if len(data) < 8 or data[:4] != b"PK\x03\x04":
        return None
    return bool(data[6] & 0x01)


# ------------------------------------------------------------------ aus einer ganzen Mail


def _numbered(msg: email.message.Message, prefix: str = ""):
    if msg.is_multipart():
        for i, sub in enumerate(msg.get_payload(), 1):
            yield from _numbered(sub, f"{prefix}.{i}" if prefix else str(i))
    else:
        yield (prefix or "1"), msg


def from_message(raw: bytes | str | email.message.Message) -> list[Attachment]:
    msg = raw if isinstance(raw, email.message.Message) else (
        email.message_from_bytes(raw, policy=email.policy.compat32) if isinstance(raw, bytes)
        else email.message_from_string(raw, policy=email.policy.compat32))
    out = []
    for part, sub in _numbered(msg):
        name = sub.get_filename()
        payload = sub.get_payload(decode=False) or ""
        enc = (sub.get("Content-Transfer-Encoding") or "7bit").strip().lower()
        att = Attachment(part, sub.get_content_type(), _decode_name(name) if name else None, enc,
                         len(payload) if isinstance(payload, str) else 0)
        if att.extension == "zip" or att.ctype in ("application/zip", "application/x-zip-compressed"):
            att.encrypted = zip_encrypted(payload.encode() if isinstance(payload, str) else b"", enc)
        out.append(att)
    return out


def part_payload(raw: bytes, part: str) -> bytes:
    """Rohinhalt (noch kodiert) eines Teils – für den Test-Server (BODY.PEEK[<teil>])."""
    msg = email.message_from_bytes(raw, policy=email.policy.compat32)
    for num, sub in _numbered(msg):
        if num == part:
            payload = sub.get_payload(decode=False)
            return payload.encode() if isinstance(payload, str) else b""
    return b""


def to_bodydata(raw: bytes):
    """BODYSTRUCTURE wie imapclient sie liefert (für den Test-Server)."""
    from imapclient.response_types import BodyData

    def node(msg: email.message.Message):
        if msg.is_multipart():
            return BodyData([[node(s) for s in msg.get_payload()], msg.get_content_subtype().upper().encode(),
                             None, None, None, None])
        maintype, subtype = msg.get_content_maintype().upper().encode(), msg.get_content_subtype().upper().encode()
        params = []
        for k, v in msg.get_params(header="content-type", unquote=True)[1:] if msg.get_params() else []:
            params += [k.upper().encode(), str(v).encode()]
        enc = (msg.get("Content-Transfer-Encoding") or "7BIT").upper().encode()
        payload = msg.get_payload(decode=False) or ""
        size = len(payload)
        fname = msg.get_param("filename", header="content-disposition")
        disp_type = (msg.get("Content-Disposition") or "").split(";")[0].strip().upper().encode() or None
        disp = (disp_type, (b"FILENAME", str(fname).encode())) if fname else ((disp_type, None) if disp_type else None)
        base = [maintype, subtype, tuple(params) or None, None, None, enc, size]
        if maintype == b"TEXT":
            return tuple(base + [payload.count("\n"), None, disp, None, None])
        return tuple(base + [None, disp, None, None])

    msg = email.message_from_bytes(raw, policy=email.policy.compat32)
    return node(msg)
