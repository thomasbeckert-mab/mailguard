"""Mailtext für Regeln, die ihn brauchen (z. B. URIBL): Header + TEXT zusammensetzen und dekodieren."""
from __future__ import annotations

import email
from email.policy import compat32

MAX_TEXT_CHARS = 500_000


def decode_text(header: bytes, body: bytes) -> str:
    """Dekodiert text/plain- und text/html-Teile (quoted-printable, base64, Zeichensätze)."""
    if not body:
        return ""
    sep = b"" if header.endswith((b"\r\n\r\n", b"\n\n")) else b"\r\n\r\n"
    try:
        msg = email.message_from_bytes(header + sep + body, policy=compat32)
    except Exception:  # noqa: BLE001
        return body.decode("utf-8", "replace")[:MAX_TEXT_CHARS]
    parts: list[str] = []
    size = 0
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            raw = part.get_payload()
            payload = raw.encode("utf-8", "replace") if isinstance(raw, str) else b""
        charset = part.get_content_charset() or "utf-8"
        try:
            text = payload.decode(charset, "replace")
        except LookupError:
            text = payload.decode("utf-8", "replace")
        parts.append(text)
        size += len(text)
        if size > MAX_TEXT_CHARS:
            break
    if not parts:  # z. B. abgeschnittene Multiparts: Rohtext verwenden
        return body.decode("utf-8", "replace")[:MAX_TEXT_CHARS]
    return "\n".join(parts)[:MAX_TEXT_CHARS]
