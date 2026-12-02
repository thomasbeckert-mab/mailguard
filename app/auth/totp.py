"""Zwei-Faktor-Anmeldung per TOTP (RFC 6238: SHA-1, 6 Ziffern, 30 Sekunden).

Wiederherstellungscodes werden nur als SHA-256 gespeichert (sie sind zufällig und lang genug,
ein langsamer Passwort-Hash ist nicht nötig) und sind jeweils einmal gültig.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import secrets
import struct
import time
from urllib.parse import quote, urlencode

STEP = 30
DIGITS = 6
WINDOW = 1  # ein Zeitfenster vor und zurück (Uhrenabweichung)
RECOVERY_CODES = 10


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    s = secret.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** DIGITS).zfill(DIGITS)


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // STEP)


def verify(secret: str, code: str, last_step: int | None = None, now: float | None = None) -> int | None:
    """Gültiges Zeitfenster zurückgeben (zum Speichern gegen Wiederverwendung) oder None."""
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(code) != DIGITS:
        return None
    base = current_step(now)
    for step in range(base - WINDOW, base + WINDOW + 1):
        if last_step is not None and step <= last_step:
            continue  # schon benutzt (oder älter): kein Replay
        if hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def provisioning_uri(secret: str, account: str, issuer: str = "mailguard") -> str:
    label = quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?" + urlencode({"secret": secret, "issuer": issuer, "digits": DIGITS,
                                                   "period": STEP})


def qr_svg(uri: str) -> str:
    """QR-Code als SVG-Markup (für die Einrichtungsseite)."""
    import segno

    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", scale=5, border=4, dark="#0b1020", light="#ffffff", omitsize=True,
                                    xmldecl=False, svgns=True, nl=False)
    return buf.getvalue().decode()


# ------------------------------------------------------------------ Wiederherstellungscodes


def _normalize_recovery(code: str) -> str:
    return "".join(ch for ch in (code or "").lower() if ch.isalnum())


def hash_recovery(code: str) -> str:
    return hashlib.sha256(("mailguard-recovery:" + _normalize_recovery(code)).encode()).hexdigest()


def new_recovery_codes(n: int = RECOVERY_CODES) -> list[str]:
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"  # ohne leicht verwechselbare Zeichen
    out = []
    for _ in range(n):
        raw = "".join(secrets.choice(alphabet) for _ in range(10))
        out.append(f"{raw[:5]}-{raw[5:]}")
    return out


def use_recovery(hashes: list[str] | None, code: str) -> list[str] | None:
    """Passt der Code, die Liste ohne ihn zurückgeben, sonst None."""
    if not hashes or len(_normalize_recovery(code)) < 10:
        return None
    h = hash_recovery(code)
    for stored in hashes:
        if hmac.compare_digest(stored, h):
            return [x for x in hashes if x != stored]
    return None
