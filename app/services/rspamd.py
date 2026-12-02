"""Optionale rspamd-Anbindung: die ganze Mail an rspamd (``/checkv2``) schicken und dessen Urteil übernehmen.

Das Ergebnis fließt über die Heuristik „rspamd“ als Punkte ins Punktesystem ein (je nach rspamd-Aktion).
Nur wenn ``RSPAMD_URL`` gesetzt ist; Fehler und Zeitüberschreitungen geben keine Punkte.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

import httpx

from app.config import VERSION, Settings

log = logging.getLogger(__name__)

TIMEOUT = 15.0
MAX_BYTES = 2 * 1024 * 1024  # größere Mails werden nicht geschickt (rspamd-Standardgrenze)


@dataclass
class RspamdResult:
    action: str | None = None  # reject | add header | rewrite subject | soft reject | greylist | no action
    score: float | None = None
    required: float | None = None
    symbols: list[str] = field(default_factory=list)  # die stärksten Symbole, z. B. ["BAYES_SPAM", "URIBL_BLACK"]
    error: str | None = None

    @property
    def text(self) -> str:
        if self.error:
            return f"Fehler: {self.error}"
        sym = f" ({', '.join(self.symbols[:4])})" if self.symbols else ""
        return f"{self.action} · {self.score:g}/{self.required:g}{sym}"


def _client(settings: Settings) -> httpx.AsyncClient:
    headers = {"User-Agent": f"mailguard/{VERSION}"}
    if settings.rspamd_password:
        headers["Password"] = settings.rspamd_password
    return httpx.AsyncClient(timeout=TIMEOUT, headers=headers)


async def check(settings: Settings, raw: bytes | None, *, ip: str | None = None, sender: str | None = None
                ) -> RspamdResult | None:
    if not settings.rspamd_url:
        return None
    if raw is None or len(raw) > MAX_BYTES:
        return RspamdResult(error="Mail zu groß für rspamd")
    if not raw:
        return RspamdResult(error="Mail nicht geladen")
    headers = {}
    if ip:
        headers["IP"] = ip  # Absender-IP aus den Received-Headern – sonst sieht rspamd nur mailguard
    if sender:
        headers["From"] = sender
    try:
        async with _client(settings) as client:
            resp = await client.post(f"{settings.rspamd_url}/checkv2", content=raw, headers=headers)
        if resp.status_code != 200:
            return RspamdResult(error=f"HTTP {resp.status_code}")
        data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("rspamd nicht erreichbar: %s", type(exc).__name__)
        return RspamdResult(error=type(exc).__name__)
    symbols = data.get("symbols") or {}
    top = sorted(((v.get("score") or 0, k) for k, v in symbols.items() if isinstance(v, dict)), reverse=True)
    return RspamdResult(action=str(data.get("action") or "no action"), score=float(data.get("score") or 0),
                        required=float(data.get("required_score") or 0),
                        symbols=[k for s, k in top if s > 0][:8])
