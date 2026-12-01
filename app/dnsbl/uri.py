"""Link-Domains aus dem Mailtext für URIBL-Abfragen (höchstens 20 je Mail)."""
from __future__ import annotations

import html
import re
from urllib.parse import unquote, urlsplit

from app.rules.confusables import registrable_domain
from app.rules.message import normalize_domain

MAX_DOMAINS = 20
_URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'()\[\]{}]+")
_HREF_RE = re.compile(r"(?i)\bhref\s*=\s*[\"']?\s*(https?://[^\"'\s>]+)")
_HOST_RE = re.compile(r"^[a-z0-9.-]+\.[a-z0-9-]{2,}$")


def _host_of(url: str) -> str | None:
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    if not host:
        return None
    host = normalize_domain(unquote(host))
    if not host or not _HOST_RE.match(host):
        return None
    if re.fullmatch(r"[\d.]+", host):
        return None  # IP-Literale nicht als Domain abfragen
    return host


def extract_link_domains(text: str, limit: int = MAX_DOMAINS, ignore: set[str] | None = None) -> list[str]:
    """Liefert registrierbare Domains aus Links, in Reihenfolge des ersten Auftretens."""
    if not text:
        return []
    text = html.unescape(text)
    text = re.sub(r"=\r?\n", "", text)  # weiche Zeilenumbrüche aus quoted-printable
    out: list[str] = []
    seen = set(ignore or ())
    candidates = _HREF_RE.findall(text) + _URL_RE.findall(text)
    for url in candidates:
        host = _host_of(url.rstrip(".,;:!?"))
        if not host:
            continue
        reg = registrable_domain(host)
        if reg in seen:
            continue
        seen.add(reg)
        out.append(reg)
        if len(out) >= limit:
            break
    return out
