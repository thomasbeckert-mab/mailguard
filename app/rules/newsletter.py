"""Newsletter erkennen: List-Unsubscribe (RFC 2369), List-Id (RFC 2919), Precedence: bulk/list.

Nur Header – der Mailtext wird nicht gebraucht. One-Click-Abmelden (RFC 8058) setzt eine https-Adresse in
List-Unsubscribe und ``List-Unsubscribe-Post: List-Unsubscribe=One-Click`` voraus.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.rules.message import ParsedMessage

_BRACKETED = re.compile(r"<([^<>]+)>")
_LIST_ID = re.compile(r"<([^<>\s]+)>")


@dataclass(frozen=True)
class NewsletterInfo:
    list_key: str  # "List-Id (Absender-Domain)", sonst Absenderadresse
    list_id: str | None
    name: str | None
    sender: str
    unsubscribe_url: str | None
    unsubscribe_mailto: str | None
    one_click: bool


def _unsubscribe_targets(value: str) -> tuple[str | None, str | None]:
    url = mailto = None
    for raw in _BRACKETED.findall(value or ""):
        target = raw.strip().replace(" ", "")
        low = target.lower()
        if low.startswith("https://") and url is None and len(target) <= 2000:
            parts = urlsplit(target)
            if parts.hostname and not parts.username and not parts.password:
                url = target
        elif low.startswith("mailto:") and mailto is None and len(target) <= 1000:
            mailto = target
    return url, mailto


def _list_id(value: str) -> tuple[str | None, str | None]:
    """``Newsletter von X <news.x.example>`` -> (``news.x.example``, ``Newsletter von X``)."""
    if not value:
        return None, None
    m = _LIST_ID.search(value)
    ident = (m.group(1) if m else value).strip().strip("<>").lower()[:500] or None
    name = value[:m.start()].strip().strip('"').strip() if m else ""
    return ident, (name[:300] or None)


def detect(message: ParsedMessage) -> NewsletterInfo | None:
    unsub = message.get("List-Unsubscribe")
    list_id_raw = message.get("List-Id")
    precedence = message.get("Precedence").strip().lower()
    if not (unsub or list_id_raw or precedence in ("bulk", "list")):
        return None
    sender = message.from_addr
    list_id, list_name = _list_id(list_id_raw)
    if not (list_id or sender):
        return None
    url, mailto = _unsubscribe_targets(unsub)
    post = message.get("List-Unsubscribe-Post").replace(" ", "").lower()
    return NewsletterInfo(
        # Die Absender-Domain gehört zum Schlüssel: eine fremde Domain mit kopierter List-Id darf die
        # Abmeldeadresse eines echten Newsletters nicht überschreiben
        list_key=(f"{list_id} ({message.from_domain})" if list_id else sender)[:500],
        list_id=list_id,
        name=list_name or message.from_name or None,
        sender=sender,
        unsubscribe_url=url,
        unsubscribe_mailto=mailto,
        one_click=bool(url) and post == "list-unsubscribe=one-click",
    )


def auth_ok(auth) -> bool:
    """Absender geprüft (Ergebnis des eigenen Servers): DMARC bestanden – oder ohne DMARC-Ergebnis SPF oder DKIM
    bestanden. Ein DMARC-fail sperrt immer."""
    if auth is None:
        return False
    dmarc = getattr(auth, "dmarc", None)
    if dmarc == "pass":
        return True
    if dmarc not in (None, "none"):
        return False
    return getattr(auth, "dkim", None) == "pass" or getattr(auth, "spf", None) == "pass"
