"""Newsletter: erkannte Listen festhalten, im Posteingang lassen oder per Klick abmelden (RFC 8058).

Abmelden schickt ``POST <https-URL>`` mit ``List-Unsubscribe=One-Click`` – nur wenn die Mail den
One-Click-Header trägt, der Absender geprüft ist (DMARC bzw. SPF/DKIM des eigenen Servers) und der Benutzer
bestätigt hat. Die Adresse stammt aus einer fremden Mail: deshalb nur https, nur öffentliche Ziel-Adressen
(kein Heimnetz, kein localhost), keine Weiterleitungen, keine Cookies, kurze Zeitbegrenzung.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import VERSION
from app.db.base import utcnow
from app.db.models import LIST_BLACK, Mailbox, Newsletter, User
from app.db.scoping import NotFound
from app.i18n import _
from app.rules.message import ParsedMessage
from app.rules.newsletter import NewsletterInfo
from app.services import actions
from app.services.errors import ValidationError
from app.services.rules import RuleService

log = logging.getLogger(__name__)

TIMEOUT = 10.0


# ------------------------------------------------------------------ Erfassen (aus der Verarbeitung)


def record(db: Session, mailbox: Mailbox, info: NewsletterInfo, msg: ParsedMessage, authenticated: bool,
           returned: bool = False) -> Newsletter:
    """Newsletter anlegen oder fortschreiben. ``returned``: der Benutzer hat eine Mail aus dem Newsletter-Ordner
    zurückgeholt – diese Liste bleibt künftig im Posteingang."""
    now = utcnow()
    row = db.scalar(select(Newsletter).where(Newsletter.owner_id == mailbox.owner_id,
                                             Newsletter.list_key == info.list_key))
    if row is None:
        row = Newsletter(owner_id=mailbox.owner_id, list_key=info.list_key, first_seen_at=now, mails=0)
        try:
            with db.begin_nested():  # zwei Postfächer desselben Benutzers zugleich: zweiter Versuch liest
                db.add(row)
                db.flush()
        except IntegrityError:
            row = db.scalar(select(Newsletter).where(Newsletter.owner_id == mailbox.owner_id,
                                                     Newsletter.list_key == info.list_key))
            assert row is not None
    row.mailbox_id = mailbox.id
    row.list_id = info.list_id
    row.name = (info.name or row.name or "")[:300] or None
    row.sender = info.sender or row.sender
    row.mails = (row.mails or 0) + 1
    row.last_subject = (msg.subject or "")[:998] or None
    row.last_seen_at = now
    # Abmeldedaten nur aus geprüften Mails übernehmen – eine ungeprüfte Mail darf sie nicht verbiegen
    if authenticated or not row.auth_ok:
        row.unsubscribe_url = info.unsubscribe_url
        row.unsubscribe_mailto = info.unsubscribe_mailto
        row.one_click = info.one_click
        row.auth_ok = authenticated
    if returned:
        row.keep_inbox = True
    return row


def keep_inbox_keys(db: Session, owner_id: int, keys: list[str]) -> set[str]:
    if not keys:
        return set()
    return set(db.scalars(select(Newsletter.list_key).where(
        Newsletter.owner_id == owner_id, Newsletter.list_key.in_(keys), Newsletter.keep_inbox.is_(True))))


# ------------------------------------------------------------------ Abmelden


@dataclass
class UnsubscribeResult:
    ok: bool
    message: str


def can_unsubscribe(n: Newsletter) -> str | None:
    """Warum per Klick nicht abgemeldet werden kann – oder None."""
    if n.status == "unsubscribed":
        return _("Schon abgemeldet.")
    if not n.unsubscribe_url or not n.one_click:
        return _("Dieser Newsletter bietet kein Abmelden per Klick (RFC 8058) an.")
    if not n.auth_ok:
        return _("Absender nicht geprüft (SPF/DKIM/DMARC) – Abmelden per Klick nur bei geprüften Absendern.")
    return None


def _public_target(url: str) -> str | None:
    """Fehlermeldung, wenn die Adresse nicht https ist oder nicht ins öffentliche Internet zeigt."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        return _("Nur https-Adressen sind erlaubt.")
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or 443, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return _("%(hostname)s ist nicht auflösbar.", hostname=parts.hostname)
    for *_rest, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0].split("%", 1)[0])
        if not ip.is_global:
            return f"{parts.hostname} zeigt auf eine interne Adresse ({ip}) – abgelehnt."
    return None


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False,
                             headers={"User-Agent": f"mailguard/{VERSION} (RFC 8058 one-click unsubscribe)"})


class NewsletterService:
    def __init__(self, db: Session):
        self.db = db

    def list(self, user: User, limit: int = 500) -> list[Newsletter]:
        return list(self.db.scalars(select(Newsletter).where(Newsletter.owner_id == user.id)
                                    .order_by(Newsletter.last_seen_at.desc()).limit(limit)))

    def counts(self, user: User) -> dict[str, int]:
        rows = self.db.execute(select(Newsletter.status, func.count(Newsletter.id))
                               .where(Newsletter.owner_id == user.id).group_by(Newsletter.status)).all()
        return {s: n for s, n in rows}

    def get(self, user: User, nid: int) -> Newsletter:
        n = self.db.get(Newsletter, nid)
        if n is None or n.owner_id != user.id:
            raise NotFound()
        return n

    def set_keep_inbox(self, user: User, nid: int, keep: bool) -> Newsletter:
        n = self.get(user, nid)
        n.keep_inbox = bool(keep)
        return n

    def delete(self, user: User, nid: int) -> None:
        self.db.delete(self.get(user, nid))

    async def unsubscribe(self, user: User, nid: int, *, blacklist: bool = False) -> UnsubscribeResult:
        n = self.get(user, nid)
        if reason := can_unsubscribe(n):
            raise ValidationError(reason)
        url, name = n.unsubscribe_url, n.name or n.sender or n.list_key
        self.db.commit()  # keine offene Schreibtransaktion während der Netzwerkanfrage
        if err := await asyncio.to_thread(_public_target, url):
            ok, text = False, err
        else:
            try:
                async with _client() as client:
                    resp = await client.post(url, data={"List-Unsubscribe": "One-Click"})
                ok = 200 <= resp.status_code < 300
                text = _("Abgemeldet.") if ok else _("Der Anbieter antwortete mit HTTP %(status_code)s.", status_code=resp.status_code)
            except httpx.HTTPError as exc:
                ok, text = False, _("Anfrage fehlgeschlagen: %(error)s", error=type(exc).__name__)
        n = self.get(user, nid)
        now = utcnow()
        if ok:
            n.status, n.unsubscribed_at, n.unsubscribe_error = "unsubscribed", now, None
            n.keep_inbox = False
            if blacklist and n.sender:
                try:
                    RuleService(self.db).add_rule(user, LIST_BLACK, "address", n.sender,
                                                  comment="Newsletter abgemeldet")
                    text += " " + _("Weitere Mails des Absenders landen im Spam.")
                except ValidationError:
                    text += " " + _("Der Absender stand schon auf der Blacklist.")
        else:
            n.status, n.unsubscribe_error = "failed", text[:500]
        actions.log(self.db, user.id, "unsubscribe", source="Newsletter", level="info" if ok else "warn",
                    sender=n.sender, rule_label=name[:500],
                    message=("Per Klick abgemeldet (RFC 8058)." if ok else f"Abmelden fehlgeschlagen: {text}"))
        log.info("Newsletter %s von Benutzer %s abmelden: %s", n.id, user.id, "ok" if ok else text)
        return UnsubscribeResult(ok, text)
