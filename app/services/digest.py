"""Tägliche Zusammenfassung per Apprise: neue Spam-Mails seit der letzten Zusammenfassung.

Je Mail ein signierter, zeitlich begrenzter Link „Kein Spam“ (/nospam/<token>). Der Link führt auf
eine Bestätigungsseite – erst der Klick dort schiebt die Mail zurück (Link-Vorschauen in Messengern
lösen so nichts aus). Ohne BASE_URL gibt es keine Links, nur die Liste.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable

from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.crypto import SecretBoxError, get_secret_box
from app.config import Settings
from app.db.base import utcnow
from app.db.models import MailAction, Mailbox, User
from app.services import actions
from app.services.notify import Message, _send_apprise
from app.services.undo import UNDO_DAYS

log = logging.getLogger(__name__)

TOKEN_SALT = "mailguard-nospam"
TOKEN_MAX_AGE = UNDO_DAYS * 86400  # so lange, wie sich die Aktion rückgängig machen lässt
MAX_ITEMS = 40  # mehr passt in keine Push-Nachricht sinnvoll
MAX_LOOKBACK = timedelta(days=7)


@dataclass
class DigestItem:
    action_id: int
    sender: str
    subject: str
    mailbox: str
    rule: str
    link: str | None = None


@dataclass
class Digest:
    total: int = 0
    items: list[DigestItem] = field(default_factory=list)

    def message(self) -> Message:
        n = self.total
        title = f"mailguard: {n} neue Spam-Mail" + ("" if n == 1 else "s")
        lines = []
        for it in self.items:
            lines.append(f"• {it.sender or '(ohne Absender)'} – {it.subject or '(ohne Betreff)'}")
            lines.append(f"  {it.mailbox} · {it.rule}")
            if it.link:
                lines.append(f"  Kein Spam: {it.link}")
        if n > len(self.items):
            lines.append(f"… und {n - len(self.items)} weitere (siehe Protokoll).")
        if self.items and not self.items[0].link:
            lines.append("Für „Kein Spam“-Links BASE_URL setzen.")
        return Message(title, "\n".join(lines))


def _serializer(settings: Settings) -> URLSafeTimedSerializer:
    if not settings.secret_key:
        raise SecretBoxError("MAILGUARD_SECRET_KEY ist nicht gesetzt")
    return URLSafeTimedSerializer(settings.secret_key, salt=TOKEN_SALT)


def make_token(settings: Settings, user_id: int, action_id: int) -> str:
    return _serializer(settings).dumps({"u": user_id, "a": action_id})


def read_token(settings: Settings, token: str) -> tuple[int, int] | None:
    try:
        data = _serializer(settings).loads(token, max_age=TOKEN_MAX_AGE)
        return int(data["u"]), int(data["a"])
    except (BadSignature, KeyError, TypeError, ValueError, SecretBoxError):
        return None


def build(db: Session, settings: Settings, user: User, since: datetime) -> Digest:
    base = (MailAction.owner_id == user.id, MailAction.action == "move_spam", MailAction.dry_run.is_(False),
            MailAction.undone_at.is_(None), MailAction.created_at >= since)
    d = Digest(total=db.scalar(select(func.count(MailAction.id)).where(*base)) or 0)
    if not d.total:
        return d
    names = dict(db.execute(select(Mailbox.id, Mailbox.email).where(Mailbox.owner_id == user.id)).all())
    rows = db.scalars(select(MailAction).where(*base).order_by(MailAction.created_at.desc()).limit(MAX_ITEMS))
    for a in rows:
        link = f"{settings.base_url}/nospam/{make_token(settings, user.id, a.id)}" if settings.base_url else None
        d.items.append(DigestItem(a.id, a.sender or "", a.subject or "", names.get(a.mailbox_id, ""),
                                  a.rule_label or a.source or "", link))
    return d


def send_for_user(db: Session, settings: Settings, user: User, *, send: Callable[[str, Message], bool] | None = None,
                  now: datetime | None = None, force: bool = False) -> int | None:
    """Zusammenfassung schicken; liefert die Anzahl der Mails (0 = nichts zu melden) oder None bei Fehler.
    ``force``: Vorschau über die letzten 24 Stunden, ohne den Zeitpunkt der letzten Zusammenfassung zu ändern."""
    now = now or utcnow()
    if not user.apprise_url_enc:
        return None
    since = now - timedelta(hours=24) if force or user.digest_sent_at is None else user.digest_sent_at
    since = max(since, now - MAX_LOOKBACK)
    digest = build(db, settings, user, since)
    if not force:
        user.digest_sent_at = now
    if not digest.total:
        return 0
    try:
        url = get_secret_box().decrypt(user.apprise_url_enc)
        ok = (send or _send_apprise)(url, digest.message())
    except Exception as exc:  # noqa: BLE001 – Versandfehler dürfen den Job nicht stoppen
        log.warning("Zusammenfassung für Benutzer %s fehlgeschlagen: %s", user.id, type(exc).__name__)
        ok = False
    actions.log(db, user.id, "digest", source="Zusammenfassung", level="info" if ok else "error",
                message=(f"Zusammenfassung mit {digest.total} Mails gesendet" if ok
                         else "Zusammenfassung konnte nicht gesendet werden"))
    return digest.total if ok else None


def send_due(db: Session, settings: Settings, *, send: Callable[[str, Message], bool] | None = None) -> int:
    """Für alle Benutzer mit eingeschalteter Zusammenfassung; liefert die Zahl der gesendeten Nachrichten."""
    sent = 0
    users = db.scalars(select(User).where(User.is_active.is_(True), User.digest_enabled.is_(True),
                                          User.apprise_url_enc.is_not(None)))
    for user in users:
        n = send_for_user(db, settings, user, send=send)
        db.commit()
        if n:
            sent += 1
    return sent
