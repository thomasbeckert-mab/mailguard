"""Benachrichtigungen per Apprise (ntfy, Gotify, Telegram, E-Mail …).

Benutzer: Login-Fehler, abgelaufene Tokens, Sicherheitsgrenze erreicht.
Admins zusätzlich: Fehler bei globalen Abonnements und pausierte globale DNSBLs.
Hängt sich an den Ereignis-Bus; Versand im Hintergrund-Thread, Fehler werden nur protokolliert.
"""
from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from typing import Callable

from sqlalchemy import select

from app.auth.crypto import SecretBoxError, get_secret_box
from app.db.base import session_scope
from app.db.models import ROLE_ADMIN, User
from app.events import bus as ev
from app.i18n import N_

log = logging.getLogger(__name__)

USER_EVENTS = {
    ev.MAILBOX_ERROR: N_("Postfach-Fehler (z. B. Anmeldung fehlgeschlagen)"),
    ev.MAILBOX_REAUTH: N_("Neu anmelden erforderlich (Token abgelaufen)"),
    ev.SAFETY_LIMIT: N_("Sicherheitsgrenze beim Aufräumen erreicht"),
}
ADMIN_EVENTS = {
    ev.SUBSCRIPTION_ERROR: N_("Fehler bei globalen Abonnements"),
    ev.DNSBL_PAUSED: N_("Globale DNSBL pausiert"),
}


@dataclass
class Message:
    title: str
    body: str


def message_for(event: ev.Event) -> Message | None:
    d = event.data
    if event.name == ev.MAILBOX_ERROR:
        return Message("mailguard: Postfach-Fehler", f"{d.get('email')}: {d.get('message')}")
    if event.name == ev.MAILBOX_REAUTH:
        return Message("mailguard: Neu anmelden erforderlich",
                       f"{d.get('email')}: {d.get('message')} Bis zur neuen Anmeldung wird das Postfach nicht geprüft.")
    if event.name == ev.SAFETY_LIMIT:
        return Message("mailguard: Sicherheitsgrenze erreicht",
                       f"{d.get('email')}: {d.get('count')} Mails wären gelöscht worden (Grenze {d.get('limit')}). "
                       "Aufräumen abgebrochen.")
    if event.name == ev.SUBSCRIPTION_ERROR:
        return Message("mailguard: Abo-Problem", f"{d.get('name')}: {d.get('reason')}")
    if event.name == ev.DNSBL_PAUSED:
        return Message("mailguard: DNSBL pausiert", f"{d.get('list_name')}: {d.get('reason')}")
    return None


def _send_apprise(url: str, msg: Message) -> bool:
    import apprise

    a = apprise.Apprise()
    if not a.add(url):
        return False
    return bool(a.notify(title=msg.title, body=msg.body))


def validate_apprise_url(url: str) -> bool:
    import apprise

    return bool(apprise.Apprise().add(url))


class Notifier:
    def __init__(self, send: Callable[[str, Message], bool] | None = None, background: bool = True):
        self.send = send or _send_apprise
        self.background = background

    def recipients(self, event: ev.Event) -> list[tuple[User, str]]:
        out = []
        with session_scope() as db:
            if event.owner_id is not None:
                users = [db.get(User, event.owner_id)]
            elif event.name in ADMIN_EVENTS:
                users = list(db.scalars(select(User).where(User.role == ROLE_ADMIN, User.is_active.is_(True))))
            else:
                users = []
            for u in users:
                if u is None or not u.is_active or not u.apprise_url_enc:
                    continue
                if u.notify_events is not None and event.name not in u.notify_events:
                    continue
                try:
                    out.append((u, get_secret_box().decrypt(u.apprise_url_enc)))
                except SecretBoxError:
                    continue
                db.expunge(u)
        return out

    def handle(self, event: ev.Event) -> None:
        msg = message_for(event)
        if msg is None:
            return
        try:
            targets = self.recipients(event)
        except Exception:  # noqa: BLE001
            log.exception("Empfänger für %s nicht ermittelbar", event.name)
            return
        for user, url in targets:
            if self.background:
                threading.Thread(target=self._deliver, args=(user.id, url, msg), daemon=True).start()
            else:
                self._deliver(user.id, url, msg)

    def _deliver(self, user_id: int, url: str, msg: Message) -> None:
        try:
            if not self.send(url, msg):
                log.warning("Benachrichtigung an Benutzer %s fehlgeschlagen", user_id)
        except Exception as exc:  # noqa: BLE001
            log.warning("Benachrichtigung an Benutzer %s fehlgeschlagen: %s", user_id, type(exc).__name__)

    def install(self) -> None:
        for name in list(USER_EVENTS) + list(ADMIN_EVENTS):
            ev.bus.subscribe(name, self.handle)

    def test(self, url: str) -> bool:
        return bool(self.send(url, Message("mailguard: Testnachricht",
                                           "Benachrichtigungen sind eingerichtet.")))
