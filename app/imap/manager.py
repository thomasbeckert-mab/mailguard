"""Verbindungen zu Postfächern: höchstens eine je Postfach, Token-Erneuerung, Backoff, Status.

Nutzung:
    async with connector.open(db, mailbox) as imap:   # imap: AsyncImap
        info = await imap.select("INBOX", readonly=True)
"""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any, AsyncIterator, Callable

from sqlalchemy.orm import Session

from app.auth.crypto import SecretBoxError, get_secret_box
from app.config import Settings
from app.db.base import utcnow
from app.db.models import Mailbox
from app.events.bus import MAILBOX_ERROR, MAILBOX_REAUTH, bus
from app.i18n import _
from app.imap.connection import ImapAuthError, ImapConnection, ImapError, ImapNetworkError, ImapThrottled
from app.providers.oauth import OAuthError, ReauthRequired, TokenSet, oauth_client

log = logging.getLogger(__name__)

BACKOFF_BASE = 60  # Sekunden
BACKOFF_MAX = 3600
THROTTLE_MIN = 900


class MailboxUnavailable(Exception):
    """Postfach wird gerade nicht geprüft (Backoff, Neuanmeldung nötig, deaktiviert)."""

    def __init__(self, message: str, reason: str = "unavailable"):
        super().__init__(message)
        self.message = message
        self.reason = reason


def backoff_seconds(error_count: int, throttled: bool = False) -> int:
    secs = min(BACKOFF_MAX, BACKOFF_BASE * (2 ** max(0, error_count - 1)))
    return max(secs, THROTTLE_MIN) if throttled else secs


class AsyncImap:
    """Async-Fassade: jede Operation läuft in einem Worker-Thread, nacheinander auf derselben Verbindung."""

    def __init__(self, conn: ImapConnection):
        self.conn = conn
        # Parallele Bewertungen (z. B. Mailtext für URIBL) dürfen die Verbindung nie gleichzeitig nutzen
        self._lock = asyncio.Lock()

    def __getattr__(self, name: str) -> Callable[..., Any]:
        attr = getattr(self.conn, name)
        if not callable(attr):
            return attr

        async def call(*args, **kwargs):
            return await self._run(lambda: attr(*args, **kwargs))

        return call

    async def capabilities(self) -> set[str]:
        return await self._run(lambda: self.conn.capabilities)

    async def _run(self, fn: Callable[[], Any]) -> Any:
        """Führt fn im Worker-Thread aus und hält die Sperre, bis der Thread wirklich fertig ist.

        Wird der Aufrufer abgebrochen (z. B. wait_for-Timeout beim Mailtext für URIBL), läuft der
        Thread weiter und liest noch von der Verbindung. Die Sperre darf erst danach frei werden,
        sonst schickt der nächste Befehl (z. B. SELECT) parallel und das Protokoll gerät durcheinander.
        """
        await self._lock.acquire()
        try:
            fut = asyncio.get_running_loop().run_in_executor(None, fn)
        except BaseException:
            self._lock.release()
            raise

        def _done(f: asyncio.Future) -> None:
            self._lock.release()
            if not f.cancelled():
                f.exception()  # abgeholt, damit kein "exception was never retrieved" erscheint

        fut.add_done_callback(_done)
        return await asyncio.shield(fut)


class MailboxConnector:
    def __init__(self, settings: Settings, connection_factory: Callable[..., ImapConnection] | None = None,
                 http=None):
        self.settings = settings
        self._factory = connection_factory or ImapConnection
        self._http = http
        self._locks: dict[int, asyncio.Lock] = {}

    def lock_for(self, mailbox_id: int) -> asyncio.Lock:
        lock = self._locks.get(mailbox_id)
        if lock is None:
            lock = self._locks[mailbox_id] = asyncio.Lock()
        return lock

    def is_busy(self, mailbox_id: int) -> bool:
        lock = self._locks.get(mailbox_id)
        return bool(lock and lock.locked())

    # ------------------------------------------------------------------ Zugangsdaten

    def credentials(self, mailbox: Mailbox) -> dict[str, Any]:
        try:
            return get_secret_box().decrypt_json(mailbox.credentials_enc)
        except SecretBoxError as exc:
            raise ImapAuthError(str(exc)) from None

    def save_credentials(self, mailbox: Mailbox, creds: dict[str, Any]) -> None:
        mailbox.credentials_enc = get_secret_box().encrypt_json(creds)

    async def access_token(self, mailbox: Mailbox) -> str:
        creds = self.credentials(mailbox)
        tokens = TokenSet.from_credentials(creds)
        if tokens is None:
            raise ReauthRequired(_("Noch keine Anmeldung erfolgt."))
        if tokens.needs_refresh():
            client = oauth_client(mailbox.provider, self.settings, self._http)
            tokens = await client.refresh(tokens)
            self.save_credentials(mailbox, {**creds, **tokens.to_credentials()})
        return tokens.access_token

    # ------------------------------------------------------------------ Status

    def mark_ok(self, mailbox: Mailbox) -> None:
        mailbox.status = "ok"
        mailbox.last_error = None
        mailbox.error_count = 0
        mailbox.backoff_until = None

    def mark_reauth(self, mailbox: Mailbox, message: str) -> None:
        was = mailbox.status
        mailbox.status = "reauth"
        mailbox.last_error = message
        if was != "reauth":
            bus.publish(MAILBOX_REAUTH, owner_id=mailbox.owner_id, mailbox_id=mailbox.id, email=mailbox.email,
                        message=message)

    def mark_error(self, mailbox: Mailbox, err: ImapError | Exception) -> None:
        message = getattr(err, "message", None) or str(err)
        throttled = isinstance(err, ImapThrottled)
        mailbox.error_count = (mailbox.error_count or 0) + 1
        mailbox.backoff_until = utcnow() + timedelta(seconds=backoff_seconds(mailbox.error_count, throttled))
        mailbox.last_error = message
        if isinstance(err, ImapAuthError) and mailbox.auth_type != "oauth2":
            mailbox.status = "error"
            message = f"{message} " + _("Bitte Passwort bzw. App-Passwort prüfen.")
            mailbox.last_error = message
        elif not isinstance(err, (ImapNetworkError, ImapThrottled)) or mailbox.error_count >= 3:
            mailbox.status = "error"  # kurze Netzwerkaussetzer nicht sofort als Fehler anzeigen
        # Benachrichtigung nur beim Übergang in den Fehlerzustand
        if mailbox.status == "error" and mailbox.error_count in (1, 3):
            bus.publish(MAILBOX_ERROR, owner_id=mailbox.owner_id, mailbox_id=mailbox.id, email=mailbox.email,
                        message=message, kind=getattr(err, "kind", "error"))
        log.warning("Postfach %s: %s (Fehler %d, Pause bis %s)", mailbox.id, message, mailbox.error_count,
                    mailbox.backoff_until)

    def check_available(self, mailbox: Mailbox, ignore_backoff: bool = False) -> None:
        if not mailbox.enabled:
            raise MailboxUnavailable(_("Postfach ist deaktiviert."), "disabled")
        if mailbox.status == "reauth":
            raise MailboxUnavailable(_("Neu anmelden erforderlich."), "reauth")
        if not ignore_backoff and mailbox.backoff_until and mailbox.backoff_until > utcnow():
            raise MailboxUnavailable(_("Pause nach Fehlern bis %(backoff_until)s UTC.", backoff_until=f'{mailbox.backoff_until:%H:%M}'), "backoff")

    # ------------------------------------------------------------------ Verbinden

    async def _login(self, mailbox: Mailbox) -> ImapConnection:
        conn = self._factory(mailbox.host, mailbox.port, mailbox.security)
        await asyncio.to_thread(conn.connect)
        try:
            if mailbox.auth_type == "oauth2":
                token = await self.access_token(mailbox)
                await asyncio.to_thread(conn.login_oauth, mailbox.username, token)
            else:
                password = self.credentials(mailbox).get("password")
                if not password:
                    raise ImapAuthError(_("Kein Passwort hinterlegt."))
                await asyncio.to_thread(conn.login_password, mailbox.username, password)
        except BaseException:
            await asyncio.to_thread(conn.logout)
            raise
        return conn

    @asynccontextmanager
    async def open(self, db: Session, mailbox: Mailbox, *, ignore_backoff: bool = False,
                   update_status: bool = True) -> AsyncIterator[AsyncImap]:
        """Öffnet die (einzige) Verbindung eines Postfachs. Fehler aktualisieren den Status."""
        self.check_available(mailbox, ignore_backoff)
        async with self.lock_for(mailbox.id):
            conn: ImapConnection | None = None
            try:
                conn = await self._login(mailbox)
                yield AsyncImap(conn)
                if update_status:
                    self.mark_ok(mailbox)
            except ReauthRequired as exc:
                if update_status:
                    self.mark_reauth(mailbox, str(exc))
                raise
            except OAuthError as exc:
                if update_status:
                    self.mark_error(mailbox, ImapNetworkError(str(exc)))
                raise
            except ImapAuthError as exc:
                if update_status:
                    if mailbox.auth_type == "oauth2":
                        self.mark_reauth(mailbox, exc.message)
                    else:
                        self.mark_error(mailbox, exc)
                raise
            except ImapError as exc:
                if update_status:
                    self.mark_error(mailbox, exc)
                raise
            finally:
                if conn is not None:
                    await asyncio.to_thread(conn.logout)
                try:
                    db.flush()
                except Exception:  # noqa: BLE001
                    pass
