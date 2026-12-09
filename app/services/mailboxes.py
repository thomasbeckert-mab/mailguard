"""Postfächer anlegen, ändern, testen und per OAuth2 anmelden (Service-Schicht)."""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth.crypto import get_secret_box
from app.config import Settings
from app.db.models import Mailbox, User
from app.db.scoping import get_owned, owned
from app.events.bus import RULE_CHANGED, bus
from app.i18n import _
from app.imap.connection import ImapError
from app.imap.folders import SpecialFolders, detect_special
from app.imap.manager import MailboxConnector, MailboxUnavailable
from app.providers.base import PROVIDERS, get_profile
from app.providers.oauth import (
    DeviceCode,
    DevicePoll,
    GoogleOAuth,
    MicrosoftOAuth,
    OAuthError,
    ReauthRequired,
    pending,
)
from app.services.errors import ValidationError

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$|^\[?[0-9A-Fa-f:.]+\]?$")
SECURITY = ("ssl", "starttls", "none")
OPTION_FIELDS = ("learn_sent", "control_folders", "dry_run", "use_idle", "enabled")


@dataclass
class ConnectionReport:
    ok: bool
    message: str
    capabilities: list[str] = field(default_factory=list)
    folders: list[str] = field(default_factory=list)
    special: SpecialFolders | None = None
    warnings: list[str] = field(default_factory=list)
    changes: dict[str, Any] = field(default_factory=dict)


class MailboxService:
    def __init__(self, db: Session, settings: Settings, connector: MailboxConnector | None = None, http=None):
        self.db = db
        self.settings = settings
        self.connector = connector or MailboxConnector(settings, http=http)
        self._http = http

    # ------------------------------------------------------------------ Lesen

    def list(self, actor: User) -> list[Mailbox]:
        return list(self.db.scalars(owned(Mailbox, actor).order_by(Mailbox.created_at)))

    def get(self, actor: User, mailbox_id: int) -> Mailbox:
        return get_owned(self.db, Mailbox, mailbox_id, actor)

    def effective_retention(self, mailbox: Mailbox) -> int:
        return self.settings.effective_retention(mailbox.retention_days)

    def is_dry_run(self, mailbox: Mailbox) -> bool:
        return self.settings.dry_run or mailbox.dry_run

    # ------------------------------------------------------------------ Prüfen

    def _retention(self, value: Any) -> int | None:
        if value in (None, ""):
            return None
        try:
            days = int(value)
        except (TypeError, ValueError):
            raise ValidationError(_("Löschfrist muss eine Zahl sein."), "retention_days") from None
        if days < 1:
            raise ValidationError(_("Löschfrist muss mindestens 1 Tag sein."), "retention_days")
        if days > self.settings.spam_retention_days:
            raise ValidationError(
                _("Die Löschfrist darf den Systemwert von %(spam_retention_days)s Tagen nicht überschreiten.", spam_retention_days=self.settings.spam_retention_days), "retention_days")
        return None if days == self.settings.spam_retention_days else days

    @staticmethod
    def _threshold(value: Any) -> float:
        try:
            t = float(str(value).replace(",", "."))
        except (TypeError, ValueError):
            raise ValidationError(_("Schwellwert bitte als Zahl angeben, z. B. 5."), "score_threshold") from None
        if not 0.5 <= t <= 100:
            raise ValidationError(_("Schwellwert muss zwischen 0,5 und 100 Punkten liegen."), "score_threshold")
        return t

    @staticmethod
    def _folders(value: Any) -> list[str]:
        if value is None:
            return ["INBOX"]
        items = value if isinstance(value, (list, tuple)) else str(value).split(",")
        out = []
        for f in items:
            f = str(f).strip()
            if f and f not in out:
                out.append(f[:255])
        return out or ["INBOX"]

    def _build(self, actor: User, data: dict[str, Any], mailbox: Mailbox | None = None) -> tuple[Mailbox, dict | None]:
        provider = (data.get("provider") or (mailbox.provider if mailbox else "")).strip().lower()
        if provider not in PROVIDERS and provider not in ("gmail", "outlook", "icloud", "generic"):
            raise ValidationError(_("Bitte einen Anbieter wählen."), "provider")
        profile = get_profile(provider)
        email = (data.get("email") or (mailbox.email if mailbox else "")).strip().lower()
        if not EMAIL_RE.match(email):
            raise ValidationError(_("Bitte eine gültige E-Mail-Adresse angeben."), "email")

        auth_type = (data.get("auth_type") or (mailbox.auth_type if mailbox else profile.default_auth)).strip()
        if auth_type not in profile.auth_types:
            raise ValidationError(_("Anmeldeart für %(name)s nicht möglich.", name=profile.name), "auth_type")
        if auth_type == "oauth2" and provider == "outlook" and not self.settings.ms_oauth_enabled:
            raise ValidationError(_("Für Outlook.com muss MS_CLIENT_ID gesetzt sein (App-Registrierung in "
                                  "Microsoft Entra ID)."), "auth_type")
        if auth_type == "oauth2" and provider == "gmail" and not (self.settings.google_oauth_enabled
                                                                 and self.settings.base_url):
            raise ValidationError(_("Für Gmail-OAuth2 müssen GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET und BASE_URL "
                                  "gesetzt sein. Alternativ ein App-Passwort verwenden."), "auth_type")

        if provider == "generic":
            host = (data.get("host") or (mailbox.host if mailbox else "")).strip()
            if not host or not HOST_RE.match(host):
                raise ValidationError(_("Bitte einen gültigen Server angeben."), "host")
            security = (data.get("security") or (mailbox.security if mailbox else "ssl")).strip().lower()
            if security not in SECURITY:
                raise ValidationError(_("Unbekannte Verschlüsselung."), "security")
            try:
                port = int(data.get("port") or (mailbox.port if mailbox else (993 if security == "ssl" else 143)))
            except (TypeError, ValueError):
                raise ValidationError(_("Ungültiger Port."), "port") from None
            if not 1 <= port <= 65535:
                raise ValidationError(_("Ungültiger Port."), "port")
            username = (data.get("username") or (mailbox.username if mailbox else "") or email).strip()
        else:
            host, port, security = profile.host, profile.port, profile.security  # type: ignore[assignment]
            username = email  # iCloud: vollständige Adresse; Gmail/Outlook ebenso

        creds: dict | None = None
        password = data.get("password")
        if auth_type in ("password", "app_password"):
            if password:
                pw = str(password)
                if provider in ("gmail", "icloud"):
                    pw = pw.replace(" ", "")  # App-Passwörter werden in Vierergruppen angezeigt
                creds = {"password": pw}
            elif mailbox is None or mailbox.auth_type != auth_type or not mailbox.credentials_enc:
                label = "App-Passwort" if auth_type == "app_password" else "Passwort"
                raise ValidationError(_("Bitte das %(label)s angeben.", label=label), "password")
        elif mailbox is not None and mailbox.auth_type != "oauth2":
            creds = {}  # Wechsel auf OAuth2: altes Passwort verwerfen

        mb = mailbox or Mailbox(owner_id=actor.id, status="new")
        mb.provider, mb.email, mb.host, mb.port, mb.security = provider, email, host, port, security
        mb.username, mb.auth_type = username, auth_type
        if "retention_days" in data:
            mb.retention_days = self._retention(data.get("retention_days"))
        if data.get("score_threshold") not in (None, ""):
            mb.score_threshold = self._threshold(data.get("score_threshold"))
        if "checked_folders" in data or mailbox is None:
            mb.checked_folders = self._folders(data.get("checked_folders"))
        for key in ("spam_folder", "trash_folder", "sent_folder", "newsletter_folder"):
            if key in data:
                mb.__setattr__(key, (data.get(key) or "").strip() or None)
        if mb.newsletter_folder:
            nf = mb.newsletter_folder
            if nf.upper() == "INBOX" or nf in (mb.checked_folders or ["INBOX"]):
                raise ValidationError(_("Der Newsletter-Ordner darf kein zu prüfender Ordner sein."), "newsletter_folder")
            if nf in (mb.spam_folder, mb.trash_folder, mb.sent_folder):
                raise ValidationError(_("Bitte einen eigenen Ordner für Newsletter wählen, z. B. „Newsletter“."),
                                      "newsletter_folder")
            if len(nf) > 255:
                raise ValidationError(_("Ordnername zu lang."), "newsletter_folder")
        for key in OPTION_FIELDS:
            if key in data:
                setattr(mb, key, bool(data[key]))
        if "control_prefix" in data:
            prefix = (data.get("control_prefix") or "mailguard").strip().strip("/.") or "mailguard"
            if len(prefix) > 100:
                raise ValidationError(_("Name der Steuerordner ist zu lang."), "control_prefix")
            mb.control_prefix = prefix
        if "control_mode" in data:
            if data["control_mode"] not in ("address", "domain"):
                raise ValidationError(_("Steuerordner: Adresse oder Domain wählen."), "control_mode")
            mb.control_mode = data["control_mode"]
        if provider == "generic":
            for key in ("received_patterns", "authserv_ids"):
                if key in data:
                    vals = data[key] if isinstance(data[key], list) else str(data[key] or "").split(",")
                    setattr(mb, key, [v.strip().lower() for v in vals if v.strip()] or None)
        return mb, creds

    # ------------------------------------------------------------------ Anlegen / Ändern

    def create(self, actor: User, data: dict[str, Any]) -> Mailbox:
        data = {"learn_sent": True, "control_folders": True, **data}
        mb, creds = self._build(actor, data)
        dup = self.db.scalar(select(func.count(Mailbox.id)).where(
            Mailbox.owner_id == actor.id, func.lower(Mailbox.email) == mb.email, Mailbox.provider == mb.provider))
        if dup:
            raise ValidationError(_("Dieses Postfach hast du schon angelegt."), "email")
        if creds is not None:
            mb.credentials_enc = get_secret_box().encrypt_json(creds)
        self.db.add(mb)
        self.db.flush()
        return mb

    def update(self, actor: User, mailbox_id: int, data: dict[str, Any]) -> Mailbox:
        mb = self.get(actor, mailbox_id)
        old = (mb.host, mb.port, mb.username, mb.auth_type)
        mb, creds = self._build(actor, data, mb)
        if creds is not None:
            mb.credentials_enc = get_secret_box().encrypt_json(creds) if creds else None
        if creds or old != (mb.host, mb.port, mb.username, mb.auth_type):
            # neue Zugangsdaten: Fehlerzustand und Pause zurücksetzen
            mb.status = "new" if mb.status in ("error", "reauth") else mb.status
            mb.error_count, mb.backoff_until, mb.last_error = 0, None, None
        self.db.flush()
        return mb

    def delete(self, actor: User, mailbox_id: int) -> None:
        mb = self.get(actor, mailbox_id)
        self.db.delete(mb)
        self.db.flush()
        bus.publish(RULE_CHANGED, owner_id=actor.id, mailbox_deleted=mailbox_id)

    # ------------------------------------------------------------------ Verbindung testen

    async def _probe(self, mb: Mailbox, persist: bool) -> ConnectionReport:
        try:
            async with self.connector.open(self.db, mb, ignore_backoff=True, update_status=persist) as imap:
                info = await imap.server_info()
        except MailboxUnavailable as exc:
            return ConnectionReport(False, exc.message)
        except ReauthRequired as exc:
            return ConnectionReport(False, _("Neu anmelden erforderlich: %(exc)s", exc=exc))
        except OAuthError as exc:
            return ConnectionReport(False, str(exc))
        except ImapError as exc:
            return ConnectionReport(False, exc.message)

        special = detect_special(info.folders)
        names = [f.name for f in info.folders if f.selectable]
        warnings: list[str] = []
        changes: dict[str, Any] = {}
        for key, attr in (("junk", "spam_folder"), ("trash", "trash_folder"), ("sent", "sent_folder")):
            current = getattr(mb, attr)
            found = getattr(special, key)
            if current and current not in names:
                warnings.append(_("Der Ordner „%(current)s“ existiert nicht.", current=current))
                current = None
            if not current and found:
                changes[attr] = found
                if persist:
                    setattr(mb, attr, found)
        spam = getattr(mb, "spam_folder") or changes.get("spam_folder")
        if not spam:
            warnings.append(_("Kein Spam-Ordner erkannt – bitte manuell wählen."))
        for f in mb.checked_folders or ["INBOX"]:
            if f not in names and f.upper() != "INBOX":
                warnings.append(_("Der zu prüfende Ordner „%(folder)s“ existiert nicht.", folder=f))
        if not info.has_move and not info.has_uidplus:
            warnings.append(_("Der Server unterstützt weder MOVE noch UIDPLUS – Mails können nicht sicher "
                            "verschoben werden."))
        if mb.use_idle and not info.has_idle:
            warnings.append(_("Der Server unterstützt kein IDLE – es wird nur im Intervall geprüft."))
        caps = sorted(c for c in info.capabilities if c in ("MOVE", "IDLE", "UIDPLUS", "SPECIAL-USE", "XLIST",
                                                            "CONDSTORE", "ENABLE", "UTF8=ACCEPT"))
        msg = _("Verbindung erfolgreich.")
        if spam:
            msg += _(" Spam-Ordner: %(spam)s.", spam=spam)
        return ConnectionReport(True, msg, caps, names, special, warnings, changes)

    async def test_connection(self, actor: User, mailbox_id: int) -> ConnectionReport:
        mb = self.get(actor, mailbox_id)
        report = await self._probe(mb, persist=True)
        self.db.flush()
        return report

    async def test_unsaved(self, actor: User, data: dict[str, Any]) -> ConnectionReport:
        """'Verbindung testen' im Formular, bevor das Postfach gespeichert wird."""
        mb, creds = self._build(actor, {**data, "provider": data.get("provider")})
        if mb.auth_type == "oauth2":
            return ConnectionReport(False, _("OAuth2-Postfächer bitte erst speichern und dann anmelden."))
        mb.id = -secrets.randbelow(10**9) - 1  # eigene Sperre, kein DB-Eintrag
        mb.enabled = True
        mb.credentials_enc = get_secret_box().encrypt_json(creds or {})
        try:
            return await self._probe(mb, persist=False)
        finally:
            if mb in self.db:
                self.db.expunge(mb)

    # ------------------------------------------------------------------ OAuth2: Microsoft (Gerätecode)

    async def start_device_flow(self, actor: User, mailbox_id: int) -> DeviceCode:
        mb = self.get(actor, mailbox_id)
        if mb.provider != "outlook" or mb.auth_type != "oauth2":
            raise ValidationError(_("Gerätecode-Anmeldung gibt es nur für Outlook.com."))
        device = await MicrosoftOAuth(self.settings, self._http).start_device_flow()
        pending.put(f"ms:{mb.id}", device, ttl=max(60, device.seconds_left))
        return device

    async def poll_device_flow(self, actor: User, mailbox_id: int) -> DevicePoll:
        mb = self.get(actor, mailbox_id)
        device: DeviceCode | None = pending.get(f"ms:{mb.id}")
        if device is None:
            return DevicePoll("expired", message=_("Kein aktiver Code. Bitte die Anmeldung neu starten."))
        res = await MicrosoftOAuth(self.settings, self._http).poll_device_flow(device)
        if res.state == "success" and res.tokens:
            pending.pop(f"ms:{mb.id}")
            self._store_tokens(mb, res.tokens.to_credentials())
        elif res.state in ("expired", "declined"):
            pending.pop(f"ms:{mb.id}")
        return res

    # ------------------------------------------------------------------ OAuth2: Google

    def start_google_auth(self, actor: User, mailbox_id: int) -> str:
        mb = self.get(actor, mailbox_id)
        if mb.provider != "gmail" or mb.auth_type != "oauth2":
            raise ValidationError(_("Google-Anmeldung gibt es nur für Gmail mit OAuth2."))
        state = secrets.token_urlsafe(24)
        url, verifier = GoogleOAuth(self.settings, self._http).authorization_url(state, login_hint=mb.email)
        pending.put(f"g:{state}", {"mailbox_id": mb.id, "user_id": actor.id, "verifier": verifier}, ttl=600)
        return url

    async def finish_google_auth(self, actor: User, code: str, state: str) -> Mailbox:
        data = pending.pop(f"g:{state}") if state else None
        if not data or data["user_id"] != actor.id:
            raise ValidationError(_("Die Google-Anmeldung ist abgelaufen oder ungültig. Bitte neu starten."))
        mb = self.get(actor, data["mailbox_id"])
        tokens = await GoogleOAuth(self.settings, self._http).exchange(code, data["verifier"])
        self._store_tokens(mb, tokens.to_credentials())
        return mb

    def _store_tokens(self, mb: Mailbox, creds: dict[str, Any]) -> None:
        mb.credentials_enc = get_secret_box().encrypt_json(creds)
        mb.status = "new"
        mb.last_error = None
        mb.error_count = 0
        mb.backoff_until = None
        self.db.flush()

    def mark_reauth(self, actor: User, mailbox_id: int) -> Mailbox:
        mb = self.get(actor, mailbox_id)
        self.connector.mark_reauth(mb, "Neuanmeldung angefordert.")
        return mb
