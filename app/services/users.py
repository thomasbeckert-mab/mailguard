"""Benutzerverwaltung und Anmeldung (Service-Schicht, ohne HTTP-Bezug)."""
from __future__ import annotations

import hashlib
import logging
import re
import secrets
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.auth import totp
from app.auth.crypto import get_secret_box
from app.auth.passwords import hash_password, needs_rehash, validate_password, verify_password
from app.config import Settings
from app.db.base import utcnow
from app.db.models import ROLE_ADMIN, ROLE_USER, ApiToken, LogEntry, Mailbox, SystemSetting, User, UserSession
from app.events.bus import USER_LOGIN_FAILED, bus
from app.i18n import _
from app.services.errors import AuthError, Forbidden, NotFound, ValidationError

log = logging.getLogger(__name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9._@+-]{2,150}$")
REQUIRE_TOTP_KEY = "security.require_totp"


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class SessionInfo:
    token: str
    csrf_token: str
    user: User


class UserService:
    def __init__(self, db: Session, settings: Settings):
        self.db = db
        self.settings = settings

    # ------------------------------------------------------------------ Lesen

    def by_username(self, username: str) -> User | None:
        return self.db.scalar(select(User).where(func.lower(User.username) == username.strip().lower()))

    def count(self) -> int:
        return self.db.scalar(select(func.count(User.id))) or 0

    def list_users(self, actor: User) -> list[User]:
        self._require_admin(actor)
        return list(self.db.scalars(select(User).order_by(User.username)))

    def user_stats(self, actor: User) -> list[dict]:
        """Kennzahlen pro Benutzer für den Admin – ohne Absender, Betreffs oder Zugangsdaten."""
        self._require_admin(actor)
        mailbox_counts = dict(
            self.db.execute(select(Mailbox.owner_id, func.count(Mailbox.id)).group_by(Mailbox.owner_id)).all()
        )
        error_counts = dict(
            self.db.execute(
                select(Mailbox.owner_id, func.count(Mailbox.id))
                .where(Mailbox.status.in_(["error", "reauth"]))
                .group_by(Mailbox.owner_id)
            ).all()
        )
        since = utcnow() - timedelta(days=7)
        hit_counts = dict(
            self.db.execute(
                select(LogEntry.owner_id, func.count(LogEntry.id))
                .where(LogEntry.action == "move_spam", LogEntry.created_at >= since)
                .group_by(LogEntry.owner_id)
            ).all()
        )
        return [
            {
                "id": u.id,
                "username": u.username,
                "role": u.role,
                "is_active": u.is_active,
                "locked": bool(u.locked_until and u.locked_until > utcnow()),
                "last_login_at": u.last_login_at,
                "mailboxes": mailbox_counts.get(u.id, 0),
                "hits_7d": hit_counts.get(u.id, 0),
                "errors": error_counts.get(u.id, 0),
                "totp": u.totp_enabled,
                "sso": not u.password_hash,
            }
            for u in self.list_users(actor)
        ]

    # ------------------------------------------------------------------ Anlegen / Ändern

    def create_user(
        self,
        username: str,
        password: str | None,
        role: str = ROLE_USER,
        email: str | None = None,
        actor: User | None = None,
        oidc_sub: str | None = None,
    ) -> User:
        """actor=None nur für Bootstrap, Registrierung und OIDC/Proxy-Anlage."""
        if actor is not None:
            self._require_admin(actor)
        username = username.strip()
        if not USERNAME_RE.match(username):
            raise ValidationError(_("Benutzername: 2–150 Zeichen, Buchstaben, Ziffern und . _ @ + -"), "username")
        if role not in (ROLE_ADMIN, ROLE_USER):
            raise ValidationError(_("Unbekannte Rolle"), "role")
        if self.by_username(username):
            raise ValidationError(_("Diesen Benutzernamen gibt es schon."), "username")
        password_hash = None
        if password is not None:
            if err := validate_password(password):
                raise ValidationError(err, "password")
            password_hash = hash_password(password)
        user = User(username=username, password_hash=password_hash, role=role, email=email, oidc_sub=oidc_sub)
        self.db.add(user)
        self.db.flush()
        return user

    def register(self, username: str, password: str) -> User:
        if not self.settings.allow_registration:
            raise Forbidden()
        return self.create_user(username, password, ROLE_USER)

    def set_active(self, actor: User, user_id: int, active: bool) -> User:
        self._require_admin(actor)
        user = self._get(user_id)
        if user.id == actor.id and not active:
            raise ValidationError(_("Du kannst dich nicht selbst sperren."))
        user.is_active = active
        if not active:
            self.revoke_sessions(user.id)
        return user

    def set_role(self, actor: User, user_id: int, role: str) -> User:
        self._require_admin(actor)
        if role not in (ROLE_ADMIN, ROLE_USER):
            raise ValidationError(_("Unbekannte Rolle"), "role")
        user = self._get(user_id)
        if user.id == actor.id and role != ROLE_ADMIN:
            raise ValidationError(_("Du kannst dir die Admin-Rolle nicht selbst entziehen."))
        user.role = role
        return user

    def admin_reset_password(self, actor: User, user_id: int, new_password: str) -> User:
        self._require_admin(actor)
        if err := validate_password(new_password):
            raise ValidationError(err, "password")
        user = self._get(user_id)
        user.password_hash = hash_password(new_password)
        user.failed_logins = 0
        user.locked_until = None
        self.revoke_sessions(user.id)
        # Passwort vom Admin zurückgesetzt = Zugang womöglich kompromittiert: auch API-Tokens ungültig
        self.db.execute(delete(ApiToken).where(ApiToken.user_id == user.id))
        return user

    def change_password(self, user: User, current: str, new: str) -> None:
        if user.password_hash and not verify_password(user.password_hash, current):
            raise ValidationError(_("Das aktuelle Passwort stimmt nicht."), "current")
        if err := validate_password(new):
            raise ValidationError(err, "password")
        user.password_hash = hash_password(new)

    def delete_user(self, actor: User, user_id: int) -> None:
        self._require_admin(actor)
        user = self._get(user_id)
        if user.id == actor.id:
            raise ValidationError(_("Du kannst dich nicht selbst löschen."))
        self.db.delete(user)

    # ------------------------------------------------------------------ Anmeldung

    def authenticate(self, username: str, password: str) -> User:
        user = self.by_username(username) if username else None
        now = utcnow()
        if user is not None and user.locked_until and user.locked_until > now:
            # Hash trotzdem prüfen, damit die Laufzeit nichts verrät
            verify_password(None, password)
            raise AuthError(_("Zu viele Fehlversuche. Bitte später erneut versuchen."))
        ok = verify_password(user.password_hash if user else None, password)
        if not ok or user is None or not user.is_active:
            if user is not None and not ok:
                user.failed_logins += 1
                if user.failed_logins >= self.settings.max_failed_logins:
                    user.locked_until = now + timedelta(minutes=self.settings.lockout_minutes)
                    user.failed_logins = 0
                    log.warning("Benutzer %s nach Fehlversuchen gesperrt", user.id)
                bus.publish(USER_LOGIN_FAILED, owner_id=user.id)
            raise AuthError()
        user.failed_logins = 0
        user.locked_until = None
        user.last_login_at = now
        if needs_rehash(user.password_hash or ""):
            user.password_hash = hash_password(password)
        return user

    # ------------------------------------------------------------------ Zwei-Faktor (TOTP)

    def require_totp(self) -> bool:
        """Vom Admin erzwungen? Gilt für Benutzer mit Passwort (SSO/Proxy regeln das selbst)."""
        row = self.db.get(SystemSetting, REQUIRE_TOTP_KEY)
        return bool(row and row.value)

    def set_require_totp(self, actor: User, value: bool) -> None:
        self._require_admin(actor)
        if value and not actor.totp_enabled and actor.password_hash:
            raise ValidationError(_("Richte zuerst für dich selbst die Zwei-Faktor-Anmeldung ein."))
        row = self.db.get(SystemSetting, REQUIRE_TOTP_KEY)
        if row is None:
            self.db.add(SystemSetting(key=REQUIRE_TOTP_KEY, value=bool(value)))
        else:
            row.value = bool(value)

    def totp_required_for(self, user: User) -> bool:
        return bool(user.password_hash) and self.require_totp()

    def totp_setup_needed(self, user: User) -> bool:
        return not user.totp_enabled and self.totp_required_for(user)

    def enable_totp(self, user: User, secret: str, code: str) -> list[str]:
        """Einrichtung abschließen; liefert die Wiederherstellungscodes (nur jetzt im Klartext)."""
        step = totp.verify(secret, code)
        if step is None:
            raise ValidationError(_("Der Code stimmt nicht. Uhrzeit des Telefons prüfen und den aktuellen Code eingeben."),
                                  "code")
        codes = totp.new_recovery_codes()
        user.totp_secret_enc = get_secret_box().encrypt(secret)
        user.totp_last_step = step
        user.totp_recovery = [totp.hash_recovery(c) for c in codes]
        self._audit(user, "Zwei-Faktor-Anmeldung eingeschaltet")
        return codes

    def new_recovery_codes(self, user: User, code: str) -> list[str]:
        if not self._check_totp(user, code, allow_recovery=False):
            raise ValidationError(_("Der Code stimmt nicht."), "code")
        codes = totp.new_recovery_codes()
        user.totp_recovery = [totp.hash_recovery(c) for c in codes]
        return codes

    def disable_totp(self, user: User, password: str, code: str) -> None:
        if self.totp_required_for(user):
            raise ValidationError(_("Die Zwei-Faktor-Anmeldung ist vom Admin vorgeschrieben."))
        if user.password_hash and not verify_password(user.password_hash, password):
            raise ValidationError(_("Das Passwort stimmt nicht."), "password")
        if not self._check_totp(user, code):
            raise ValidationError(_("Der Code stimmt nicht."), "code")
        self._clear_totp(user)
        self._audit(user, "Zwei-Faktor-Anmeldung ausgeschaltet")

    def admin_reset_totp(self, actor: User, user_id: int) -> User:
        """Telefon verloren: Admin setzt zurück, der Benutzer richtet beim nächsten Login neu ein."""
        self._require_admin(actor)
        user = self._get(user_id)
        self._clear_totp(user)
        self.revoke_sessions(user.id)
        self._audit(user, f"Zwei-Faktor-Anmeldung von {actor.username} zurückgesetzt")
        return user

    def verify_second_factor(self, user: User, code: str) -> None:
        """Zweiter Schritt der Anmeldung. Fehlversuche zählen wie falsche Passwörter."""
        now = utcnow()
        if user.locked_until and user.locked_until > now:
            raise AuthError(_("Zu viele Fehlversuche. Bitte später erneut versuchen."))
        if not user.is_active or not user.totp_enabled:
            raise AuthError()
        if not self._check_totp(user, code):
            user.failed_logins += 1
            if user.failed_logins >= self.settings.max_failed_logins:
                user.locked_until = now + timedelta(minutes=self.settings.lockout_minutes)
                user.failed_logins = 0
                log.warning("Benutzer %s nach Fehlversuchen (zweiter Faktor) gesperrt", user.id)
            bus.publish(USER_LOGIN_FAILED, owner_id=user.id)
            raise AuthError(_("Der Code stimmt nicht."))
        user.failed_logins = 0
        user.last_login_at = now

    def _check_totp(self, user: User, code: str, allow_recovery: bool = True) -> bool:
        if not user.totp_secret_enc:
            return False
        secret = get_secret_box().decrypt(user.totp_secret_enc)
        step = totp.verify(secret, code, user.totp_last_step)
        if step is not None:
            user.totp_last_step = step
            return True
        if allow_recovery:
            rest = totp.use_recovery(user.totp_recovery, code)
            if rest is not None:
                user.totp_recovery = rest
                self._audit(user, f"Wiederherstellungscode benutzt (noch {len(rest)} übrig)")
                return True
        return False

    @staticmethod
    def _clear_totp(user: User) -> None:
        user.totp_secret_enc = None
        user.totp_last_step = None
        user.totp_recovery = None

    def _audit(self, user: User, message: str) -> None:
        self.db.add(LogEntry(owner_id=user.id, action="security", source="Anmeldung", level="info", message=message))

    def login_external(self, username: str, oidc_sub: str | None = None, email: str | None = None) -> User:
        """Anmeldung per OIDC oder Proxy-Header. Legt den Benutzer bei Bedarf an (ohne Passwort)."""
        user = None
        if oidc_sub:
            user = self.db.scalar(select(User).where(User.oidc_sub == oidc_sub))
        if user is None:
            user = self.by_username(username)
            if user is not None and oidc_sub and user.oidc_sub is None:
                user.oidc_sub = oidc_sub
        if user is None:
            role = ROLE_ADMIN if self.count() == 0 else ROLE_USER
            user = self.create_user(username, None, role, email=email, oidc_sub=oidc_sub)
        if not user.is_active:
            raise AuthError(_("Dieses Konto ist gesperrt."))
        user.last_login_at = utcnow()
        return user

    # ------------------------------------------------------------------ Sessions

    def create_session(self, user: User, user_agent: str | None = None) -> SessionInfo:
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        self.db.add(
            UserSession(
                token_hash=_token_hash(token),
                user_id=user.id,
                csrf_token=csrf,
                expires_at=utcnow() + timedelta(hours=self.settings.session_hours),
                user_agent=(user_agent or "")[:300],
            )
        )
        self.db.flush()
        return SessionInfo(token=token, csrf_token=csrf, user=user)

    def resolve_session(self, token: str | None) -> UserSession | None:
        if not token:
            return None
        sess = self.db.scalar(select(UserSession).where(UserSession.token_hash == _token_hash(token)))
        if sess is None:
            return None
        if sess.expires_at < utcnow() or not sess.user.is_active:
            self.db.delete(sess)
            return None
        return sess

    def destroy_session(self, token: str | None) -> None:
        if token:
            self.db.execute(delete(UserSession).where(UserSession.token_hash == _token_hash(token)))

    def revoke_sessions(self, user_id: int) -> None:
        self.db.execute(delete(UserSession).where(UserSession.user_id == user_id))

    def purge_expired_sessions(self) -> int:
        res = self.db.execute(delete(UserSession).where(UserSession.expires_at < utcnow()))
        return res.rowcount or 0

    # ------------------------------------------------------------------ Bootstrap

    def bootstrap_admin(self) -> User | None:
        """Ersten Admin aus ADMIN_USER/ADMIN_PASSWORD anlegen, wenn es noch keinen Benutzer gibt."""
        if self.count() > 0:
            return None
        if not (self.settings.admin_user and self.settings.admin_password):
            log.warning("Keine Benutzer vorhanden und ADMIN_USER/ADMIN_PASSWORD nicht gesetzt")
            return None
        user = self.create_user(self.settings.admin_user, self.settings.admin_password, ROLE_ADMIN)
        log.info("Admin-Benutzer '%s' angelegt", user.username)
        return user

    # ------------------------------------------------------------------ intern

    def _get(self, user_id: int) -> User:
        user = self.db.get(User, int(user_id))
        if user is None:
            raise NotFound()
        return user

    @staticmethod
    def _require_admin(actor: User) -> None:
        if not actor.is_admin:
            raise Forbidden()
