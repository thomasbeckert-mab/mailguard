"""API-Tokens: anlegen, auflisten, widerrufen und beim Aufruf prüfen.

Ein Token hat die Form ``mg_<43 Zeichen>``. Gespeichert wird nur der SHA-256, der Klartext erscheint
genau einmal beim Anlegen. „read“ darf nur lesen, „write“ zusätzlich ändern (Regeln, Vorschläge,
Läufe, Rückgängig machen) – immer nur mit den Rechten seines Benutzers.
"""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import ApiToken, User
from app.i18n import _
from app.services.errors import ValidationError

PREFIX = "mg_"
SCOPES = ("read", "write")
MAX_PER_USER = 20
MAX_DAYS = 3650
LAST_USED_RESOLUTION = timedelta(minutes=1)  # nicht bei jedem Aufruf in die DB schreiben


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class NewToken:
    token: ApiToken
    plaintext: str


class ApiTokenService:
    def __init__(self, db: Session):
        self.db = db

    def list(self, user: User) -> list[ApiToken]:
        return list(self.db.scalars(select(ApiToken).where(ApiToken.user_id == user.id)
                                    .order_by(ApiToken.created_at.desc(), ApiToken.id.desc())))

    def create(self, user: User, name: str, scope: str = "read", days: int | None = None) -> NewToken:
        name = (name or "").strip()
        if not name:
            raise ValidationError(_("Bitte einen Namen angeben, z. B. „Home Assistant“."), "name")
        if len(name) > 100:
            raise ValidationError(_("Der Name ist zu lang (höchstens 100 Zeichen)."), "name")
        if scope not in SCOPES:
            raise ValidationError(_("Unbekannte Berechtigung."), "scope")
        if days is not None and not 1 <= days <= MAX_DAYS:
            raise ValidationError(_("Gültigkeit zwischen 1 und %(MAX_DAYS)s Tagen – oder unbefristet.", MAX_DAYS=MAX_DAYS), "days")
        count = self.db.scalar(select(func.count(ApiToken.id)).where(ApiToken.user_id == user.id)) or 0
        if count >= MAX_PER_USER:
            raise ValidationError(_("Höchstens %(MAX_PER_USER)s Tokens je Benutzer – bitte erst einen widerrufen.", MAX_PER_USER=MAX_PER_USER))
        plaintext = PREFIX + secrets.token_urlsafe(32)
        tok = ApiToken(user_id=user.id, name=name, token_hash=_hash(plaintext), prefix=plaintext[:10], scope=scope,
                       expires_at=utcnow() + timedelta(days=days) if days else None)
        self.db.add(tok)
        self.db.flush()
        return NewToken(tok, plaintext)

    def revoke(self, user: User, token_id: int) -> bool:
        res = self.db.execute(delete(ApiToken).where(ApiToken.id == token_id, ApiToken.user_id == user.id))
        return bool(res.rowcount)

    def revoke_all(self, user_id: int) -> int:
        return self.db.execute(delete(ApiToken).where(ApiToken.user_id == user_id)).rowcount or 0

    def resolve(self, plaintext: str | None) -> ApiToken | None:
        """Gültiges Token zum Klartext – oder None (unbekannt, abgelaufen, Benutzer deaktiviert)."""
        if not plaintext or not plaintext.startswith(PREFIX) or len(plaintext) > 200:
            return None
        tok = self.db.scalar(select(ApiToken).where(ApiToken.token_hash == _hash(plaintext)))
        if tok is None:
            return None
        now = utcnow()
        if tok.expires_at is not None and tok.expires_at <= now:
            return None
        if not tok.user.is_active:  # eine Passwort-Sperre (locked_until) gilt nicht: das Token ist kein Passwort
            return None
        if tok.last_used_at is None or now - tok.last_used_at >= LAST_USED_RESOLUTION:
            tok.last_used_at = now
        return tok
