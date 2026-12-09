"""FastAPI-Abhängigkeiten: DB-Session, aktueller Benutzer, CSRF."""
from __future__ import annotations

import secrets
from typing import Iterator

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db.base import session_factory
from app.db.models import User
from app.i18n import _
from app.services import audit
from app.services.users import UserService

SESSION_COOKIE = "mg_session"
PRELOGIN_CSRF_COOKIE = "mg_csrf"


class LoginRequired(Exception):
    """Wird in eine Weiterleitung zu /login übersetzt (HTML) bzw. 401 (HTMX/API)."""


class TotpSetupRequired(Exception):
    """Admin schreibt Zwei-Faktor vor, der Benutzer hat sie noch nicht eingerichtet -> /profile/2fa."""


TOTP_SETUP_PATHS = ("/profile/2fa", "/logout")


def get_db() -> Iterator[Session]:
    db = session_factory()()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def settings_dep() -> Settings:
    return get_settings()


def _user_from_proxy(request: Request, db: Session, settings: Settings) -> User | None:
    if not settings.auth_proxy_header:
        return None
    name = request.headers.get(settings.auth_proxy_header)
    if not name:
        return None
    return UserService(db, settings).login_external(name.strip())


def optional_user(
    request: Request, db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)
) -> User | None:
    cached = getattr(request.state, "user", None)
    if cached is not None:
        return cached
    svc = UserService(db, settings)
    sess = svc.resolve_session(request.cookies.get(SESSION_COOKIE))
    user: User | None = None
    if sess is not None:
        user = sess.user
        request.state.csrf_token = sess.csrf_token
    else:
        user = _user_from_proxy(request, db, settings)
        if user is not None:
            # Proxy-Anmeldung: CSRF-Token an die Benutzer-Session binden
            info = svc.create_session(user, request.headers.get("user-agent"))
            request.state.csrf_token = info.csrf_token
            request.state.new_session_token = info.token
    request.state.user = user
    if user is not None:
        from types import SimpleNamespace

        # Kopie für Fehlerseiten – dort ist die DB-Session schon geschlossen
        request.state.user_view = SimpleNamespace(id=user.id, username=user.username, role=user.role,
                                                  is_admin=user.is_admin, password_hash=None)
        from sqlalchemy import func, select

        from app.db.models import Suggestion

        request.state.open_suggestions = db.scalar(select(func.count(Suggestion.id)).where(
            Suggestion.owner_id == user.id, Suggestion.status == "open")) or 0
    return user


def current_user(request: Request, user: User | None = Depends(optional_user), db: Session = Depends(get_db),
                 settings: Settings = Depends(settings_dep)) -> User:
    if user is None:
        raise LoginRequired()
    audit.set_actor(db, user)  # Admin-Protokoll: wer handelt in dieser Anfrage
    if not request.url.path.startswith(TOTP_SETUP_PATHS) and UserService(db, settings).totp_setup_needed(user):
        raise TotpSetupRequired()
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(status_code=403, detail=_("Nur für Administratoren"))
    return user


async def verify_csrf(request: Request, user: User = Depends(current_user)) -> None:
    """Prüft das CSRF-Token bei allen schreibenden Anfragen (Formularfeld oder Header für HTMX)."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    expected = getattr(request.state, "csrf_token", None)
    sent = request.headers.get("x-csrf-token")
    if not sent:
        form = await request.form()
        sent = form.get("csrf_token")  # type: ignore[assignment]
    if not expected or not sent or not secrets.compare_digest(str(sent), str(expected)):
        raise HTTPException(status_code=403, detail=_("CSRF-Prüfung fehlgeschlagen"))
