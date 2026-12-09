"""Anmeldung, Abmeldung, Registrierung, OIDC."""
from __future__ import annotations

import json
import secrets
import time

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.auth.crypto import get_secret_box
from app.auth.oidc import OIDCClient, OIDCError
from app.config import Settings
from app.db.models import User
from app.i18n import _
from app.services.errors import AuthError, Forbidden, ValidationError
from app.services.users import UserService
from app.web.deps import PRELOGIN_CSRF_COOKIE, SESSION_COOKIE, get_db, optional_user, settings_dep
from app.web.templating import render

router = APIRouter()

OIDC_STATE_COOKIE = "mg_oidc"
TOTP_PENDING_COOKIE = "mg_2fa"
TOTP_PENDING_SECONDS = 300  # so lange gilt der erste Schritt (Passwort) für die Code-Eingabe


def _set_session_cookie(resp, token: str, settings: Settings) -> None:
    resp.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=settings.session_hours * 3600,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
        path="/",
    )


def _prelogin_csrf(request: Request) -> str:
    return request.cookies.get(PRELOGIN_CSRF_COOKIE) or secrets.token_urlsafe(24)


def _check_prelogin_csrf(request: Request, sent: str) -> None:
    expected = request.cookies.get(PRELOGIN_CSRF_COOKIE)
    if not expected or not sent or not secrets.compare_digest(expected, sent):
        raise HTTPException(status_code=403, detail=_("CSRF-Prüfung fehlgeschlagen"))


def _login_page(request: Request, settings: Settings, error: str | None = None, status: int = 200, **extra):
    token = _prelogin_csrf(request)
    resp = render(
        request,
        "login.html",
        status_code=status,
        csrf_token=token,
        error=error,
        allow_registration=settings.allow_registration,
        oidc_enabled=settings.oidc_enabled,
        **extra,
    )
    resp.set_cookie(PRELOGIN_CSRF_COOKIE, token, httponly=True, secure=settings.secure_cookies, samesite="strict")
    return resp


@router.get("/login")
def login_form(request: Request, settings: Settings = Depends(settings_dep), user=Depends(optional_user)):
    if user is not None:
        return RedirectResponse("/", status_code=303)
    return _login_page(request, settings)


@router.post("/login")
def login(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(settings_dep),
):
    _check_prelogin_csrf(request, csrf_token)
    svc = UserService(db, settings)
    try:
        user = svc.authenticate(username, password)
    except AuthError as exc:
        db.commit()  # Fehlversuch-Zähler speichern
        return _login_page(request, settings, error=exc.message, status=401, username=username)
    if user.totp_enabled:  # zweiter Schritt: noch keine Session, nur ein kurzlebiger, verschlüsselter Merker
        pending = get_secret_box().encrypt_json({"u": user.id, "exp": int(time.time()) + TOTP_PENDING_SECONDS})
        resp = _login_page(request, settings, totp_step=True)
        resp.set_cookie(TOTP_PENDING_COOKIE, pending, max_age=TOTP_PENDING_SECONDS, httponly=True,
                        secure=settings.secure_cookies, samesite="strict", path="/login")
        return resp
    return _finish_login(request, svc, user, settings)


def _finish_login(request: Request, svc: UserService, user, settings: Settings):
    info = svc.create_session(user, request.headers.get("user-agent"))
    resp = RedirectResponse("/", status_code=303)
    _set_session_cookie(resp, info.token, settings)
    resp.delete_cookie(PRELOGIN_CSRF_COOKIE)
    resp.delete_cookie(TOTP_PENDING_COOKIE, path="/login")
    return resp


@router.post("/login/2fa")
def login_second_factor(
    request: Request,
    code: str = Form(""),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(settings_dep),
):
    _check_prelogin_csrf(request, csrf_token)
    try:
        pending = get_secret_box().decrypt_json(request.cookies.get(TOTP_PENDING_COOKIE))
    except Exception:  # noqa: BLE001 – manipuliert oder alter Schlüssel
        pending = {}
    user = db.get(User, int(pending.get("u", 0) or 0)) if pending.get("exp", 0) > time.time() else None
    if user is None:
        return _login_page(request, settings, error=_("Die Anmeldung ist abgelaufen. Bitte erneut anmelden."), status=401)
    svc = UserService(db, settings)
    try:
        svc.verify_second_factor(user, code)
    except AuthError as exc:
        db.commit()  # Fehlversuch-Zähler speichern
        return _login_page(request, settings, error=exc.message, status=401, totp_step=True)
    return _finish_login(request, svc, user, settings)


@router.post("/logout")
async def logout(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(settings_dep),
):
    svc = UserService(db, settings)
    sess = svc.resolve_session(request.cookies.get(SESSION_COOKIE))
    form = await request.form()
    sent = request.headers.get("x-csrf-token") or form.get("csrf_token") or ""
    if sess is not None:
        if not secrets.compare_digest(str(sent), sess.csrf_token):
            raise HTTPException(status_code=403, detail=_("CSRF-Prüfung fehlgeschlagen"))
        svc.destroy_session(request.cookies.get(SESSION_COOKIE))
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


@router.get("/register")
def register_form(request: Request, settings: Settings = Depends(settings_dep)):
    if not settings.allow_registration:
        raise HTTPException(status_code=404)
    return _login_page(request, settings, register=True)


@router.post("/register")
def register(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    csrf_token: str = Form(""),
    db: Session = Depends(get_db),
    settings: Settings = Depends(settings_dep),
):
    if not settings.allow_registration:
        raise HTTPException(status_code=404)
    _check_prelogin_csrf(request, csrf_token)
    svc = UserService(db, settings)
    try:
        user = svc.register(username, password)
    except (ValidationError, Forbidden) as exc:
        msg = getattr(exc, "message", None) or _("Registrierung nicht möglich.")
        return _login_page(request, settings, error=msg, status=400, register=True, username=username)
    info = svc.create_session(user, request.headers.get("user-agent"))
    resp = RedirectResponse("/", status_code=303)
    _set_session_cookie(resp, info.token, settings)
    return resp


@router.get("/auth/oidc/login")
async def oidc_login(settings: Settings = Depends(settings_dep)):
    if not settings.oidc_enabled:
        raise HTTPException(status_code=404)
    try:
        url, state = await OIDCClient(settings).authorization_url()
    except (OIDCError, Exception) as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=_("OIDC-Anbieter nicht erreichbar")) from exc
    resp = RedirectResponse(url, status_code=303)
    resp.set_cookie(
        OIDC_STATE_COOKIE,
        get_secret_box().encrypt(json.dumps(state)),
        max_age=600,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
    )
    return resp


@router.get("/auth/oidc/callback")
async def oidc_callback(
    request: Request,
    code: str = "",
    state: str = "",
    db: Session = Depends(get_db),
    settings: Settings = Depends(settings_dep),
):
    if not settings.oidc_enabled:
        raise HTTPException(status_code=404)
    try:
        saved = json.loads(get_secret_box().decrypt(request.cookies.get(OIDC_STATE_COOKIE, "")))
        ident = await OIDCClient(settings).exchange(code, state, saved)
        user = UserService(db, settings).login_external(ident.username, oidc_sub=ident.sub, email=ident.email)
    except AuthError as exc:
        return _login_page(request, settings, error=exc.message, status=403)
    except Exception:  # noqa: BLE001
        return _login_page(request, settings, error=_("SSO-Anmeldung fehlgeschlagen."), status=400)
    info = UserService(db, settings).create_session(user, request.headers.get("user-agent"))
    resp = RedirectResponse("/", status_code=303)
    _set_session_cookie(resp, info.token, settings)
    resp.delete_cookie(OIDC_STATE_COOKIE)
    return resp
