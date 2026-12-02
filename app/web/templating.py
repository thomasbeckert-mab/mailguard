"""Jinja2-Umgebung: Übersetzbare Texte (gettext), Filter, Flash-Meldungen.

Alle Texte stehen als _("…") in den Vorlagen. Für Englisch:
    pybabel extract -F babel.cfg -o app/web/locale/messages.pot .
    pybabel init -i app/web/locale/messages.pot -d app/web/locale -l en
und in `_translations()` die Übersetzung laden.
"""
from __future__ import annotations

import gettext
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import jinja2
from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, URLSafeSerializer

from app.config import VERSION, get_settings

BASE = Path(__file__).parent
_env = jinja2.Environment(
    loader=jinja2.FileSystemLoader(str(BASE / "templates")),
    autoescape=jinja2.select_autoescape(["html", "xml"]),
    extensions=["jinja2.ext.i18n"],
)
templates = Jinja2Templates(env=_env)
FLASH_COOKIE = "mg_flash"


def _translations(lang: str = "de") -> gettext.NullTranslations:
    locale_dir = BASE / "locale"
    try:
        return gettext.translation("messages", localedir=str(locale_dir), languages=[lang])
    except (FileNotFoundError, OSError):
        return gettext.NullTranslations()  # Deutsch ist die Quellsprache


templates.env.install_gettext_translations(_translations(), newstyle=True)  # type: ignore[attr-defined]
_ = templates.env.globals["gettext"]


# --------------------------------------------------------------------------- Filter

PROVIDER_LABELS = {"gmail": "Gmail", "outlook": "Outlook.com", "icloud": "iCloud", "generic": "IMAP"}
PROVIDER_INITIAL = {"gmail": "G", "outlook": "O", "icloud": "i", "generic": "@"}
AUTH_LABELS = {"app_password": "App-Passwort", "password": "Passwort", "oauth2": "OAuth2"}
SOURCE_LABELS = {"manual": "Manuell", "sent": "Gesendet", "control": "Steuerordner", "suggestion": "Vorschlag",
                 "import": "Import", "global": "Global (Admin)", "subscription": "Abo"}
ACTION_LABELS = {"move_spam": "In Spam", "dry_run": "Dry-Run", "trash": "Papierkorb", "delete": "Gelöscht",
                 "learned": "Gelernt", "rescued": "Zurückgeholt", "error": "Fehler", "safety_limit": "Sicherheitsgrenze",
                 "folder_created": "Ordner angelegt", "move_inbox": "In INBOX", "security": "Sicherheit",
                 "undone": "Rückgängig", "digest": "Zusammenfassung", "newsletter": "Newsletter",
                 "unsubscribe": "Abgemeldet"}
ACTION_PILL = {"move_spam": "err", "dry_run": "warn", "trash": "muted", "delete": "muted", "learned": "info",
               "rescued": "ok", "error": "err", "safety_limit": "warn", "folder_created": "muted", "move_inbox": "ok",
               "security": "info", "undone": "ok", "digest": "muted", "newsletter": "info", "unsubscribe": "ok"}


def _local(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    tz = ZoneInfo(get_settings().tz)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(tz)


def f_datetime(dt: datetime | None, fmt: str = "%d.%m.%Y %H:%M") -> str:
    loc = _local(dt)
    return loc.strftime(fmt) if loc else "–"


def f_time(dt: datetime | None) -> str:
    return f_datetime(dt, "%H:%M")


def f_relative(dt: datetime | None) -> str:
    """'vor 2 Min.', 'vor 6 Std.', 'gestern', '12.11.2026'."""
    if dt is None:
        return "–"
    now = datetime.now(timezone.utc)
    d = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
    delta = now - d
    if delta < timedelta(seconds=0):
        delta = timedelta(0)
    secs = int(delta.total_seconds())
    if secs < 60:
        return "gerade eben"
    if secs < 3600:
        return f"vor {secs // 60} Min."
    if secs < 86400:
        return f"vor {secs // 3600} Std."
    loc, today = _local(d), _local(now)
    if loc and today and (today.date() - loc.date()).days == 1:
        return "gestern"
    if secs < 7 * 86400:
        return f"vor {secs // 86400} Tagen"
    return f_datetime(d, "%d.%m.%Y")


def f_day(dt: datetime | None) -> str:
    """'heute 09:20', 'gestern', 'vor 3 Tagen'."""
    if dt is None:
        return "–"
    loc, today = _local(dt), _local(datetime.now(timezone.utc))
    if loc and today and loc.date() == today.date():
        return f"heute {loc:%H:%M}"
    return f_relative(dt)


def f_date(dt: datetime | None) -> str:
    """Kalenderdatum in Ortszeit, z. B. '12.01.2027' (auch für künftige Daten wie Ablauf)."""
    if dt is None:
        return "–"
    loc = _local(dt)
    return f"{loc:%d.%m.%Y}" if loc else "–"


def f_number(n: int | float | None) -> str:
    if n is None:
        return "–"
    return f"{n:,.0f}".replace(",", " ")  # schmales Leerzeichen wie im Mockup


def f_num(v: float | None) -> str:
    """Punktzahl für Eingabefelder: 5 statt 5.0, 2.5 bleibt 2.5 (type=number braucht den Punkt)."""
    return "" if v is None else f"{float(v):g}"


def f_pts(v: float | None) -> str:
    """Punktzahl zur Anzeige: 2,5 statt 2.5."""
    return "–" if v is None else f"{float(v):g}".replace(".", ",")


templates.env.filters.update(
    num=f_num,
    pts=f_pts,
    datetime=f_datetime, time=f_time, relative=f_relative, day=f_day, date=f_date, number=f_number,
    provider=lambda p: PROVIDER_LABELS.get(p, p), provider_initial=lambda p: PROVIDER_INITIAL.get(p, "@"),
    auth=lambda a: AUTH_LABELS.get(a, a), source=lambda s: SOURCE_LABELS.get(s, s),
    action=lambda a: ACTION_LABELS.get(a, a), action_pill=lambda a: ACTION_PILL.get(a, "muted"),
)
templates.env.globals.update(
    VERSION=VERSION,
    # Cache-Busting: ändert sich mit jeder neuen Version des Stylesheets
    css_rev=int((BASE / "static" / "mailguard.css").stat().st_mtime),
)


# --------------------------------------------------------------------------- Flash


def _serializer() -> URLSafeSerializer:
    return URLSafeSerializer(get_settings().secret_key or "mailguard", salt="flash")


def set_flash(response, text: str, kind: str = "ok") -> None:
    response.set_cookie(FLASH_COOKIE, _serializer().dumps({"t": text[:500], "k": kind}), max_age=60,
                        httponly=True, samesite="lax", secure=get_settings().secure_cookies)


def pop_flash(request: Request) -> dict | None:
    raw = request.cookies.get(FLASH_COOKIE)
    if not raw:
        return None
    try:
        data = _serializer().loads(raw)
    except BadSignature:
        return None
    request.state.flash_consumed = True
    return {"text": data.get("t", ""), "kind": data.get("k", "ok")}


def redirect(url: str, flash: str | None = None, kind: str = "ok") -> RedirectResponse:
    resp = RedirectResponse(url, status_code=303)
    if flash:
        set_flash(resp, flash, kind)
    return resp


# --------------------------------------------------------------------------- Rendern


def render(request: Request, name: str, status_code: int = 200, **ctx: Any) -> HTMLResponse:
    ctx.setdefault("user", getattr(request.state, "user", None))
    ctx.setdefault("csrf_token", getattr(request.state, "csrf_token", ""))
    ctx.setdefault("settings", get_settings())
    ctx.setdefault("open_suggestions", getattr(request.state, "open_suggestions", 0))
    if "flash" not in ctx:
        ctx["flash"] = pop_flash(request)
    resp = templates.TemplateResponse(request, name, ctx, status_code=status_code)
    if getattr(request.state, "flash_consumed", False):
        resp.delete_cookie(FLASH_COOKIE)
    return resp


def is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"


def json_attr(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False)
