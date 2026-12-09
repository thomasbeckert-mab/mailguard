"""Jinja2-Umgebung: Übersetzbare Texte (gettext, siehe app/i18n.py), Filter, Flash-Meldungen."""
from __future__ import annotations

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
from app.i18n import LANGUAGES, N_, _, get_lang, gettext_, ngettext_, npgettext_, pgettext_

BASE = Path(__file__).parent
_env = jinja2.Environment(
    loader=jinja2.FileSystemLoader(str(BASE / "templates")),
    autoescape=jinja2.select_autoescape(["html", "xml"]),
    extensions=["jinja2.ext.i18n"],
)
templates = Jinja2Templates(env=_env)
FLASH_COOKIE = "mg_flash"


# Übersetzung je Anfrage: die Funktionen lesen die Sprache aus der ContextVar (app.i18n)
templates.env.install_gettext_callables(gettext_, ngettext_, newstyle=True, pgettext=pgettext_,
                                         npgettext=npgettext_)  # type: ignore[attr-defined]


# --------------------------------------------------------------------------- Filter

PROVIDER_LABELS = {"gmail": "Gmail", "outlook": "Outlook.com", "icloud": "iCloud", "generic": "IMAP"}
PROVIDER_INITIAL = {"gmail": "G", "outlook": "O", "icloud": "i", "generic": "@"}
AUTH_LABELS = {"app_password": N_("App-Passwort"), "password": N_("Passwort"), "oauth2": "OAuth2"}
SOURCE_LABELS = {"manual": N_("Manuell"), "sent": N_("Gesendet"), "control": N_("Steuerordner"), "suggestion": N_("Vorschlag"),
                 "import": N_("Import"), "global": N_("Global (Admin)"), "subscription": N_("Abo")}
ACTION_LABELS = {"move_spam": N_("In Spam"), "dry_run": N_("Dry-Run"), "trash": N_("Papierkorb"), "delete": N_("Gelöscht"),
                 "learned": N_("Gelernt"), "rescued": N_("Zurückgeholt"), "error": N_("Fehler"), "safety_limit": N_("Sicherheitsgrenze"),
                 "folder_created": N_("Ordner angelegt"), "move_inbox": N_("In INBOX"), "security": N_("Sicherheit"),
                 "undone": N_("Rückgängig"), "digest": N_("Zusammenfassung"), "newsletter": N_("Newsletter"),
                 "unsubscribe": N_("Abgemeldet")}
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


# Datumsformate je Sprache: Deutsch 12.01.2027, Englisch 2027-01-12 (eindeutig, keine Monat/Tag-Verwechslung)
DATE_FMT = {"de": "%d.%m.%Y", "en": "%Y-%m-%d"}


def _date_fmt() -> str:
    return DATE_FMT.get(get_lang(), DATE_FMT["de"])


def f_datetime(dt: datetime | None, fmt: str | None = None) -> str:
    loc = _local(dt)
    return loc.strftime(fmt or f"{_date_fmt()} %H:%M") if loc else "–"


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
        return _("gerade eben")
    if secs < 3600:
        return _("vor %(n)s Min.", n=secs // 60)
    if secs < 86400:
        return _("vor %(n)s Std.", n=secs // 3600)
    loc, today = _local(d), _local(now)
    if loc and today and (today.date() - loc.date()).days == 1:
        return _("gestern")
    if secs < 7 * 86400:
        return _("vor %(n)s Tagen", n=secs // 86400)
    return f_datetime(d, _date_fmt())


def f_day(dt: datetime | None) -> str:
    """'heute 09:20', 'gestern', 'vor 3 Tagen'."""
    if dt is None:
        return "–"
    loc, today = _local(dt), _local(datetime.now(timezone.utc))
    if loc and today and loc.date() == today.date():
        return _("heute %(t)s", t=f"{loc:%H:%M}")
    return f_relative(dt)


def f_date(dt: datetime | None) -> str:
    """Kalenderdatum in Ortszeit, z. B. '12.01.2027' (auch für künftige Daten wie Ablauf)."""
    if dt is None:
        return "–"
    loc = _local(dt)
    return loc.strftime(_date_fmt()) if loc else "–"


def f_number(n: int | float | None) -> str:
    if n is None:
        return "–"
    return f"{n:,.0f}".replace(",", " ")  # schmales Leerzeichen wie im Mockup


def f_num(v: float | None) -> str:
    """Punktzahl für Eingabefelder: 5 statt 5.0, 2.5 bleibt 2.5 (type=number braucht den Punkt)."""
    return "" if v is None else f"{float(v):g}"


def f_pts(v: float | None) -> str:
    """Punktzahl zur Anzeige: 2,5 statt 2.5 (Englisch: 2.5)."""
    if v is None:
        return "–"
    text = f"{float(v):g}"
    return text if get_lang() == "en" else text.replace(".", ",")


templates.env.filters.update(
    num=f_num,
    pts=f_pts,
    datetime=f_datetime, time=f_time, relative=f_relative, day=f_day, date=f_date, number=f_number,
    provider=lambda p: PROVIDER_LABELS.get(p, p), provider_initial=lambda p: PROVIDER_INITIAL.get(p, "@"),
    auth=lambda a: _(AUTH_LABELS.get(a, a)), source=lambda s: _(SOURCE_LABELS.get(s, s)),
    action=lambda a: _(ACTION_LABELS.get(a, a)), action_pill=lambda a: ACTION_PILL.get(a, "muted"),
)
templates.env.globals.update(
    VERSION=VERSION, LANGUAGES=LANGUAGES, get_lang=get_lang,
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
