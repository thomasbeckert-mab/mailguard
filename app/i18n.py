"""Oberflächensprache: Deutsch (Quellsprache) und Englisch.

Die Sprache gilt je Anfrage (Cookie `mg_lang`, sonst Accept-Language des Browsers) und steht in einer
ContextVar – Hintergrundaufgaben ohne Anfrage bleiben Deutsch. Texte stehen als `_("…")` im Code und in
den Vorlagen; Platzhalter im Stil `%(name)s`:

    _("%(n)s Mails verschoben.", n=count)

Katalog neu erzeugen und Übersetzungen kompilieren (babel aus requirements-dev.txt):
    pybabel extract -F babel.cfg -k N_ -o app/locale/messages.pot .
    pybabel update -i app/locale/messages.pot -d app/locale -l en
    pybabel compile -d app/locale
"""
from __future__ import annotations

import gettext
from contextvars import ContextVar
from functools import lru_cache
from pathlib import Path

LANGUAGES = {"de": "Deutsch", "en": "English"}
DEFAULT_LANG = "de"
LANG_COOKIE = "mg_lang"
LOCALE_DIR = Path(__file__).parent / "locale"

_current: ContextVar[str] = ContextVar("mailguard_lang", default=DEFAULT_LANG)


@lru_cache(maxsize=None)
def _catalog(lang: str) -> gettext.NullTranslations:
    if lang == DEFAULT_LANG:
        return gettext.NullTranslations()
    try:
        return gettext.translation("messages", localedir=str(LOCALE_DIR), languages=[lang])
    except OSError:
        return gettext.NullTranslations()


def get_lang() -> str:
    return _current.get()


def set_lang(lang: str):
    """Setzt die Sprache für den laufenden Kontext; gibt das Token für `reset_lang` zurück."""
    return _current.set(lang if lang in LANGUAGES else DEFAULT_LANG)


def reset_lang(token) -> None:
    _current.reset(token)


def gettext_(message: str) -> str:
    return _catalog(_current.get()).gettext(message)


def ngettext_(singular: str, plural: str, n: int) -> str:
    return _catalog(_current.get()).ngettext(singular, plural, n)


def pgettext_(context: str, message: str) -> str:
    return _catalog(_current.get()).pgettext(context, message)


def npgettext_(context: str, singular: str, plural: str, n: int) -> str:
    return _catalog(_current.get()).npgettext(context, singular, plural, n)


pgettext = pgettext_  # Name, den pybabel als Schlüsselwort kennt (Kontext, Text)


def _(message: str, /, **values) -> str:
    """Übersetzt `message`; mit Schlüsselwörtern werden `%(name)s`-Platzhalter danach ersetzt."""
    text = gettext_(message)
    return text % values if values else text


def N_(message: str) -> str:
    """Markiert einen Text für die Übersetzung, ohne ihn schon zu übersetzen (Tabellen, Konstanten)."""
    return message


def negotiate(cookie: str | None, accept_language: str | None) -> str:
    """Gewählte Sprache: Cookie vor Browser-Einstellung, sonst Deutsch."""
    if cookie in LANGUAGES:
        return cookie  # type: ignore[return-value]
    best, best_q = DEFAULT_LANG, -1.0
    for part in (accept_language or "").split(","):
        tag, _sep, params = part.strip().partition(";")
        code = tag.strip().lower().split("-")[0]
        if code not in LANGUAGES:
            continue
        q = 1.0
        for p in params.split(";"):
            k, _s, v = p.strip().partition("=")
            if k == "q":
                try:
                    q = float(v)
                except ValueError:
                    q = 0.0
        if q > best_q:
            best, best_q = code, q
    return best


class LanguageMiddleware:
    """ASGI-Middleware: legt die Sprache der Anfrage fest (gilt auch für Fehlerseiten und Flash-Texte)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        cookie = None
        for item in headers.get("cookie", "").split(";"):
            name, _sep, value = item.strip().partition("=")
            if name == LANG_COOKIE:
                cookie = value.strip()
        token = set_lang(negotiate(cookie, headers.get("accept-language")))
        try:
            await self.app(scope, receive, send)
        finally:
            reset_lang(token)
