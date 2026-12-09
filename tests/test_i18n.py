"""Oberflächensprache: Auswahl je Anfrage, Umschalter, englische Texte und vollständiger Katalog."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.i18n import LANG_COOKIE, _, negotiate, reset_lang, set_lang
from tests.conftest import ADMIN_PW, login

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def client(db, settings):
    from app.main import create_app

    with TestClient(create_app(settings, run_startup=False)) as c:
        yield c


@pytest.mark.parametrize("cookie,header,expected", [
    (None, None, "de"),
    (None, "en-US,en;q=0.9", "en"),
    (None, "de-DE,de;q=0.9,en;q=0.8", "de"),
    (None, "fr-FR,fr;q=0.9,en;q=0.5", "en"),
    (None, "fr-FR", "de"),
    (None, "en;q=0.3,de;q=0.7", "de"),
    ("en", "de-DE", "en"),
    ("de", "en-US", "de"),
    ("xx", "en-US", "en"),
])
def test_negotiate(cookie, header, expected):
    assert negotiate(cookie, header) == expected


def test_gettext_follows_context_and_formats():
    token = set_lang("en")
    try:
        assert _("Nicht gefunden") == "Not found"
        assert _("„%(value)s“ zur Blacklist hinzugefügt.", value="x.test") == "“x.test” added to the blacklist."
    finally:
        reset_lang(token)
    assert _("Nicht gefunden") == "Nicht gefunden"  # außerhalb: Deutsch
    assert _("Unbekannter Text %(n)s", n=3) == "Unbekannter Text 3"


def test_login_page_language_from_browser(client):
    de = client.get("/login")
    assert '<html lang="de">' in de.text and "Anmelden" in de.text
    en = client.get("/login", headers={"Accept-Language": "en-GB,en;q=0.9"})
    assert '<html lang="en">' in en.text and "Sign in" in en.text and "Anmelden" not in en.text
    assert 'href="/lang/de?next=/login"' in en.text  # Umschalter zurück auf Deutsch


def test_switch_sets_cookie_and_returns(client):
    r = client.get("/lang/en?next=/login", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert f"{LANG_COOKIE}=en" in r.headers["set-cookie"]
    page = client.get("/login", headers={"Accept-Language": "de-DE"})  # Cookie schlägt Browser
    assert '<html lang="en">' in page.text


@pytest.mark.parametrize("target", ["//evil.example/x", "https://evil.example/", "/\\evil.example", "evil"])
def test_switch_rejects_foreign_targets(client, target):
    r = client.get("/lang/en", params={"next": target}, follow_redirects=False)
    assert r.headers["location"] == "/"


def test_unknown_language_is_ignored(client):
    r = client.get("/lang/xx?next=/login", follow_redirects=False)
    assert r.status_code == 303 and "set-cookie" not in r.headers


def test_signed_in_pages_and_flash_in_english(client):
    client.cookies.set(LANG_COOKIE, "en")
    assert login(client, "admin", ADMIN_PW).status_code == 303
    page = client.get("/")
    assert "Dashboard" in page.text and "Mailboxes" in page.text and "Postfächer" not in page.text
    profile = client.get("/profile")
    assert "Change password" in profile.text and "Language" in profile.text
    csrf = re.search(r'name="csrf-token" content="([^"]+)"', profile.text).group(1)
    r = client.post("/profile/password", data={"csrf_token": csrf, "current": "x", "new": "a", "repeat": "b"})
    assert "The new passwords do not match." in r.text
    assert client.get("/gibt-es-nicht").status_code == 404


def test_error_page_in_english(client):
    client.cookies.set(LANG_COOKIE, "en")
    login(client, "admin", ADMIN_PW)
    r = client.get("/mailboxes/999999/edit")
    assert r.status_code == 404 and "Not found" in r.text


def test_catalog_complete_and_placeholders_match(tmp_path):
    """Jeder markierte Text hat eine englische Übersetzung mit denselben Platzhaltern."""
    pytest.importorskip("babel")
    from babel.messages.pofile import read_po

    pot = tmp_path / "messages.pot"
    subprocess.run([sys.executable, "-m", "babel.messages.frontend", "extract", "-F", "babel.cfg", "-k", "N_",
                    "--no-location", "-o", str(pot), "."], cwd=ROOT, check=True, capture_output=True)
    ids = {(m.context, m.id) for m in read_po(pot.open("rb")) if m.id}
    po = {(m.context, m.id): m.string
          for m in read_po((ROOT / "app/locale/en/LC_MESSAGES/messages.po").open("rb")) if m.id}
    missing = sorted(i for i in ids if not po.get(i))
    assert not missing, f"Ohne Übersetzung (pybabel extract/update, siehe app/i18n.py): {missing[:10]}"
    ph = re.compile(r"%\(\w+\)s|%%")
    wrong = [i for i in ids if sorted(ph.findall(i[1])) != sorted(ph.findall(po[i]))]
    assert not wrong, wrong[:10]


def test_compiled_catalog_matches_po():
    """messages.mo ist aktuell (pybabel compile nach jeder Änderung an messages.po)."""
    pytest.importorskip("babel")
    from babel.messages.mofile import read_mo
    from babel.messages.pofile import read_po

    base = ROOT / "app/locale/en/LC_MESSAGES"
    po = {(m.context, m.id): m.string for m in read_po((base / "messages.po").open("rb")) if m.id}
    mo = {(m.context, m.id): m.string for m in read_mo((base / "messages.mo").open("rb")) if m.id}
    assert po == mo
