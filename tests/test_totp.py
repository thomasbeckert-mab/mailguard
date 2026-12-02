"""Zwei-Faktor-Anmeldung: TOTP nach RFC 6238, Wiederherstellungscodes, Login-Ablauf, Admin-Pflicht."""
from __future__ import annotations

import re

from sqlalchemy import select

from app.auth import totp
from app.auth.crypto import get_secret_box
from app.config import get_settings
from app.db.models import User
from app.services.users import UserService
from tests.conftest import ADMIN_PW, csrf_from, login
from tests.test_web import as_user, data, token, web  # noqa: F401  (Fixtures)

RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # ASCII "12345678901234567890"


def test_rfc6238_vectors():
    # RFC 6238 Anhang B (SHA-1, 8 Ziffern) – die letzten 6 Ziffern
    assert totp.code_at(RFC_SECRET, 59 // 30) == "287082"
    assert totp.code_at(RFC_SECRET, 1111111109 // 30) == "081804"
    assert totp.code_at(RFC_SECRET, 1234567890 // 30) == "005924"


def test_verify_window_and_replay():
    now = 1_700_000_000
    step = totp.current_step(now)
    code = totp.code_at(RFC_SECRET, step)
    assert totp.verify(RFC_SECRET, code, now=now) == step
    assert totp.verify(RFC_SECRET, code[:3] + " " + code[3:], now=now) == step  # Leerzeichen egal
    assert totp.verify(RFC_SECRET, totp.code_at(RFC_SECRET, step - 1), now=now) == step - 1  # Uhr leicht hinterher
    assert totp.verify(RFC_SECRET, totp.code_at(RFC_SECRET, step - 2), now=now) is None
    assert totp.verify(RFC_SECRET, code, last_step=step, now=now) is None  # schon benutzt
    assert totp.verify(RFC_SECRET, "12345", now=now) is None


def test_recovery_codes_single_use():
    codes = totp.new_recovery_codes()
    assert len(codes) == 10 and len(set(codes)) == 10
    hashes = [totp.hash_recovery(c) for c in codes]
    rest = totp.use_recovery(hashes, codes[3].upper().replace("-", " "))
    assert rest is not None and len(rest) == 9
    assert totp.use_recovery(rest, codes[3]) is None


def _enable(c, db, username: str) -> tuple[str, list[str]]:
    """Einrichtung über die Oberfläche durchlaufen; liefert Schlüssel und Wiederherstellungscodes."""
    page = c.get("/profile/2fa")
    assert page.status_code == 200 and "<svg" in page.text
    secret = re.search(r'class="mono totp-secret">([A-Z2-7 ]+)<', page.text).group(1).replace(" ", "")
    csrf = re.search(r'name="csrf-token" content="([^"]+)"', page.text).group(1)
    # falscher Code
    bad = c.post("/profile/2fa", data={"csrf_token": csrf, "code": "000000"})
    assert bad.status_code == 400 and "stimmt nicht" in bad.text
    r = c.post("/profile/2fa", data={"csrf_token": csrf, "code": totp.code_at(secret, totp.current_step())})
    assert r.status_code == 200 and "Wiederherstellungscodes" in r.text
    codes = re.findall(r"<li>([a-z2-9]{5}-[a-z2-9]{5})</li>", r.text)
    assert len(codes) == 10
    db.expire_all()
    assert db.scalar(select(User).where(User.username == username)).totp_enabled
    return secret, codes


def _second_step(c, code: str):
    page = c.get("/login")  # nur für das Pre-Login-CSRF-Cookie
    return c.post("/login/2fa", data={"csrf_token": c.cookies.get("mg_csrf") or csrf_from(page.text), "code": code},
                  follow_redirects=False)


def test_login_with_totp(web, data, db):
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    secret, codes = _enable(c, db, "alice")
    c.cookies.clear()
    r = login(c, "alice", "alice-passwort")
    assert r.status_code == 200 and "Bestätigungscode" in r.text and "mg_session" not in c.cookies
    assert c.get("/", follow_redirects=False).status_code == 303  # noch nicht angemeldet
    # Der beim Einrichten benutzte Code ist verbraucht – den nächsten Zeitschritt nehmen
    used = db.scalar(select(User).where(User.username == "alice")).totp_last_step
    assert _second_step(c, "123456").status_code == 401
    # Wiederherstellungscode funktioniert genau einmal
    r = _second_step(c, codes[0])
    assert r.status_code == 303 and "mg_session" in c.cookies
    db.expire_all()
    u = db.scalar(select(User).where(User.username == "alice"))
    assert len(u.totp_recovery) == 9 and u.totp_last_step == used
    c.cookies.clear()
    login(c, "alice", "alice-passwort")
    assert _second_step(c, codes[0]).status_code == 401


def test_second_step_needs_password_first(web, data):
    c, _ = web
    c.cookies.clear()
    r = _second_step(c, "123456")
    assert r.status_code == 401 and "abgelaufen" in r.text


def test_admin_requires_totp_and_resets(web, data, db):
    c, _ = web
    as_user(c, "admin", ADMIN_PW)
    t = token(c, "/admin/users")
    # Admin muss es zuerst selbst eingerichtet haben
    r = c.post("/admin/users/require-totp", data={"csrf_token": t, "enabled": "1"})
    assert "zuerst für dich selbst" in r.text
    _enable(c, db, "admin")
    c.post("/admin/users/require-totp", data={"csrf_token": token(c, "/admin/users"), "enabled": "1"})
    assert UserService(db, get_settings()).require_totp()
    # Alice ohne 2FA wird auf die Einrichtung umgeleitet – jede Seite, bis sie fertig ist
    c.cookies.clear()
    login(c, "alice", "alice-passwort")
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/profile/2fa"
    assert c.get("/mailboxes", follow_redirects=False).headers["location"] == "/profile/2fa"
    assert "schreibt die Zwei-Faktor-Anmeldung vor" in c.get("/profile/2fa").text
    _enable(c, db, "alice")
    assert c.get("/", follow_redirects=False).status_code == 200
    # Ausschalten ist bei Pflicht nicht möglich
    r = c.post("/profile/2fa/disable", data={"csrf_token": token(c, "/profile"), "password": "alice-passwort",
                                             "code": "000000"})
    assert "vorgeschrieben" in r.text
    # Admin setzt Alice zurück: Sitzungen enden, Einrichtung beginnt neu
    alice_id = data["alice"].id
    c.cookies.clear()
    login(c, "admin", ADMIN_PW)
    db.expire_all()  # Admin hat 2FA -> zweiter Schritt nötig
    admin = db.scalar(select(User).where(User.username == "admin"))
    secret_admin = get_secret_box().decrypt(admin.totp_secret_enc)
    step = totp.current_step()
    code = totp.code_at(secret_admin, step + 1 if admin.totp_last_step and admin.totp_last_step >= step else step)
    assert _second_step(c, code).status_code == 303
    c.post(f"/admin/users/{alice_id}/totp-reset", data={"csrf_token": token(c, "/admin/users")})
    db.expire_all()
    assert not db.get(User, alice_id).totp_enabled


def test_disable_totp(web, data, db):
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    secret, codes = _enable(c, db, "alice")
    t = token(c, "/profile")
    assert "Passwort stimmt nicht" in c.post("/profile/2fa/disable",
                                             data={"csrf_token": t, "password": "falsch", "code": codes[1]}).text
    r = c.post("/profile/2fa/disable", data={"csrf_token": t, "password": "alice-passwort", "code": codes[1]},
               follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    u = db.scalar(select(User).where(User.username == "alice"))
    assert not u.totp_enabled and u.totp_recovery is None


def test_qr_svg_scales_instead_of_clipping():
    """Regression: feste width/height ohne viewBox – per CSS auf 220 px gesetzt, wurde der Code abgeschnitten."""
    import re

    svg = totp.qr_svg("otpauth://totp/mailguard:alice?secret=JBSWY3DPEHPK3PXP&issuer=mailguard")
    head = svg[:svg.index(">")]
    assert re.search(r'viewBox="0 0 (\d+) \1"', head)
    assert "width=" not in head and "height=" not in head
