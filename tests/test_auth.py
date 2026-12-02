"""Anmeldung, Sperre, Sessions, CSRF, Proxy-Header, Admin-Rechte."""
from __future__ import annotations

from datetime import timedelta

import pytest

from app.config import get_settings
from app.db.base import utcnow
from app.db.models import ROLE_ADMIN, ROLE_USER, User
from app.services.errors import AuthError, Forbidden, ValidationError
from app.services.users import UserService
from tests.conftest import ADMIN_PW, csrf_from, login


def svc(db):
    return UserService(db, get_settings())


def test_bootstrap_admin_created_once(db):
    admin = svc(db).by_username("admin")
    assert admin is not None and admin.role == ROLE_ADMIN
    assert admin.password_hash.startswith("$argon2id$")
    assert svc(db).bootstrap_admin() is None


def test_authenticate_success_and_failure(db):
    s = svc(db)
    assert s.authenticate("ADMIN", ADMIN_PW).username == "admin"  # Groß/Klein egal
    with pytest.raises(AuthError):
        s.authenticate("admin", "falsch")
    with pytest.raises(AuthError):
        s.authenticate("gibtsnicht", "egal")


def test_lockout_after_failed_attempts(db, settings):
    s = svc(db)
    for _ in range(settings.max_failed_logins):
        with pytest.raises(AuthError):
            s.authenticate("admin", "falsch")
    with pytest.raises(AuthError, match="Fehlversuche"):
        s.authenticate("admin", ADMIN_PW)  # richtiges Passwort, aber gesperrt
    user = s.by_username("admin")
    user.locked_until = utcnow() - timedelta(seconds=1)
    assert s.authenticate("admin", ADMIN_PW).id == user.id


def test_inactive_user_cannot_login(db):
    s = svc(db)
    admin = s.by_username("admin")
    u = s.create_user("bob", "bob-passwort-1", actor=admin)
    s.set_active(admin, u.id, False)
    with pytest.raises(AuthError):
        s.authenticate("bob", "bob-passwort-1")


def test_password_policy_and_duplicates(db):
    s = svc(db)
    admin = s.by_username("admin")
    with pytest.raises(ValidationError):
        s.create_user("kurz", "123", actor=admin)
    with pytest.raises(ValidationError):
        s.create_user("Admin", "lang-genug-123", actor=admin)
    with pytest.raises(ValidationError):
        s.create_user("böse name", "lang-genug-123", actor=admin)


def test_only_admin_manages_users(db):
    s = svc(db)
    admin = s.by_username("admin")
    alice = s.create_user("alice", "alice-passwort", actor=admin)
    with pytest.raises(Forbidden):
        s.create_user("mallory", "mallory-pass1", actor=alice)
    with pytest.raises(Forbidden):
        s.list_users(alice)
    with pytest.raises(Forbidden):
        s.admin_reset_password(alice, admin.id, "neu-passwort-1")
    with pytest.raises(ValidationError):
        s.set_role(admin, admin.id, ROLE_USER)


def test_admin_stats_contain_no_mail_details(db):
    s = svc(db)
    admin = s.by_username("admin")
    stats = s.user_stats(admin)
    assert set(stats[0]) == {"id", "username", "role", "is_active", "locked", "last_login_at", "mailboxes", "hits_7d", "errors",
                             "totp", "sso"}


def test_sessions_revoked_on_password_reset(db):
    s = svc(db)
    admin = s.by_username("admin")
    bob = s.create_user("bob", "bob-passwort-1", actor=admin)
    info = s.create_session(bob)
    assert s.resolve_session(info.token) is not None
    s.admin_reset_password(admin, bob.id, "bob-passwort-2")
    assert s.resolve_session(info.token) is None


def test_expired_session_rejected(db):
    s = svc(db)
    info = s.create_session(s.by_username("admin"))
    sess = s.resolve_session(info.token)
    sess.expires_at = utcnow() - timedelta(minutes=1)
    assert s.resolve_session(info.token) is None


def test_external_login_creates_user(db):
    s = svc(db)
    u = s.login_external("carol", oidc_sub="sub-123", email="carol@example.org")
    assert u.role == ROLE_USER and u.password_hash is None
    assert s.login_external("anders", oidc_sub="sub-123").id == u.id  # Zuordnung über sub


# ------------------------------------------------------------------ HTTP


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_unauthenticated_redirects_to_login(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    r = client.get("/", headers={"HX-Request": "true"}, follow_redirects=False)
    assert r.status_code == 401 and r.headers["HX-Redirect"] == "/login"


def test_login_flow_and_cookie_flags(client):
    r = login(client, "admin", ADMIN_PW)
    assert r.status_code == 303
    cookie = r.headers["set-cookie"]
    assert "mg_session=" in cookie and "HttpOnly" in cookie and "SameSite=lax" in cookie
    page = client.get("/")
    assert page.status_code == 200 and "Dashboard" in page.text
    assert "Globale Listen" in page.text  # Admin-Navigation


def test_login_wrong_password(client):
    r = login(client, "admin", "falsch")
    assert r.status_code == 401
    assert "falsch" in r.text  # Fehlermeldung, aber kein Hinweis, ob der Benutzer existiert


def test_login_requires_csrf(client):
    client.get("/login")
    r = client.post("/login", data={"username": "admin", "password": ADMIN_PW, "csrf_token": "x"}, follow_redirects=False)
    assert r.status_code == 403


def test_logout_requires_csrf_and_destroys_session(client):
    login(client, "admin", ADMIN_PW)
    page = client.get("/")
    r = client.post("/logout", data={"csrf_token": "falsch"}, follow_redirects=False)
    assert r.status_code == 403
    r = client.post("/logout", data={"csrf_token": csrf_from(page.text)}, follow_redirects=False)
    assert r.status_code == 303
    assert client.get("/", follow_redirects=False).status_code == 303


def test_non_admin_has_no_admin_nav(client, db):
    s = svc(db)
    s.create_user("alice", "alice-passwort", actor=s.by_username("admin"))
    db.commit()
    login(client, "alice", "alice-passwort")
    page = client.get("/")
    assert page.status_code == 200 and "Globale Listen" not in page.text


def test_registration_disabled_by_default(client):
    assert client.get("/register").status_code == 404


def test_proxy_header_login(db, settings, monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import create_app

    monkeypatch.setenv("AUTH_PROXY_HEADER", "Remote-User")
    get_settings.cache_clear()
    with TestClient(create_app(get_settings(), run_startup=False)) as c:
        assert c.get("/", follow_redirects=False).status_code == 303
        r = c.get("/", headers={"Remote-User": "dave"})
        assert r.status_code == 200 and "dave" in r.text
    db.expire_all()
    assert db.query(User).filter_by(username="dave").one().role == ROLE_USER
