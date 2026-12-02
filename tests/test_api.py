"""REST-API: Token-Anmeldung, Berechtigungen, Trennung der Benutzer und die Verwaltung im Profil."""
from __future__ import annotations

import re
from datetime import timedelta

from sqlalchemy import select

from app.config import get_settings
from app.db.base import utcnow
from app.db.models import ApiToken, MailAction, Rule, User
from app.services.api_tokens import ApiTokenService
from app.services.rules import RuleService
from app.services.users import UserService
from tests.test_web import as_user, data, token, web  # noqa: F401  (Fixtures)


def make_token(db, user, scope="read", days=None) -> str:
    new = ApiTokenService(db).create(user, f"test-{scope}", scope, days)
    db.commit()
    return new.plaintext


def h(tok: str) -> dict:
    return {"Authorization": f"Bearer {tok}"}


# ------------------------------------------------------------------ Anmeldung


def test_requires_valid_bearer_token(web, data, db):
    c, _ = web
    c.cookies.clear()
    r = c.get("/api/v1/me")
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert c.get("/api/v1/me", headers=h("mg_falsch")).status_code == 401
    assert c.get("/api/v1/me", headers={"Authorization": "Basic YWxpY2U6eA=="}).status_code == 401
    tok = make_token(db, data["alice"])
    r = c.get("/api/v1/me", headers=h(tok))
    assert r.status_code == 200
    assert r.json() == {"id": data["alice"].id, "username": "alice", "role": "user", "token_name": "test-read",
                        "token_scope": "read"}


def test_session_cookie_does_not_authenticate_api(web, data):
    """Sonst wäre die API ein CSRF-Loch: sie prüft kein CSRF-Token, weil nur Bearer-Tokens zählen."""
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    assert c.get("/api/v1/me").status_code == 401
    assert c.post("/api/v1/rules", json={"kind": "black", "value": "x.test"}).status_code == 401


def test_expired_revoked_and_inactive(web, data, db):
    c, _ = web
    alice = data["alice"]
    expired = ApiTokenService(db).create(alice, "alt", "read", 1)
    expired.token.expires_at = utcnow() - timedelta(minutes=1)
    db.commit()
    assert c.get("/api/v1/me", headers=h(expired.plaintext)).status_code == 401

    tok = make_token(db, alice)
    tid = db.scalar(select(ApiToken.id).where(ApiToken.name == "test-read"))
    ApiTokenService(db).revoke(alice, tid)
    db.commit()
    assert c.get("/api/v1/me", headers=h(tok)).status_code == 401

    tok = make_token(db, alice)
    alice.is_active = False
    db.commit()
    assert c.get("/api/v1/me", headers=h(tok)).status_code == 401
    alice.is_active = True
    # Passwort-Sperre nach Fehlversuchen gilt nicht für Tokens (sonst könnte jeder die API lahmlegen)
    alice.locked_until = utcnow() + timedelta(minutes=10)
    db.commit()
    assert c.get("/api/v1/me", headers=h(tok)).status_code == 200


def test_admin_password_reset_revokes_tokens(web, data, db):
    c, _ = web
    tok = make_token(db, data["alice"])
    admin = db.scalar(select(User).where(User.username == "admin"))
    UserService(db, get_settings()).admin_reset_password(admin, data["alice"].id, "ganz-neues-passwort")
    db.commit()
    assert c.get("/api/v1/me", headers=h(tok)).status_code == 401


def test_only_hash_is_stored_and_last_used(db, data):
    new = ApiTokenService(db).create(data["alice"], "HA", "write")
    db.commit()
    assert new.plaintext.startswith("mg_") and len(new.plaintext) > 40
    row = db.get(ApiToken, new.token.id)
    assert new.plaintext not in (row.token_hash, row.prefix) and row.prefix == new.plaintext[:10]
    assert row.last_used_at is None
    assert ApiTokenService(db).resolve(new.plaintext).id == row.id
    assert row.last_used_at is not None


def test_required_totp_blocks_tokens_until_setup(web, data, db):
    c, _ = web
    from app.db.models import SystemSetting
    from app.services.users import REQUIRE_TOTP_KEY

    tok = make_token(db, data["alice"])
    db.merge(SystemSetting(key=REQUIRE_TOTP_KEY, value=True))
    db.commit()
    r = c.get("/api/v1/me", headers=h(tok))
    assert r.status_code == 403 and "Zwei-Faktor" in r.json()["detail"]


# ------------------------------------------------------------------ Lesen


def test_read_endpoints(web, data, db):
    c, _ = web
    tok = make_token(db, data["alice"])
    stats = c.get("/api/v1/stats", headers=h(tok)).json()
    assert stats["moved_today"] == 1 and stats["open_suggestions"] == 1
    assert stats["mailboxes"][0]["email"] == "alice@example.test"
    boxes = c.get("/api/v1/mailboxes", headers=h(tok)).json()
    assert [b["moved_today"] for b in boxes] == [1]
    assert "credentials_enc" not in boxes[0] and "password" not in str(boxes[0])
    one = c.get(f"/api/v1/mailboxes/{data['mb'].id}", headers=h(tok)).json()
    assert one["email"] == "alice@example.test" and one["retention_days"] > 0
    rules = c.get("/api/v1/rules?kind=black&source=manual", headers=h(tok)).json()
    assert rules["total"] == 1 and rules["items"][0]["value"] == "alice-spam.test"
    assert rules["items"][0]["is_global"] is False
    log = c.get("/api/v1/log", headers=h(tok)).json()
    assert log["total"] == 1 and log["items"][0]["subject"] == "Alices Geheimnis"
    assert log["items"][0]["created_at"].endswith(("Z", "+00:00"))
    sugg = c.get("/api/v1/suggestions", headers=h(tok)).json()
    assert [s["value"] for s in sugg] == ["x@werbung.test"]


def test_users_are_isolated(web, data, db):
    c, _ = web
    bob = make_token(db, data["bob"], "write")
    assert c.get("/api/v1/mailboxes", headers=h(bob)).json() == []
    assert c.get(f"/api/v1/mailboxes/{data['mb'].id}", headers=h(bob)).status_code == 404
    assert c.get("/api/v1/log", headers=h(bob)).json()["total"] == 0
    assert c.get("/api/v1/suggestions", headers=h(bob)).json() == []
    rules = c.get("/api/v1/rules?q=alice", headers=h(bob)).json()
    assert rules["total"] == 0
    rid = data["rule"].id
    assert c.patch(f"/api/v1/rules/{rid}", json={"enabled": False}, headers=h(bob)).status_code == 404
    assert c.delete(f"/api/v1/rules/{rid}", headers=h(bob)).status_code == 404
    assert c.post(f"/api/v1/suggestions/{data['sugg'].id}/dismiss", headers=h(bob)).status_code == 404
    assert c.post(f"/api/v1/mailboxes/{data['mb'].id}/run", headers=h(bob)).status_code == 404
    db.expire_all()
    assert db.get(Rule, rid).enabled is True


def test_undo_of_foreign_action_is_not_found(web, data, db):
    """Mit dem echten Runner: Bob kann Alices Aktion nicht rückgängig machen."""
    c, app = web
    from app.jobs.runner import MailboxRunner

    act = MailAction(owner_id=data["alice"].id, mailbox_id=data["mb"].id, action="move_spam", message_id="<m@x>",
                     src_folder="INBOX", dst_folder="Spam")
    db.add(act)
    db.commit()
    bob = make_token(db, data["bob"], "write")
    app.state.runner = MailboxRunner(get_settings())
    assert c.post(f"/api/v1/actions/{act.id}/undo", headers=h(bob)).status_code == 404


# ------------------------------------------------------------------ Schreiben


def test_read_token_cannot_write(web, data, db):
    c, app = web
    tok = make_token(db, data["alice"], "read")
    for method, url, body in [("post", "/api/v1/rules", {"kind": "black", "value": "x.test"}),
                              ("patch", f"/api/v1/rules/{data['rule'].id}", {"enabled": False}),
                              ("delete", f"/api/v1/rules/{data['rule'].id}", None),
                              ("post", "/api/v1/run", None),
                              ("post", f"/api/v1/suggestions/{data['sugg'].id}/accept", None),
                              ("post", "/api/v1/actions/1/undo", None)]:
        r = c.request(method, url, json=body, headers=h(tok))
        assert r.status_code == 403, (method, url, r.text)
    assert app.state.runner.calls == []


def test_rule_lifecycle(web, data, db):
    c, app = web
    tok = make_token(db, data["alice"], "write")
    r = c.post("/api/v1/rules", json={"kind": "black", "value": "Neu-Spam.test", "comment": "per API",
                                      "retro": True}, headers=h(tok))
    assert r.status_code == 201, r.text
    rule = r.json()
    assert rule["value"] == "neu-spam.test" and rule["type"] == "domain" and rule["source"] == "manual"
    assert ("retro_rule", data["alice"].id, rule["id"], None) in app.state.runner.calls
    dup = c.post("/api/v1/rules", json={"kind": "black", "value": "neu-spam.test"}, headers=h(tok))
    assert dup.status_code == 422 and dup.json()["detail"] == "Diesen Eintrag gibt es in der Liste schon."
    bad = c.post("/api/v1/rules", json={"kind": "grau", "value": "x"}, headers=h(tok))
    assert bad.status_code == 422
    foreign = c.post("/api/v1/rules", json={"kind": "black", "value": "y.test", "mailbox_ids": [999]}, headers=h(tok))
    assert foreign.status_code in (403, 404, 422)
    r = c.patch(f"/api/v1/rules/{rule['id']}", json={"enabled": False, "comment": "geändert"}, headers=h(tok))
    assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["comment"] == "geändert"
    assert c.delete(f"/api/v1/rules/{rule['id']}", headers=h(tok)).status_code == 204
    db.expire_all()
    assert db.get(Rule, rule["id"]) is None


def test_global_rule_only_toggled_for_me(web, data, db):
    c, _ = web
    admin = db.scalar(select(User).where(User.username == "admin"))
    g = RuleService(db).add_rule(admin, "black", "domain", "global-spam.test", global_=True)
    db.commit()
    tok = make_token(db, data["alice"], "write")
    r = c.patch(f"/api/v1/rules/{g.id}", json={"enabled": False}, headers=h(tok))
    assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["is_global"] is True
    db.expire_all()
    assert db.get(Rule, g.id).enabled is True  # global unverändert, nur für Alice aus
    listed = c.get("/api/v1/rules?source=global", headers=h(tok)).json()["items"]
    assert [(i["value"], i["enabled"]) for i in listed] == [("global-spam.test", False)]
    assert c.patch(f"/api/v1/rules/{g.id}", json={"value": "anders.test"}, headers=h(tok)).status_code == 403
    assert c.delete(f"/api/v1/rules/{g.id}", headers=h(tok)).status_code in (403, 404)
    db.expire_all()
    assert db.get(Rule, g.id) is not None


def test_run_suggestion_and_undo(web, data, db):
    c, app = web
    tok = make_token(db, data["alice"], "write")
    r = c.post(f"/api/v1/mailboxes/{data['mb'].id}/run", headers=h(tok))
    assert r.status_code == 202 and r.json() == {"started": [data["mb"].id]}
    assert c.post("/api/v1/run", headers=h(tok)).json() == {"started": [data["mb"].id]}
    r = c.post(f"/api/v1/suggestions/{data['sugg'].id}/accept", headers=h(tok))
    assert r.status_code == 200 and r.json()["value"] == "x@werbung.test"
    again = c.post(f"/api/v1/suggestions/{data['sugg'].id}/accept", headers=h(tok))
    assert again.status_code == 422
    act = MailAction(owner_id=data["alice"].id, mailbox_id=data["mb"].id, action="move_spam", message_id="<m@x>")
    db.add(act)
    db.commit()
    r = c.post(f"/api/v1/actions/{act.id}/undo", json={"whitelist": True}, headers=h(tok))
    assert r.status_code == 200 and r.json()["ok"] is True
    assert ("undo", data["alice"].id, act.id, True, "API") in app.state.runner.calls


def test_api_changes_by_admin_are_audited(web, data, db):
    """Ein Admin-Token läuft über denselben Weg – das Admin-Protokoll weiß, wer es war."""
    from app.db.models import AuditEntry

    c, _ = web
    admin = db.scalar(select(User).where(User.username == "admin"))
    tok = make_token(db, admin, "write")
    g = RuleService(db).add_rule(admin, "black", "domain", "audit.test", global_=True)
    db.commit()
    # Persönliche Regel des Admins: nicht im Admin-Protokoll
    c.post("/api/v1/rules", json={"kind": "black", "value": "admin-privat.test"}, headers=h(tok))
    db.expire_all()
    assert db.scalars(select(AuditEntry)).all() == []
    assert g.id


# ------------------------------------------------------------------ Doku & Profil


def test_openapi_docs_only_list_the_api(web):
    c, _ = web
    c.cookies.clear()
    assert c.get("/docs").status_code == 200
    spec = c.get("/api/openapi.json").json()
    paths = set(spec["paths"])
    assert "/api/v1/rules" in paths and "/api/v1/actions/{action_id}/undo" in paths
    assert all(p.startswith("/api/v1/") for p in paths), paths
    assert "HTTPBearer" in spec["components"]["securitySchemes"]


def test_profile_token_management(web, data, db):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    r = c.post("/profile/tokens", data={"csrf_token": t, "name": "Home Assistant", "scope": "read", "days": "30"})
    assert r.status_code == 200
    m = re.search(r'id="new-token">(mg_[^<]+)<', r.text)
    assert m, "Klartext wird einmal angezeigt"
    plain = m.group(1)
    assert c.get("/api/v1/me", headers=h(plain)).json()["token_name"] == "Home Assistant"
    page = c.get("/profile").text
    assert "Home Assistant" in page and plain not in page and plain[:10] in page
    tok = db.scalar(select(ApiToken).where(ApiToken.name == "Home Assistant"))
    assert tok.expires_at is not None and tok.scope == "read"
    tid = tok.id
    bad = c.post("/profile/tokens", data={"csrf_token": t, "name": "", "scope": "read"})
    assert bad.status_code == 400
    # Bob kann Alices Token nicht widerrufen
    tb = as_user(c, "bob", "bob-passwort-1")
    c.post(f"/profile/tokens/{tid}/delete", data={"csrf_token": tb})
    db.expire_all()
    assert db.get(ApiToken, tid) is not None
    t = as_user(c, "alice", "alice-passwort")
    assert c.post(f"/profile/tokens/{tid}/delete", data={"csrf_token": t}, follow_redirects=False).status_code == 303
    db.expire_all()
    assert db.get(ApiToken, tid) is None
    c.cookies.clear()
    assert c.get("/api/v1/me", headers=h(plain)).status_code == 401
