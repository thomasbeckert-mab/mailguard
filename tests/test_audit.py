"""Admin-Protokoll: welche Änderungen erfasst werden – und welche nicht."""
from __future__ import annotations

import json

from sqlalchemy import select

from app.db.models import AuditEntry, Rule, User
from app.services import audit
from app.services.rules import RuleService
from tests.conftest import ADMIN_PW
from tests.test_web import as_user, data, token, web  # noqa: F401  (Fixtures)


def entries(db, **flt) -> list[AuditEntry]:
    db.expire_all()
    q = select(AuditEntry).order_by(AuditEntry.id)
    for k, v in flt.items():
        q = q.where(getattr(AuditEntry, k) == v)
    return list(db.scalars(q))


def test_user_management_is_logged_without_secrets(web, data, db):
    c, _ = web
    t = as_user(c, "admin", ADMIN_PW)
    c.post("/admin/users", data={"csrf_token": t, "username": "carol", "password": "carol-passwort-1", "role": "user"})
    carol = db.scalar(select(User).where(User.username == "carol"))
    c.post(f"/admin/users/{carol.id}/role", data={"csrf_token": t, "role": "admin"})
    c.post(f"/admin/users/{carol.id}/password", data={"csrf_token": t, "password": "neues-passwort-99"})
    c.post(f"/admin/users/{carol.id}/delete", data={"csrf_token": t})
    ops = [(e.operation, e.object_label) for e in entries(db, object_type="User")]
    assert ops == [("create", "carol"), ("update", "carol"), ("update", "carol"), ("delete", "carol")]
    log = entries(db, object_type="User")
    assert log[1].changes == {"role": ["user", "admin"]}
    assert log[2].changes == {"password_hash": "geändert"}
    assert log[0].changes["password_hash"] == "geändert"
    dump = json.dumps([e.changes for e in log])
    assert "carol-passwort-1" not in dump and "neues-passwort-99" not in dump and "argon2" not in dump
    assert all(e.actor_name == "admin" for e in log)


def test_global_rules_heuristics_and_settings(web, data, db):
    c, _ = web
    t = as_user(c, "admin", ADMIN_PW)
    c.post("/admin/lists/rules", data={"csrf_token": t, "kind": "black", "type": "domain", "value": "boese.test"})
    rule = db.scalar(select(Rule).where(Rule.value == "boese.test"))
    c.post(f"/admin/lists/rules/{rule.id}/toggle", data={"csrf_token": t, "enabled": "0"})
    c.post(f"/admin/lists/rules/{rule.id}/delete", data={"csrf_token": t})
    rules = entries(db, object_type="Rule")
    assert [e.operation for e in rules] == ["create", "update", "delete"]
    assert rules[0].object_label == "Blacklist · domain · boese.test"
    assert rules[1].changes == {"enabled": [True, False]}
    c.post("/admin/users/require-totp", data={"csrf_token": t, "enabled": ""})
    # Seite zeigt die Einträge, Filter funktioniert
    html = c.get("/admin/audit?type=Rule").text
    assert "boese.test" in html and "Globale Regel" in html
    assert "carol" not in html


def test_not_logged_personal_and_own_and_background(web, data, db):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    c.post("/lists/rules", data={"csrf_token": t, "kind": "black", "type": "domain", "value": "privat.test"})
    c.post("/profile/password", data={"csrf_token": t, "current": "alice-passwort", "new": "alice-passwort-2",
                                      "repeat": "alice-passwort-2"})
    t = as_user(c, "admin", ADMIN_PW)
    c.post("/profile/notifications", data={"csrf_token": t, "apprise_url": "json://localhost/x", "action": "save"})
    # Hintergrund (eigene Session ohne Benutzer): Zähler, Abo-Läufe usw.
    admin = db.scalar(select(User).where(User.username == "admin"))
    RuleService(db).add_rule(admin, "black", "domain", "system.test", global_=True)
    db.commit()
    assert entries(db) == []
    assert c.get("/admin/audit").status_code == 200


def test_only_admins_see_audit_log(web, data):
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    assert c.get("/admin/audit").status_code == 403


def test_hook_ignores_counters(db, data):
    admin = db.scalar(select(User).where(User.username == "admin"))
    rule = RuleService(db).add_rule(admin, "black", "domain", "zaehler.test", global_=True)
    db.commit()
    audit.set_actor(db, admin)
    rule.hits = 5  # vom System fortgeschrieben
    db.commit()
    assert entries(db) == []
    rule.comment = "Kommentar"
    db.commit()
    (e,) = entries(db)
    assert e.changes == {"comment": [None, "Kommentar"]}
    audit.set_actor(db, None)
