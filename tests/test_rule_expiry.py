"""Befristete Regeln (greifen nach Ablauf nicht mehr) und Aufräumen ungenutzter Einträge."""
from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select

from app.db.base import utcnow
from app.db.models import Rule
from app.rules.loader import ruleset_cache
from app.rules.message import parse_headers
from app.services.api_tokens import ApiTokenService
from app.services.errors import ValidationError
from app.services.rules import UNUSED_DAYS, RuleFilter, RuleService, expiry_from_days
from tests.test_web import as_user, data, web  # noqa: F401  (Fixtures)


def blacklisted(db, user, sender: str) -> bool:
    from app.rules.engine import RuleEngine, ScoreStrategy
    from app.rules.loader import context_for

    rs = ruleset_cache.get(db, user)
    msg = parse_headers(f"From: {sender}\r\nSubject: x\r\nMessage-ID: <1@x>\r\n\r\n")
    return RuleEngine(rs, ScoreStrategy(None)).evaluate(msg, context_for(None, rs)).is_spam


def test_expiry_from_days():
    assert expiry_from_days("") is None and expiry_from_days(None) is None and expiry_from_days("0") is None
    d = expiry_from_days("30")
    assert timedelta(days=29, hours=23) < d - utcnow() <= timedelta(days=30)
    for bad in ("-1", "9999", "abc"):
        with pytest.raises(ValidationError):
            expiry_from_days(bad)


def test_expired_rule_stops_matching_even_from_cache(db, data):
    alice = data["alice"]
    rule = RuleService(db).add_rule(alice, "black", "domain", "befristet.test", expires_at=utcnow() + timedelta(hours=1))
    db.commit()
    ruleset_cache.invalidate()
    assert blacklisted(db, alice, "x@befristet.test")
    # Ablauf ohne Änderungsereignis (Zeit vergeht): der gecachte Regelsatz merkt es selbst
    db.execute(Rule.__table__.update().where(Rule.id == rule.id).values(expires_at=utcnow() - timedelta(seconds=1)))
    db.commit()
    cached = ruleset_cache._data[alice.id]
    cached.valid_until = utcnow() - timedelta(seconds=1)
    assert not blacklisted(db, alice, "x@befristet.test")


def test_unused_and_expired_listing_and_cleanup(db, data):
    alice, svc = data["alice"], RuleService(db)
    old = utcnow() - timedelta(days=UNUSED_DAYS + 10)
    never = svc.add_rule(alice, "black", "domain", "nie-getroffen.test")
    long_ago = svc.add_rule(alice, "black", "domain", "lange-her.test")
    recent = svc.add_rule(alice, "black", "domain", "kuerzlich.test")
    young = svc.add_rule(alice, "black", "domain", "neu.test")
    learned = svc.add_rule(alice, "white", "address", "kontakt@freund.test", source="sent")
    expired = svc.add_rule(alice, "black", "domain", "abgelaufen.test", expires_at=utcnow() - timedelta(days=1))
    for r in (never, long_ago, recent, learned, expired):
        r.created_at = old
    long_ago.last_hit_at = old
    recent.last_hit_at = utcnow() - timedelta(days=3)
    bob_rule = svc.add_rule(data["bob"], "black", "domain", "bob.test")
    bob_rule.created_at = old
    db.commit()
    unused, _ = svc.list_rules(alice, RuleFilter(kind="black", source="unused"))
    assert sorted(r.value for r in unused) == ["lange-her.test", "nie-getroffen.test"]
    assert svc.list_rules(alice, RuleFilter(kind="white", source="unused"))[1] == 0  # Gesendet-Kontakte nie
    exp, _ = svc.list_rules(alice, RuleFilter(kind="black", source="expired"))
    assert [r.value for r in exp] == ["abgelaufen.test"]
    assert svc.cleanup_counts(alice, "black") == {"unused": 2, "expired": 1}
    assert svc.cleanup(alice, "black", "unused") == 2
    assert svc.cleanup(alice, "black", "expired") == 1
    db.commit()
    left = set(db.scalars(select(Rule.value)))
    assert {"kuerzlich.test", "neu.test", "bob.test", "kontakt@freund.test", "alice-spam.test"} <= left
    assert not {"nie-getroffen.test", "lange-her.test", "abgelaufen.test"} & left
    with pytest.raises(ValidationError):
        svc.cleanup(alice, "black", "alles")


def test_web_add_edit_and_cleanup(web, data, db):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    c.post("/lists/rules", data={"csrf_token": t, "kind": "black", "value": "kurz.test", "days": "30"})
    rule = db.scalar(select(Rule).where(Rule.value == "kurz.test"))
    assert rule.expires_at is not None
    rid = rule.id
    html = c.get("/lists?tab=black").text
    assert "kurz.test" in html and "bis " in html
    # verlängern -> unbefristet
    c.post(f"/lists/rules/{rule.id}/edit", data={"csrf_token": t, "type": "domain", "value": "kurz.test",
                                                 "comment": "", "expiry": "none"})
    db.expire_all()
    assert db.get(Rule, rule.id).expires_at is None
    # unverändert lassen (leere Auswahl) behält die Frist
    c.post(f"/lists/rules/{rule.id}/edit", data={"csrf_token": t, "type": "domain", "value": "kurz.test",
                                                 "comment": "", "expiry": "7"})
    c.post(f"/lists/rules/{rule.id}/edit", data={"csrf_token": t, "type": "domain", "value": "kurz.test",
                                                 "comment": "x", "expiry": ""})
    db.expire_all()
    assert db.get(Rule, rule.id).expires_at is not None
    # abgelaufen -> Hinweis und Aufräumen
    db.get(Rule, rule.id).expires_at = utcnow() - timedelta(minutes=1)
    db.commit()
    html = c.get("/lists?tab=black").text
    assert "abgelaufen" in html and "1 abgelaufener Eintrag" in html
    page = c.get("/lists?tab=black&source=expired").text
    assert "kurz.test" in page and "alice-spam.test" not in page and "Alle 1 löschen" in page
    c.post("/lists/cleanup", data={"csrf_token": t, "kind": "black", "what": "expired"})
    db.expire_all()
    assert db.get(Rule, rid) is None and db.scalar(select(Rule).where(Rule.value == "alice-spam.test"))


def test_api_expiry(web, data, db):
    c, _ = web
    tok = ApiTokenService(db).create(data["alice"], "t", "write").plaintext
    db.commit()
    h = {"Authorization": f"Bearer {tok}"}
    r = c.post("/api/v1/rules", json={"kind": "black", "value": "api-befristet.test", "expires_days": 7}, headers=h)
    assert r.status_code == 201 and r.json()["expires_at"]
    r = c.patch(f"/api/v1/rules/{r.json()['id']}", json={"expires_days": 0}, headers=h)
    assert r.status_code == 200 and r.json()["expires_at"] is None
    assert c.get("/api/v1/rules?source=unused", headers=h).json()["total"] == 0
