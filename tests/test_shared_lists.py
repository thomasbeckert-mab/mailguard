"""Geteilte Listen: Wirkung für alle Mitglieder, Rechte, keine Postfächer sichtbar."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from app.db.models import Rule
from app.rules.engine import RuleEngine, ScoreStrategy
from app.rules.loader import context_for, ruleset_cache
from app.rules.message import parse_headers
from app.services.errors import Forbidden, NotFound, ValidationError
from app.services.rules import RuleFilter, RuleService
from app.services.shared_lists import SharedListService
from tests.test_web import as_user, data, web  # noqa: F401  (Fixtures)


def decision(db, user, sender):
    rs = ruleset_cache.get(db, user)
    return RuleEngine(rs, ScoreStrategy(None)).evaluate(parse_headers(f"From: {sender}\r\n\r\n".encode()),
                                                        context_for(None, rs))


def test_entries_apply_to_all_members_and_cache_refreshes(db, data):
    alice, bob = data["alice"], data["bob"]
    svc = SharedListService(db)
    lst = svc.create(alice, "Familienliste", "black")
    db.commit()
    ruleset_cache.get(db, bob)  # gecacht, bevor geteilt wird
    svc.share(alice, lst.id, "BOB", can_edit=False)
    svc.add_entry(alice, lst.id, "werbung@nervig.example")
    db.commit()
    for u in (alice, bob):
        ev = decision(db, u, "werbung@nervig.example")
        assert ev.is_spam and ev.deciding.source_label == "Geteilt: Familienliste"
    # nicht in der persönlichen Liste/Zählung
    assert all(r.value != "werbung@nervig.example" for r in RuleService(db).list_rules(alice, RuleFilter())[0])
    # Bob darf nicht bearbeiten
    with pytest.raises(Forbidden):
        svc.add_entry(bob, lst.id, "x@y.example")
    svc.share(alice, lst.id, "bob", can_edit=True)
    rule = svc.add_entry(bob, lst.id, "mehr@spam.example", comment="nervt")
    db.commit()
    assert rule.owner_id == alice.id and "(von bob)" in rule.comment
    assert decision(db, alice, "mehr@spam.example").is_spam
    # ausschalten wirkt für alle
    svc.toggle_entry(bob, lst.id, rule.id, False)
    db.commit()
    assert not decision(db, alice, "mehr@spam.example").is_spam
    # verlassen: wirkt für Bob nicht mehr
    svc.unshare(bob, lst.id, bob.id)
    db.commit()
    assert not decision(db, bob, "werbung@nervig.example").is_spam
    assert decision(db, alice, "werbung@nervig.example").is_spam


def test_rights_and_isolation(db, data):
    alice, bob = data["alice"], data["bob"]
    svc = SharedListService(db)
    lst = svc.create(alice, "Privat", "white")
    db.commit()
    with pytest.raises(NotFound):
        svc.get(bob, lst.id)
    with pytest.raises(NotFound):
        svc.add_entry(bob, lst.id, "a@b.example")
    with pytest.raises(ValidationError):
        svc.share(alice, lst.id, "gibtsnicht")
    with pytest.raises(ValidationError):
        svc.share(alice, lst.id, "alice")
    svc.share(alice, lst.id, "bob")
    with pytest.raises(Forbidden):
        svc.delete(bob, lst.id)
    with pytest.raises(Forbidden):
        svc.unshare(bob, lst.id, alice.id)
    # Standardliste bleibt die alte – geteilte Liste wird nie als persönliche Liste gewählt
    assert RuleService(db).get_list(alice, "white").shared is False
    # Postfach-Bindung gibt es in geteilten Listen nicht
    rule = RuleService(db).add_rule(alice, "white", None, "x@y.example", mailbox_ids=[data["mb"].id], list_=lst)
    assert rule.mailbox_ids is None
    svc.delete(alice, lst.id)
    db.commit()
    assert db.get(Rule, rule.id) is None


def test_page_shows_no_mailboxes(web, data, db):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    c.post("/lists/shared", data={"csrf_token": t, "name": "Familienliste", "kind": "black"})
    lst_id = SharedListService(db).views(data["alice"])[0].lst.id
    c.post(f"/lists/shared/{lst_id}/members", data={"csrf_token": t, "username": "bob", "can_edit": "1"})
    c.post(f"/lists/shared/{lst_id}/rules", data={"csrf_token": t, "value": "spam@familie.example"})
    tb = as_user(c, "bob", "bob-passwort-1")
    html = c.get("/lists/shared").text
    assert "Familienliste" in html and "spam@familie.example" in html and "alice" in html
    assert "alice@example.test" not in html  # Alices Postfach bleibt unsichtbar
    r = c.post(f"/lists/shared/{lst_id}/rules", data={"csrf_token": tb, "value": "noch@spam.example"},
               follow_redirects=False)
    assert r.status_code == 303
    assert db.scalar(select(Rule).where(Rule.value == "noch@spam.example")) is not None
    assert c.post(f"/lists/shared/{lst_id}/delete", data={"csrf_token": tb}).status_code == 403
    assert "Geteilt" in c.get("/lists").text
