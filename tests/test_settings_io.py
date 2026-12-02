"""Export und Import der eigenen Einstellungen – ohne Zugangsdaten, Import ergänzt nur."""
from __future__ import annotations

import json

import pytest
from sqlalchemy import select

from app.auth.crypto import get_secret_box
from app.config import get_settings
from app.db.models import Dnsbl, Mailbox, Rule, RuleList, RuleOverride, Subscription
from app.services import settings_io
from app.services.errors import ValidationError
from app.services.mailboxes import MailboxService
from app.services.rules import RuleService
from app.services.shared_lists import SharedListService
from tests.test_web import as_user, data, web  # noqa: F401  (Fixtures)


def _prepare_alice(db, data):
    alice = data["alice"]
    rules = RuleService(db)
    rules.add_rule(alice, "white", "address", "oma@familie.example", comment="Oma")
    rules.set_override(alice, "heuristic", "dkim", True)
    lst = SharedListService(db).create(alice, "Familienliste", "black")
    SharedListService(db).add_entry(alice, lst.id, "nervig@werbung.example")
    mb = db.get(Mailbox, data["mb"].id)
    mb.score_threshold, mb.newsletter_folder, mb.retention_days = 7.5, "Newsletter", 14
    alice.apprise_url_enc = get_secret_box().encrypt("ntfys://ntfy.sh/geheimes-thema")
    alice.notify_events = ["mailbox_error"]
    d = db.get(Dnsbl, data["dnsbl"].id)
    d.key_enc = get_secret_box().encrypt("DQS-SCHLUESSEL")
    db.commit()
    return alice


def test_export_has_settings_but_no_secrets(db, data):
    alice = _prepare_alice(db, data)
    out = settings_io.export(db, alice)
    text = settings_io.dumps(out).decode()
    assert out["format"] == "mailguard-settings"
    assert {r["value"] for r in out["rules"]} >= {"oma@familie.example", "alice-spam.test"}
    assert "nervig@werbung.example" not in {r["value"] for r in out["rules"]}  # steckt in shared_lists
    assert out["shared_lists"][0]["rules"][0]["value"] == "nervig@werbung.example"
    assert out["mailboxes"][0]["score_threshold"] == 7.5 and out["mailboxes"][0]["newsletter_folder"] == "Newsletter"
    assert out["dnsbls"][0]["needs_key"] is True
    for secret in ("geheim", "ntfy", "DQS-SCHLUESSEL", "password", "credentials", "argon2", "totp", "key_enc"):
        assert secret not in text, secret


def test_import_into_other_account_merges(db, data):
    alice = _prepare_alice(db, data)
    exported = settings_io.dumps(settings_io.export(db, alice))
    bob = data["bob"]
    MailboxService(db, get_settings()).create(bob, {"provider": "generic", "email": "ALICE@example.test",
                                                    "host": "imap.example.test", "password": "pw", "spam_folder": "Spam"})
    db.commit()
    report = settings_io.import_data(db, get_settings(), bob, exported)
    db.commit()
    assert report.counts["rules"] >= 3 and report.counts["shared"] == 1 and report.counts["mailboxes"] == 1
    assert any("Schlüssel" in n for n in report.notes)
    assert db.scalar(select(Rule).where(Rule.owner_id == bob.id, Rule.value == "oma@familie.example")).comment == "Oma"
    assert db.scalar(select(RuleOverride).where(RuleOverride.user_id == bob.id, RuleOverride.target_key == "dkim"))
    bobs_shared = db.scalar(select(RuleList).where(RuleList.owner_id == bob.id, RuleList.shared.is_(True)))
    assert bobs_shared.name == "Familienliste" and len(bobs_shared.rules) == 1
    mb = db.scalar(select(Mailbox).where(Mailbox.owner_id == bob.id))
    assert (mb.score_threshold, mb.newsletter_folder, mb.retention_days) == (7.5, "Newsletter", 14)
    assert db.scalar(select(Subscription).where(Subscription.owner_id == bob.id)).url == "https://x.test/a.txt"
    d = db.scalar(select(Dnsbl).where(Dnsbl.owner_id == bob.id))
    assert d.zone == "bl.alice.test" and d.key_enc is None and d.enabled is False
    assert bob.notify_events == ["mailbox_error"] and bob.apprise_url_enc is None
    # zweiter Import: nichts Neues
    again = settings_io.import_data(db, get_settings(), bob, exported)
    assert again.counts.get("rules", 0) == 0 and again.counts.get("shared", 0) == 0 and again.skipped > 0


def test_invalid_files(db, data):
    for raw in (b"kein json", json.dumps({"format": "mailguard-lists"}).encode(), b"x" * (settings_io.MAX_BYTES + 1)):
        with pytest.raises(ValidationError):
            settings_io.import_data(db, get_settings(), data["bob"], raw)


def test_web_export_and_import(web, data, db):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    assert "Einstellungen exportieren" in c.get("/profile").text
    r = c.get("/profile/export")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    assert r.json()["user"] == "alice"
    tb = as_user(c, "bob", "bob-passwort-1")
    res = c.post("/profile/import", data={"csrf_token": tb}, files={"file": ("x.json", r.content, "application/json")},
                 follow_redirects=False)
    assert res.status_code == 303
    assert db.scalar(select(Rule).where(Rule.owner_id == data["bob"].id, Rule.value == "alice-spam.test"))
    bad = c.post("/profile/import", data={"csrf_token": tb}, files={"file": ("x.json", b"{}", "application/json")})
    assert bad.status_code == 400 and "kein mailguard-Einstellungsexport" in bad.text
    assert c.post("/profile/import", files={"file": ("x.json", r.content, "application/json")}).status_code == 403
