"""Lernfunktionen: Gesendet-Whitelist, Steuerordner, Zurückholen, selbst in den Spam verschoben, Vorschläge."""
from __future__ import annotations

import asyncio

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.db.models import LogEntry, Mailbox, MovedMail, Rule, RuleOverride, Suggestion
from app.imap.connection import KEYWORD
from app.learning.sent import learned_count
from app.services.errors import NotFound, ValidationError
from app.services.rules import RuleService
from app.services.suggestions import SuggestionService
from tests.fake_imap import FakeServer
from tests.test_processing import Env, env, mail  # noqa: F401  (Fixture env)


def sent_mail(to: str, cc: str = "", sender: str = "user@imap.example.test", subject: str = "Hallo") -> bytes:
    cc_line = f"Cc: {cc}\r\n" if cc else ""
    return (f"From: Ich <{sender}>\r\nTo: {to}\r\n{cc_line}Subject: {subject}\r\n"
            f"Message-ID: <{abs(hash((to, cc, subject)))}@imap.example.test>\r\n\r\nText\r\n").encode()


def rules(db, **flt):
    db.expire_all()
    q = select(Rule)
    for k, v in flt.items():
        q = q.where(getattr(Rule, k) == v)
    return list(db.scalars(q))


def suggestions(db, **flt):
    db.expire_all()
    q = select(Suggestion)
    for k, v in flt.items():
        q = q.where(getattr(Suggestion, k) == v)
    return list(db.scalars(q))


# ------------------------------------------------------------------ Gesendet-Whitelist


async def test_sent_whitelist_initial_and_incremental(env, db):
    mb, srv = env.mailbox()
    srv.add("Sent", sent_mail('"Oma" <oma@familie.test>', cc="Opa <opa@familie.test>, user@imap.example.test"))
    srv.add("Sent", sent_mail("verein@club.test, OMA@familie.test", sender="alias@imap.example.test"))
    srv.add("Sent", sent_mail("alias@imap.example.test"))  # an eigene Alias-Adresse
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    learned = {r.value for r in rules(db, source="sent")}
    assert learned == {"oma@familie.test", "opa@familie.test", "verein@club.test"}
    db.expire_all()
    m = db.get(Mailbox, mb.id)
    assert m.sent_initial_done and learned_count(db, m) == 3
    assert all(r.kind == "white" and r.comment == "Gesendet: user@imap.example.test" for r in rules(db, source="sent"))
    log = db.scalar(select(LogEntry).where(LogEntry.source == "Gesendet"))
    assert "3 Empfänger" in log.message and "erster Lauf" in log.message

    srv.add("Sent", sent_mail("neu@kontakt.test, oma@familie.test"))
    await runner.run_mailbox(mb.id)
    assert {r.value for r in rules(db, source="sent")} == learned | {"neu@kontakt.test"}
    # Gelernte Kontakte gewinnen: Mail vom Kontakt wird nicht verschoben
    srv.add("INBOX", mail("verein@club.test", "Jahreshauptversammlung"))
    res = await runner.run_mailbox(mb.id)
    assert res.spam == 0


async def test_sent_conflict_becomes_suggestion(env, db):
    mb, srv = env.mailbox()
    srv.add("Sent", sent_mail("support@spam.test, ok@ok.test"))  # spam.test steht auf Alices Blacklist
    await env.runner().run_mailbox(mb.id)
    assert {r.value for r in rules(db, source="sent")} == {"ok@ok.test"}
    (s,) = suggestions(db, reason="conflict")
    assert (s.kind, s.value, s.status) == ("white", "support@spam.test", "open")
    assert "Domain spam.test" in s.detail and s.rule_ref.startswith("rule:")


async def test_sent_learning_can_be_disabled(env, db):
    mb, srv = env.mailbox(learn_sent=False)
    srv.add("Sent", sent_mail("oma@familie.test"))
    await env.runner().run_mailbox(mb.id)
    assert rules(db, source="sent") == []


# ------------------------------------------------------------------ Steuerordner


async def test_control_folders_created_with_delimiter(env, db):
    mb, srv = env.mailbox()
    await env.runner().run_mailbox(mb.id)
    assert {"mailguard/Blacklist", "mailguard/Whitelist"} <= set(srv.folders)
    env.servers["imap.dot.test"] = FakeServer(delimiter=".")
    mb2, srv2 = env.mailbox("imap.dot.test", control_prefix="Filter")
    await env.runner().run_mailbox(mb2.id)
    assert {"Filter.Blacklist", "Filter.Whitelist"} <= set(srv2.folders)


async def test_control_blacklist_folder(env, db):
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("mailguard/Blacklist", mail("newsletter@promo-mailer.top", "Exklusiv für Sie"))
    await runner.run_mailbox(mb.id)
    await asyncio.gather(*list(runner._background))  # rückwirkende Prüfung des neuen Eintrags
    assert not srv.folders["mailguard/Blacklist"].messages
    (moved,) = srv.folders["Spam"].messages.values()
    assert KEYWORD in moved.flags and "\\Seen" not in moved.flags
    (r,) = rules(db, source="control")
    assert (r.kind, r.type, r.value) == ("black", "address", "newsletter@promo-mailer.top")
    db.expire_all()
    assert db.scalar(select(MovedMail.rule_ref)) == "control:black"
    entry = db.scalar(select(LogEntry).where(LogEntry.action == "learned"))
    assert (entry.source, entry.rule_label) == ("Steuerordner", "Ordner mailguard/Blacklist")
    # Der Absender wird künftig erkannt
    srv.add("INBOX", mail("newsletter@promo-mailer.top", "Noch ein Angebot"))
    assert (await runner.run_mailbox(mb.id)).moved == 1


async def test_control_many_mails_same_sender_one_rule_one_log_line(env, db):
    """Regression: 7 Mails desselben Absenders im Steuerordner ergaben 7 Zeilen „Gelernt“ (6× „war schon
    eingetragen“). Jetzt: ein Eintrag, eine Protokollzeile mit Anzahl – alle Mails werden trotzdem verschoben."""
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    for i in range(3):
        srv.add("mailguard/Blacklist", mail("message-service@sender.zohobooks.com", f"Angebot {i}"))
    srv.add("mailguard/Blacklist", mail("MESSAGE-SERVICE@sender.zohobooks.com", "Groß geschrieben"))
    srv.add("mailguard/Blacklist", mail("andere@werbung.test", "Einzeln"))
    await runner.run_mailbox(mb.id)
    await asyncio.gather(*list(runner._background))
    assert not srv.folders["mailguard/Blacklist"].messages and len(srv.folders["Spam"].messages) == 5
    assert sorted(r.value for r in rules(db, source="control")) == ["andere@werbung.test",
                                                                   "message-service@sender.zohobooks.com"]
    db.expire_all()
    learned = list(db.scalars(select(LogEntry).where(LogEntry.action == "learned").order_by(LogEntry.id)))
    assert len(learned) == 2
    zoho = next(e for e in learned if "zohobooks" in e.message)
    assert "4 Mails" in zoho.message and "war schon" not in zoho.message and "+3 weitere" in zoho.subject
    assert db.scalar(select(MovedMail).where(MovedMail.sender.like("%zohobooks%"))) is not None
    # Nächster Lauf mit neuer Mail desselben Absenders: kein zweiter Eintrag
    srv.add("mailguard/Blacklist", mail("message-service@sender.zohobooks.com", "Später"))
    await runner.run_mailbox(mb.id)
    assert len([r for r in rules(db, source="control") if "zohobooks" in r.value]) == 1


async def test_control_blacklist_applies_retroactively_to_inbox(env, db):
    """Ein Eintrag aus dem Blacklist-Ordner wirkt auch auf Mails, die schon vorher im Posteingang lagen
    (vor dem Startpunkt – die prüft der normale Lauf nicht mehr)."""
    mb, srv = env.mailbox()
    old_uid = srv.add("INBOX", mail("newsletter@promo-mailer.top", "Alte Werbung"))
    other = srv.add("INBOX", mail("freund@example.org", "Hallo"))
    runner = env.runner()
    await runner.run_mailbox(mb.id)  # Startpunkt hinter beiden Mails
    srv.add("mailguard/Blacklist", mail("newsletter@promo-mailer.top", "Exklusiv für Sie"))
    await runner.run_mailbox(mb.id)
    assert old_uid in srv.folders["INBOX"].messages  # der normale Lauf allein erfasst sie nicht
    await asyncio.gather(*list(runner._background))
    inbox = srv.folders["INBOX"].messages
    assert old_uid not in inbox and other in inbox
    assert len(srv.folders["Spam"].messages) == 2  # die Mail aus dem Steuerordner und die alte Werbung


async def test_idle_watcher_learns_control_folder_without_poll(env, db, monkeypatch):
    """Mit IDLE wird der Blacklist-Ordner nach CONTROL_CHECK Sekunden ausgewertet, nicht erst beim Intervallabruf."""
    import app.jobs.runner as runner_mod

    monkeypatch.setattr(runner_mod, "CONTROL_CHECK", 0.2)
    mb, srv = env.mailbox(use_idle=True)
    old_uid = srv.add("INBOX", mail("newsletter@promo-mailer.top", "Alte Werbung"))
    runner = env.runner()
    await runner.run_mailbox(mb.id)  # Steuerordner anlegen, Startpunkt setzen
    await runner.sync_watchers()
    for _ in range(100):
        if runner.watchers[mb.id].active:
            break
        await asyncio.sleep(0.02)
    assert runner.watchers[mb.id].active
    srv.add("mailguard/Blacklist", mail("newsletter@promo-mailer.top", "Exklusiv für Sie"))
    for _ in range(200):
        if not srv.folders["mailguard/Blacklist"].messages and old_uid not in srv.folders["INBOX"].messages:
            break
        await asyncio.sleep(0.02)
    assert not srv.folders["mailguard/Blacklist"].messages
    assert old_uid not in srv.folders["INBOX"].messages  # rückwirkender Lauf über dieselbe Verbindung
    assert len(srv.folders["Spam"].messages) == 2 and srv.max_active == 1
    assert {r.value for r in rules(db, source="control")} == {"newsletter@promo-mailer.top"}
    assert any(c.startswith("STATUS mailguard/Blacklist") for c in srv.commands)
    await runner.shutdown()


async def test_control_domain_mode(env, db):
    mb, srv = env.mailbox(control_mode="domain")
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("mailguard/Blacklist", mail("a@promo-mailer.top"))
    await runner.run_mailbox(mb.id)
    (r,) = rules(db, source="control")
    assert (r.type, r.value) == ("domain", "promo-mailer.top")


async def test_control_whitelist_folder_rescues(env, db):
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    raw = mail("rechnung@spam.test", "Rechnung", msgid="<r1@spam.test>")
    srv.add("INBOX", raw)
    await runner.run_mailbox(mb.id)  # Domain spam.test -> Spam
    srv.folders["Spam"].messages.clear()
    srv.add("mailguard/Whitelist", raw)  # Benutzer legt sie in den Whitelist-Ordner
    await runner.run_mailbox(mb.id)
    assert not srv.folders["mailguard/Whitelist"].messages
    assert len(srv.folders["INBOX"].messages) == 1  # in die INBOX und dort nicht erneut verschoben
    assert {r.value for r in rules(db, source="control", kind="white")} == {"rechnung@spam.test"}
    db.expire_all()
    assert db.scalar(select(MovedMail.rescued_at)) is not None
    await runner.run_mailbox(mb.id)
    assert len(srv.folders["INBOX"].messages) == 1


async def test_control_blacklist_disables_own_whitelist_entry(env, db):
    mb, srv = env.mailbox()
    RuleService(db).add_rule(env.alice, "white", "address", "ex@kontakt.test")
    db.commit()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("mailguard/Blacklist", mail("ex@kontakt.test"))
    await runner.run_mailbox(mb.id)
    (w,) = rules(db, kind="white", value="ex@kontakt.test")
    assert not w.enabled


async def test_control_suggests_whole_domain(env, db):
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    for i in range(3):
        srv.add("mailguard/Blacklist", mail(f"n{i}@promo-mailer.top", f"Angebot {i}"))
    await runner.run_mailbox(mb.id)
    (s,) = suggestions(db, reason="control_domain")
    assert (s.kind, s.value, s.value_type) == ("black", "promo-mailer.top", "domain")
    assert s.detail == "Ganze Domain: 3 Mails in mailguard/Blacklist abgelegt"


@pytest.mark.parametrize("opts", [{"control_folders": False}, {"dry_run": True}])
async def test_control_folders_off_or_dry_run(env, db, opts):
    mb, srv = env.mailbox(**opts)
    await env.runner().run_mailbox(mb.id)
    assert "mailguard/Blacklist" not in srv.folders


# ------------------------------------------------------------------ Zurückholen und selbst verschoben


async def test_rescue_creates_whitelist_suggestion_and_accept_disables_rule(env, db):
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    raw = mail("rechnung@spam.test", "Rechnung", msgid="<r2@spam.test>")
    srv.add("INBOX", raw)
    await runner.run_mailbox(mb.id)
    srv.folders["Spam"].messages.clear()
    srv.add("INBOX", raw)  # zurückgeholt
    await runner.run_mailbox(mb.id)
    (s,) = suggestions(db, reason="rescued")
    assert (s.kind, s.value) == ("white", "rechnung@spam.test")
    assert s.detail.startswith("Aus dem Spam zurückgeholt. Gegriffen hat: Domain spam.test.")
    svc = SuggestionService(db)
    assert svc.count_open(env.alice) == 1
    with pytest.raises(NotFound):
        svc.accept(env.bob, s.id)
    svc.accept(env.alice, s.id, disable_rule=True)
    db.commit()
    assert {(r.kind, r.value, r.source) for r in rules(db, source="suggestion")} == {
        ("white", "rechnung@spam.test", "suggestion")}
    assert not rules(db, value="spam.test")[0].enabled  # Regel, die gegriffen hat, ist aus
    with pytest.raises(ValidationError):
        svc.accept(env.alice, s.id)


async def test_user_moved_to_spam_suggests_blacklist(env, db):
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)  # Startpunkte
    old = datetime.now(timezone.utc) - timedelta(days=1)
    srv.add("Spam", mail("deals@super-angebot24.biz", "Deal 1"), date=old)  # vom Benutzer verschoben
    srv.add("Spam", mail("frisch@anbieterfilter.test"))  # gerade zugestellt (Anbieter-Spamfilter)
    await runner.run_mailbox(mb.id)
    (s,) = suggestions(db, reason="user_spam")
    assert (s.kind, s.value, s.count) == ("black", "deals@super-angebot24.biz", 1)
    assert s.detail == "1× von dir selbst in den Spam verschoben (user@imap.example.test)"
    srv.add("Spam", mail("deals@super-angebot24.biz", "Deal 2"), date=old)
    srv.add("Spam", mail("deals@super-angebot24.biz", "Deal 3"), date=old)
    await runner.run_mailbox(mb.id)
    (s,) = suggestions(db, reason="user_spam")
    assert s.count == 3 and s.detail.startswith("3× von dir selbst")


async def test_own_moves_are_not_user_moves(env, db):
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("INBOX", mail("offer@spam.test"), date=datetime.now(timezone.utc) - timedelta(days=2))
    await runner.run_mailbox(mb.id)  # mailguard verschiebt
    await runner.run_mailbox(mb.id)
    assert suggestions(db, reason="user_spam") == []


# ------------------------------------------------------------------ Vorschläge allgemein


def test_suggestion_rules(env, db):
    svc = SuggestionService(db)
    alice = env.alice
    s = svc.add(alice.id, "black", "x@werbung.test", "user_spam", detail_template="{n}× verschoben")
    assert s.count == 1 and s.detail == "1× verschoben"
    assert svc.add(alice.id, "black", "X@Werbung.test", "user_spam", detail_template="{n}× verschoben").count == 2
    svc.dismiss(alice, s.id)
    assert svc.add(alice.id, "black", "x@werbung.test", "user_spam") is None  # verworfen bleibt verworfen
    RuleService(db).add_rule(alice, "white", "address", "freund@ok.test")
    assert svc.add(alice.id, "white", "freund@ok.test", "rescued") is None  # schon auf der Liste
    assert svc.add(alice.id, "white", "kaputt", "rescued") is None
    assert svc.count_open(env.bob) == 0


async def test_accept_heuristic_ref_sets_override(env, db):
    svc = SuggestionService(db)
    s = svc.add(env.alice.id, "white", "info@stadtwerke.test", "rescued", rule_ref="heuristic:auth",
                rule_label="SPF = fail")
    svc.accept(env.alice, s.id, disable_rule=True)
    db.commit()
    db.expire_all()
    o = db.scalar(select(RuleOverride))
    assert (o.target_type, o.target_key) == ("heuristic", "auth")
