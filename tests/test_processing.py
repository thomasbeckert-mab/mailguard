"""Verarbeitung, Aufräumen, Runner, IDLE und Scheduler (mit simuliertem IMAP-Server)."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from app.config import get_settings
from app.db.base import session_factory, utcnow
from app.db.models import FolderState, LogEntry, MailAction, Mailbox, MovedMail, Rule
from app.events.bus import MAIL_MOVED, MAIL_RESCUED, SAFETY_LIMIT, bus
from app.imap.connection import KEYWORD, ImapConnection
from app.imap.manager import MailboxConnector
from app.jobs.runner import MailboxRunner
from app.jobs.scheduler import JobScheduler
from app.services import actions
from app.services.errors import NotFound
from app.services.mailboxes import MailboxService
from app.services.rules import RuleService
from app.services.users import UserService
from tests.fake_imap import FakeServer


def mail(sender: str, subject: str = "Hallo", msgid: str | None = None, body: str = "Text", extra: str = "") -> bytes:
    mid = msgid or f"<{abs(hash((sender, subject, body)))}@{sender.split('@')[1]}>"
    return (f"From: {sender}\r\nTo: user@example.test\r\nSubject: {subject}\r\nMessage-ID: {mid}\r\n{extra}"
            f"Content-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n").encode()


class Env:
    def __init__(self, db, monkeypatch):
        self.db = db
        self.monkeypatch = monkeypatch
        s = UserService(db, get_settings())
        admin = s.by_username("admin")
        self.alice = s.create_user("alice", "alice-passwort", actor=admin)
        self.bob = s.create_user("bob", "bob-passwort-1", actor=admin)
        self.servers: dict[str, FakeServer] = {}
        RuleService(db).add_rule(self.alice, "black", "domain", "spam.test")
        db.commit()

    def settings(self):
        return get_settings()

    def factory(self, host, port, security):
        return ImapConnection(host, port, security, client_factory=self.servers[host].client)

    def runner(self) -> MailboxRunner:
        s = self.settings()
        return MailboxRunner(s, MailboxConnector(s, self.factory))

    def mailbox(self, host: str = "imap.example.test", owner=None, **kw) -> tuple[Mailbox, FakeServer]:
        srv = self.servers.setdefault(host, FakeServer())
        data = {"provider": "generic", "email": f"user@{host}", "host": host, "port": 993, "security": "ssl",
                "password": "geheim", "spam_folder": "Spam", "trash_folder": "Trash", "sent_folder": "Sent"}
        data.update(kw)
        srv.users[f"user@{host}"] = "geheim"
        mb = MailboxService(self.db, self.settings()).create(owner or self.alice, data)
        self.db.commit()
        return mb, srv

    def set_env(self, **env):
        for k, v in env.items():
            self.monkeypatch.setenv(k, str(v))
        get_settings.cache_clear()


@pytest.fixture
def env(db, monkeypatch):
    return Env(db, monkeypatch)


def fresh(db, model, obj_id):
    db.expire_all()
    return db.get(model, obj_id)


def unread(srv: FakeServer, folder: str) -> bool:
    return all("\\Seen" not in m.flags for m in srv.folders[folder].messages.values())


# ------------------------------------------------------------------ Verarbeitung


async def test_first_run_sets_baseline_only(env, db):
    mb, srv = env.mailbox()
    srv.add("INBOX", mail("old@spam.test"))
    res = await env.runner().run_mailbox(mb.id)
    assert res.folders[0].baseline and res.checked == 0
    assert len(srv.folders["INBOX"].messages) == 1  # vorhandene Mail bleibt unangetastet
    state = db.scalar(select(FolderState).where(FolderState.mailbox_id == mb.id))
    assert state.last_uid == 1 and state.uidvalidity == 1


async def test_new_spam_is_moved_and_recorded(env, db):
    mb, srv = env.mailbox()
    seen = []
    bus.subscribe(MAIL_MOVED, lambda e: seen.append(e.data["sender"]))
    runner = env.runner()
    await runner.run_mailbox(mb.id)  # Startpunkt
    srv.add("INBOX", mail("offer@spam.test", "Nur heute"))
    srv.add("INBOX", mail("freund@ok.test", "Grillen?"))
    res = await runner.run_mailbox(mb.id)
    assert (res.checked, res.spam, res.moved) == (2, 1, 1)
    inbox, spam = srv.folders["INBOX"], srv.folders["Spam"]
    assert [m.raw for m in inbox.messages.values()][0].find(b"freund@ok.test") > 0
    (moved,) = spam.messages.values()
    assert KEYWORD in moved.flags and "\\Seen" not in moved.flags and unread(srv, "INBOX")
    assert seen == ["offer@spam.test"]

    db.expire_all()
    mm = db.scalar(select(MovedMail))
    assert mm.sender == "offer@spam.test" and mm.rule_label == "Domain spam.test" and mm.rule_ref.startswith("rule:")
    act = db.scalar(select(MailAction))
    assert (act.action, act.src_folder, act.dst_folder, act.uid, act.dry_run) == ("move_spam", "INBOX", "Spam", 1, False)
    entry = db.scalar(select(LogEntry).where(LogEntry.action == "move_spam"))
    assert (entry.owner_id, entry.sender, entry.subject, entry.source) == (env.alice.id, "offer@spam.test",
                                                                          "Nur heute", "Persönlich")
    rule = db.scalar(select(Rule).where(Rule.value == "spam.test"))
    assert rule.hits == 1 and rule.last_hit_at is not None
    assert db.scalar(select(FolderState.last_uid)) == 2
    assert fresh(db, Mailbox, mb.id).last_run_at is not None
    res = await runner.run_mailbox(mb.id)
    assert res.checked == 0  # nichts Neues


async def test_whitelist_wins_in_processing(env, db):
    mb, srv = env.mailbox()
    RuleService(db).add_rule(env.alice, "white", "address", "newsletter@spam.test")
    db.commit()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("INBOX", mail("newsletter@spam.test"))
    res = await runner.run_mailbox(mb.id)
    assert res.spam == 0 and len(srv.folders["INBOX"].messages) == 1


@pytest.mark.parametrize("where", ["mailbox", "global"])
async def test_dry_run(env, db, where):
    if where == "global":
        env.set_env(DRY_RUN="true")
        mb, srv = env.mailbox()
    else:
        mb, srv = env.mailbox(dry_run=True)
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("INBOX", mail("offer@spam.test"))
    res = await runner.run_mailbox(mb.id)
    assert res.dry_run and res.spam == 1 and res.moved == 0
    assert len(srv.folders["INBOX"].messages) == 1 and not srv.folders["Spam"].messages
    db.expire_all()
    assert db.scalar(select(LogEntry).where(LogEntry.action == "dry_run")).dry_run
    assert db.scalar(select(MailAction)).dry_run and db.scalar(select(func.count(MovedMail.id))) == 0
    assert (await runner.run_mailbox(mb.id)).checked == 0  # nicht erneut gemeldet


async def test_uidvalidity_change_rebaselines(env, db):
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("INBOX", mail("offer@spam.test"))
    srv.reset_uidvalidity("INBOX")
    res = await runner.run_mailbox(mb.id)
    assert res.folders[0].baseline and res.moved == 0
    assert db.scalar(select(FolderState.uidvalidity)) == srv.folders["INBOX"].uidvalidity


async def test_rescued_mail_is_not_moved_again(env, db):
    mb, srv = env.mailbox()
    rescued = []
    bus.subscribe(MAIL_RESCUED, lambda e: rescued.append((e.data["sender"], e.data["rule_label"])))
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    raw = mail("rechnung@spam.test", "Rechnung", msgid="<rechnung-1@spam.test>")
    srv.add("INBOX", raw)
    await runner.run_mailbox(mb.id)
    assert len(srv.folders["Spam"].messages) == 1
    # Benutzer schiebt die Mail zurück in die INBOX
    srv.folders["Spam"].messages.clear()
    srv.add("INBOX", raw)
    res = await runner.run_mailbox(mb.id)
    assert res.moved == 0 and res.folders[0].rescued == 1 and len(srv.folders["INBOX"].messages) == 1
    assert rescued == [("rechnung@spam.test", "Domain spam.test")]
    db.expire_all()
    assert db.scalar(select(MovedMail.rescued_at)) is not None
    assert db.scalar(select(LogEntry).where(LogEntry.action == "rescued")).rule_label == "Domain spam.test"


async def test_missing_spam_folder_is_error_and_retried(env, db):
    mb, srv = env.mailbox(spam_folder="")
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("INBOX", mail("offer@spam.test"))
    res = await runner.run_mailbox(mb.id)
    assert res.folders[0].error and "Spam-Ordner" in res.folders[0].error and res.moved == 0
    db.expire_all()
    assert db.scalar(select(FolderState.last_uid)) == 0  # nicht weitergerückt -> nächster Lauf versucht es erneut
    assert db.scalar(select(LogEntry).where(LogEntry.level == "error")).owner_id == env.alice.id


async def test_retro_run_checks_existing_mails(env, db):
    mb, srv = env.mailbox()
    srv.add("INBOX", mail("alt@spam.test"))
    srv.add("INBOX", mail("alt@ok.test"))
    runner = env.runner()
    await runner.run_mailbox(mb.id)  # Startpunkt: nichts verschoben
    assert not srv.folders["Spam"].messages
    res = await runner.run_mailbox(mb.id, retro_days=30)
    assert res.checked == 2 and res.moved == 1 and len(srv.folders["Spam"].messages) == 1


async def test_batch_limit_per_run(env, db, monkeypatch):
    import app.services.processing as proc

    monkeypatch.setattr(proc, "MAX_PER_RUN", 3)
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    for i in range(5):
        srv.add("INBOX", mail(f"s{i}@spam.test"))
    assert (await runner.run_mailbox(mb.id)).moved == 3
    assert (await runner.run_mailbox(mb.id)).moved == 2


async def test_spam_and_trash_folders_are_not_checked(env, db):
    mb, srv = env.mailbox(checked_folders=["INBOX", "Spam"])
    res = await env.runner().run_mailbox(mb.id)
    assert [f.folder for f in res.folders] == ["INBOX"]


async def test_fixed_blacklist_hit_skips_body_lookups(env, db, monkeypatch):
    """Steht der Absender fest auf der Blacklist, ist die Mail Spam – kein Mailtext mehr für URIBL laden
    (rückwirkende Läufe über tausende Mails werden dadurch viel schneller)."""
    import app.services.dnsbl as dnsbl_mod
    from app.services.dnsbl import DnsblService
    from tests.test_dnsbl import FakeResolver

    fake = FakeResolver()
    monkeypatch.setattr(dnsbl_mod, "_resolver", fake)
    svc = DnsblService(db, get_settings(), resolver=fake)
    admin = UserService(db, get_settings()).by_username("admin")
    d = svc.create_from_template(admin, "surbl", global_=True)
    svc.set_enabled(admin, d.id, True)
    db.commit()
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("INBOX", mail("alt@spam.test", body="Link: https://irgendwo.test/x"))
    srv.add("INBOX", mail("info@harmlos.test", body="Link: https://irgendwo.test/y"))
    srv.commands.clear()
    res = await runner.run_mailbox(mb.id)
    assert res.moved == 1
    assert len([c for c in srv.commands if "BODY.PEEK[TEXT]" in c]) == 1  # nur die nicht gelistete Mail


async def test_uribl_loads_body_with_peek_only(env, db, monkeypatch):
    import app.services.dnsbl as dnsbl_mod
    from app.services.dnsbl import DnsblService
    from tests.test_dnsbl import FakeResolver

    fake = FakeResolver()
    fake.set("phish-link.test.multi.surbl.org", "127.0.0.8")
    monkeypatch.setattr(dnsbl_mod, "_resolver", fake)
    svc = DnsblService(db, get_settings(), resolver=fake)
    admin = UserService(db, get_settings()).by_username("admin")
    d = svc.create_from_template(admin, "surbl", global_=True)
    svc.set_enabled(admin, d.id, True)
    db.commit()
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("INBOX", mail("info@harmlos.test", body="Bitte hier: https://login.phish-link.test/konto"))
    res = await runner.run_mailbox(mb.id)
    assert res.moved == 1 and unread(srv, "Spam")
    assert any("BODY.PEEK[TEXT]" in c for c in srv.commands)
    db.expire_all()
    assert db.scalar(select(MovedMail.rule_label)) == "SURBL (127.0.0.8)"


async def test_no_write_lock_held_during_imap_waits(env, db, monkeypatch):
    """SQLite hat nur einen Schreiber. Hält ein Lauf während IMAP/DNS eine Schreibtransaktion offen,
    scheitern andere Postfächer und die Weboberfläche mit "database is locked" (Fehler auf Unraid)."""
    import sqlite3

    import app.services.dnsbl as dnsbl_mod
    from app.db.models import Dnsbl
    from app.services.dnsbl import DnsblService
    from tests.test_dnsbl import FakeResolver

    fake = FakeResolver()
    fake.set("phish-link.test.multi.surbl.org", "127.0.0.8")
    monkeypatch.setattr(dnsbl_mod, "_resolver", fake)
    svc = DnsblService(db, get_settings(), resolver=fake)
    admin = UserService(db, get_settings()).by_username("admin")
    d = svc.create_from_template(admin, "surbl", global_=True)
    svc.set_enabled(admin, d.id, True)
    d2 = svc.create_from_template(admin, "spamhaus_dbl", global_=True)  # zwei Listen wie auf Unraid
    svc.set_enabled(admin, d2.id, True)
    db.commit()
    db.expunge_all()

    db_file = get_settings().database_url.removeprefix("sqlite:///")
    blocked: list[str] = []

    def probe(where: str) -> None:
        con = sqlite3.connect(db_file, timeout=0.05)
        try:
            con.execute("BEGIN IMMEDIATE")
            con.rollback()
        except sqlite3.OperationalError:
            blocked.append(where)
        finally:
            con.close()

    for name in ("select", "fetch_headers", "fetch_text", "move", "ensure_folder"):
        orig = getattr(ImapConnection, name)

        def wrapped(self, *a, _orig=orig, _name=name, **kw):
            probe(_name)
            return _orig(self, *a, **kw)

        monkeypatch.setattr(ImapConnection, name, wrapped)

    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)  # Startpunkt, legt Steuerordner an
    for i in range(12):  # mehrere Mails parallel – wie beim rückwirkenden Lauf mit 88 Mails
        srv.add("INBOX", mail(f"info{i}@harmlos{i}.test", body=f"Link {i}: https://login.phish-link.test/k{i}"))
    srv.add("INBOX", mail("x@spam.test"))
    res = await runner.run_mailbox(mb.id)
    assert res.moved == 13
    assert blocked == []
    db.expire_all()
    assert db.get(Dnsbl, d.id).queries > 0  # Zähler werden trotzdem geschrieben (gesammelt nach dem IMAP-Teil)


async def test_new_black_rule_applies_retroactively_only_to_its_mails(env, db):
    """Rückwirkend für einen neuen Eintrag: nur dessen Mails verschieben, Whitelist hat Vorrang,
    der Startpunkt bleibt – die übrigen Mails prüft danach der normale Lauf vollständig."""
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)  # Startpunkt
    start = db.scalar(select(FolderState.last_uid).where(FolderState.mailbox_id == mb.id))
    target = srv.add("INBOX", mail("angebot@neu-shop.test", "Rabatt"))
    other_rule = srv.add("INBOX", mail("x@spam.test", "Andere Regel"))  # greift über eine andere Regel
    protected = srv.add("INBOX", mail("chef@neu-shop.test", "Wichtig"))
    harmless = srv.add("INBOX", mail("freund@example.org", "Hallo"))
    rs = RuleService(db)
    rule = rs.add_rule(env.alice, "black", "domain", "neu-shop.test")
    rs.add_rule(env.alice, "white", "address", "chef@neu-shop.test")
    db.commit()

    assert runner.retro_rule_now(env.alice, rule.id, None) == [mb.id]
    await asyncio.gather(*list(runner._background))
    inbox = srv.folders["INBOX"].messages
    assert target not in inbox
    assert other_rule in inbox and protected in inbox and harmless in inbox
    db.expire_all()
    assert db.scalar(select(FolderState.last_uid).where(FolderState.mailbox_id == mb.id)) == start
    assert db.scalar(select(MovedMail.rule_label)) == "Domain neu-shop.test"

    res = await runner.run_mailbox(mb.id)  # normaler Lauf: die übrigen Mails voll prüfen
    assert res.checked == 3 and res.moved == 1 and other_rule not in srv.folders["INBOX"].messages


async def test_retro_rule_respects_mailbox_scope_and_ownership(env, db):
    mb1, _ = env.mailbox("imap.one.test")
    mb2, _ = env.mailbox("imap.two.test")
    foreign, _ = env.mailbox("imap.bob.test", owner=env.bob)
    runner = env.runner()
    runner.run_mailbox = lambda *a, **kw: asyncio.sleep(0)  # nur die Auswahl prüfen
    assert sorted(runner.retro_rule_now(env.alice, 1, None)) == sorted([mb1.id, mb2.id])
    assert runner.retro_rule_now(env.alice, 1, [mb2.id]) == [mb2.id]
    assert runner.retro_rule_now(env.alice, 1, [foreign.id]) == []
    await asyncio.gather(*list(runner._background))


# ------------------------------------------------------------------ Runner


async def test_one_broken_mailbox_does_not_block_others(env, db):
    good, srv_good = env.mailbox("imap.good.test")
    bad, srv_bad = env.mailbox("imap.bad.test")
    runner = env.runner()
    await runner.poll_all()
    srv_good.add("INBOX", mail("offer@spam.test"))
    srv_bad.fail_with = ConnectionRefusedError()
    res = await runner.poll_all()
    assert res[good.id].moved == 1 and res[bad.id] is None
    assert fresh(db, Mailbox, bad.id).error_count == 1


async def test_run_now_checks_ownership(env, db):
    mb, _ = env.mailbox()
    runner = env.runner()
    with pytest.raises(NotFound):
        runner.run_now(env.bob, mb.id)
    assert runner.run_now(env.alice) == [mb.id]
    await asyncio.sleep(0.2)
    await runner.shutdown()


# ------------------------------------------------------------------ Aufräumen


def seed_spam(env, db, mb, srv, *, ours_old=0, ours_new=0, foreign_old=0, foreign_new=0):
    now = utcnow()
    for i in range(ours_old):
        srv.add("Spam", mail(f"o{i}@spam.test", msgid=f"<old-{i}@x>"), flags={KEYWORD})
        db.add(MovedMail(owner_id=mb.owner_id, mailbox_id=mb.id, message_id=f"<old-{i}@x>",
                         moved_at=now - timedelta(days=40)))
    for i in range(ours_new):
        srv.add("Spam", mail(f"n{i}@spam.test", msgid=f"<new-{i}@x>"), flags={KEYWORD})
        db.add(MovedMail(owner_id=mb.owner_id, mailbox_id=mb.id, message_id=f"<new-{i}@x>",
                         moved_at=now - timedelta(days=5)))
    for i in range(foreign_old):
        srv.add("Spam", mail(f"f{i}@else.test", msgid=f"<fo-{i}@x>"),
                date=datetime.now(timezone.utc) - timedelta(days=60))
    for i in range(foreign_new):
        srv.add("Spam", mail(f"g{i}@else.test", msgid=f"<fn-{i}@x>"))
    db.commit()


async def test_cleanup_moves_only_own_expired_to_trash(env, db):
    mb, srv = env.mailbox()
    seed_spam(env, db, mb, srv, ours_old=3, ours_new=2, foreign_old=2)
    res = await env.runner().cleanup_mailbox(mb.id)
    assert (res.candidates, res.removed, res.mode) == (3, 3, "trash")
    assert len(srv.folders["Trash"].messages) == 3 and len(srv.folders["Spam"].messages) == 4
    db.expire_all()
    assert db.scalar(select(func.count(MovedMail.id)).where(MovedMail.deleted_at.is_not(None))) == 3
    entry = db.scalar(select(LogEntry).where(LogEntry.action == "trash"))
    assert entry.message.startswith("3 Mails älter als 30 Tage") and entry.rule_label == "SPAM_RETENTION_DAYS = 30"
    assert entry.subject == "Täglicher Aufräumlauf"


async def test_cleanup_scope_all_uses_internaldate(env, db):
    env.set_env(SPAM_DELETE_SCOPE="all")
    mb, srv = env.mailbox()
    seed_spam(env, db, mb, srv, ours_old=1, foreign_old=2, foreign_new=1)
    res = await env.runner().cleanup_mailbox(mb.id)
    assert res.removed == 3 and len(srv.folders["Spam"].messages) == 1


async def test_cleanup_direct_delete_only_targets(env, db):
    env.set_env(TRASH_BEFORE_DELETE="false")
    mb, srv = env.mailbox()
    seed_spam(env, db, mb, srv, ours_old=2, ours_new=1)
    srv.add("Spam", mail("x@y.test", msgid="<user-deleted@x>"), flags={"\\Deleted"})  # vom Benutzer markiert
    res = await env.runner().cleanup_mailbox(mb.id)
    assert res.mode == "delete" and res.removed == 2
    assert not srv.folders["Trash"].messages and len(srv.folders["Spam"].messages) == 2
    assert any(c.startswith("UID EXPUNGE") for c in srv.commands)


async def test_cleanup_safety_limit(env, db):
    env.set_env(DELETE_SAFETY_LIMIT="2")
    events = []
    bus.subscribe(SAFETY_LIMIT, lambda e: events.append(e.data["count"]))
    mb, srv = env.mailbox()
    seed_spam(env, db, mb, srv, ours_old=3)
    res = await env.runner().cleanup_mailbox(mb.id)
    assert res.aborted and "DELETE_SAFETY_LIMIT (2)" in res.aborted and res.removed == 0
    assert len(srv.folders["Spam"].messages) == 3 and events == [3]
    db.expire_all()
    assert db.scalar(select(LogEntry).where(LogEntry.action == "safety_limit")).level == "warning"


async def test_cleanup_dry_run_and_shorter_retention(env, db):
    mb, srv = env.mailbox(dry_run=True, retention_days=3)
    seed_spam(env, db, mb, srv, ours_old=1, ours_new=2)  # "neu" = 5 Tage alt > 3 Tage Frist
    res = await env.runner().cleanup_mailbox(mb.id)
    assert res.retention_days == 3 and res.candidates == 3 and res.removed == 0 and res.dry_run
    assert len(srv.folders["Spam"].messages) == 3
    db.expire_all()
    e = db.scalar(select(LogEntry).where(LogEntry.action == "dry_run"))
    assert "Dry-Run" in e.message and e.rule_label == "Löschfrist 3 Tage (Postfach)"


async def test_cleanup_marks_vanished_mails(env, db):
    mb, srv = env.mailbox()
    db.add(MovedMail(owner_id=mb.owner_id, mailbox_id=mb.id, message_id="<weg@x>",
                     moved_at=utcnow() - timedelta(days=40)))
    db.commit()
    res = await env.runner().cleanup_mailbox(mb.id)
    assert res.candidates == 0
    db.expire_all()
    assert db.scalar(select(MovedMail.deleted_at)) is not None


# ------------------------------------------------------------------ IDLE


async def test_idle_watcher_processes_on_exists(env, db):
    import app.jobs.runner as runner_mod

    mb, srv = env.mailbox(use_idle=True)
    runner = env.runner()
    await runner.sync_watchers()
    for _ in range(100):
        if runner.watchers[mb.id].active:
            break
        await asyncio.sleep(0.02)
    assert runner.watchers[mb.id].active
    srv.add("INBOX", mail("idle@spam.test"))
    srv.idle_responses.append((1, b"EXISTS"))
    for _ in range(200):
        if srv.folders["Spam"].messages:
            break
        await asyncio.sleep(0.02)
    assert len(srv.folders["Spam"].messages) == 1
    # "Jetzt ausführen" läuft über dieselbe Verbindung
    srv.add("INBOX", mail("idle2@spam.test"))
    res = await asyncio.wait_for(runner.run_mailbox(mb.id), timeout=5)
    assert res.moved == 1 and srv.max_active == 1 and len(srv.logins) == 1
    await runner.shutdown()
    assert runner_mod.IDLE_CYCLE == 300


async def test_idle_reconnects_after_server_drop_without_error_status(env, db, monkeypatch):
    """Gmail trennt IDLE-Verbindungen gelegentlich ("socket error: EOF occurred in violation of protocol").
    Das ist ein Netzwerkaussetzer: kein Fehlerstatus, neu verbinden, Zähler danach wieder auf 0."""
    import app.imap.manager as manager_mod
    import app.jobs.runner as runner_mod
    from imapclient.exceptions import IMAPClientAbortError

    monkeypatch.setattr(runner_mod, "IDLE_RETRY", 0.05)
    monkeypatch.setattr(manager_mod, "BACKOFF_BASE", 0)
    mb, srv = env.mailbox(use_idle=True)
    runner = env.runner()
    await runner.sync_watchers()
    for _ in range(100):
        if runner.watchers[mb.id].active:
            break
        await asyncio.sleep(0.02)
    assert len(srv.logins) == 1
    srv.idle_responses.append(IMAPClientAbortError("socket error: EOF occurred in violation of protocol (_ssl.c:2428)"))
    for _ in range(200):
        if len(srv.logins) >= 2 and runner.watchers[mb.id].active:
            break
        await asyncio.sleep(0.02)
    assert len(srv.logins) >= 2
    m = fresh(db, Mailbox, mb.id)
    assert m.status != "error" and m.error_count == 0 and m.last_error is None
    await runner.shutdown()


async def test_idle_task_after_silent_drop_runs_on_new_connection(env, db, monkeypatch):
    """Router-Zwangstrennung: alle IDLE-Verbindungen sind still tot. Der nächste Abruf darf nicht auf der toten
    Verbindung laufen (früher: "Steuerordner: Verbindung vom Server getrennt: LIST => socket error: EOF"),
    sondern nach sofortigem Neuverbinden – ohne Fehlereintrag im Protokoll."""
    import app.jobs.runner as runner_mod

    monkeypatch.setattr(runner_mod, "IDLE_RETRY", 30)  # darf nicht abgewartet werden
    mb, srv = env.mailbox(use_idle=True)
    runner = env.runner()
    await runner.sync_watchers()
    for _ in range(100):
        if runner.watchers[mb.id].active:
            break
        await asyncio.sleep(0.02)
    assert len(srv.logins) == 1
    srv.drop_connections()
    srv.add("INBOX", mail("nachher@spam.test"))
    res = await asyncio.wait_for(runner.run_mailbox(mb.id), timeout=5)
    assert res is not None and len(srv.logins) == 2
    assert len(srv.folders["Spam"].messages) == 1  # beim Neuverbinden oder vom Auftrag selbst verschoben
    db.expire_all()
    assert db.scalar(select(func.count(LogEntry.id)).where(LogEntry.level == "error")) == 0
    m = fresh(db, Mailbox, mb.id)
    assert m.status == "ok" and m.error_count == 0
    await runner.shutdown()


async def test_idle_task_retried_after_broken_pipe_mid_task(env, db, monkeypatch):
    """iCloud: NOOP nach dem Aufwecken klappt noch, der nächste Befehl scheitert mit Broken pipe. Der Abruf läuft
    einmal auf einer neuen Verbindung nach – ohne "Steuerordner: Verbindung fehlgeschlagen" im Protokoll."""
    import app.jobs.runner as runner_mod

    monkeypatch.setattr(runner_mod, "IDLE_RETRY", 30)  # darf nicht abgewartet werden
    mb, srv = env.mailbox(use_idle=True, control_folders=True)
    runner = env.runner()
    await runner.sync_watchers()
    for _ in range(100):
        if runner.watchers[mb.id].active:
            break
        await asyncio.sleep(0.02)
    assert len(srv.logins) == 1
    srv.break_after_noop = 1
    srv.add("INBOX", mail("nachher@spam.test"))
    res = await asyncio.wait_for(runner.run_mailbox(mb.id), timeout=5)
    assert res is not None and len(srv.logins) == 2
    assert len(srv.folders["Spam"].messages) == 1
    db.expire_all()
    assert db.scalar(select(func.count(LogEntry.id)).where(LogEntry.level == "error")) == 0
    m = fresh(db, Mailbox, mb.id)
    assert m.status == "ok" and m.error_count == 0
    await runner.shutdown()


async def test_idle_task_fails_once_retry_also_breaks(env, db, monkeypatch):
    """Bricht auch die neue Verbindung ab, wird nicht endlos wiederholt: der Auftrag endet ohne Ergebnis."""
    import app.imap.manager as manager_mod
    import app.jobs.runner as runner_mod

    monkeypatch.setattr(runner_mod, "IDLE_RETRY", 0.05)
    monkeypatch.setattr(manager_mod, "BACKOFF_BASE", 0)
    mb, srv = env.mailbox(use_idle=True)
    runner = env.runner()
    await runner.sync_watchers()
    for _ in range(100):
        if runner.watchers[mb.id].active:
            break
        await asyncio.sleep(0.02)
    srv.break_after_noop = 2
    res = await asyncio.wait_for(runner.run_mailbox(mb.id), timeout=5)
    assert res is None
    await runner.shutdown()


async def test_idle_unsupported_falls_back(env, db):
    mb, srv = env.mailbox(use_idle=True)
    srv.capabilities = ("IMAP4REV1", "MOVE", "UIDPLUS")
    runner = env.runner()
    await runner.sync_watchers()
    for _ in range(100):
        if runner.watchers[mb.id].unsupported:
            break
        await asyncio.sleep(0.02)
    assert runner.watchers[mb.id].unsupported
    res = await runner.run_mailbox(mb.id)  # normaler Abruf ohne Wächter
    assert res is not None and res.folders[0].baseline
    await runner.shutdown()


# ------------------------------------------------------------------ Scheduler und Wartung


def test_scheduler_jobs(env):
    env.set_env(POLL_INTERVAL_MINUTES="7")
    sched = JobScheduler(get_settings(), env.runner())
    s = sched.configure()
    jobs = {j.id: j for j in s.get_jobs()}
    assert set(jobs) == {"poll", "cleanup", "subscriptions", "maintenance", "digest"}
    assert jobs["poll"].trigger.interval == timedelta(minutes=7)
    assert "hour='3'" in str(jobs["cleanup"].trigger) and "minute='0'" in str(jobs["cleanup"].trigger)
    assert str(s.timezone) == "Europe/Berlin"


def test_purge_old(env, db):
    db.add(LogEntry(owner_id=env.alice.id, action="move_spam", created_at=utcnow() - timedelta(days=100)))
    db.add(LogEntry(owner_id=env.alice.id, action="move_spam"))
    db.commit()
    n = actions.purge_old(db, 90)
    db.commit()
    assert n["log"] == 1 and db.scalar(select(func.count(LogEntry.id))) == 1


def test_session_factory_available():
    assert session_factory() is not None
