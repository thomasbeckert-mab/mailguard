"""Aktionen rückgängig machen: In-Spam, Papierkorb, Grenzen, Mandantentrennung, Oberfläche."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.db.base import utcnow
from app.db.models import LogEntry, MailAction, MovedMail, Rule
from app.services import undo
from tests.test_processing import Env, env, mail, seed_spam  # noqa: F401  (Fixture env)


def _spam_action(db) -> MailAction:
    db.expire_all()
    return db.scalar(select(MailAction).where(MailAction.action == "move_spam").order_by(MailAction.id.desc()))


async def test_undo_move_spam_and_not_moved_again(env, db):
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)  # Startpunkt
    srv.add("INBOX", mail("angebot@spam.test", "Doch wichtig", msgid="<wichtig@spam.test>"))
    assert (await runner.run_mailbox(mb.id)).moved == 1
    act = _spam_action(db)
    res = await runner.undo(env.alice.id, act.id, whitelist=True)
    assert res.ok and res.folder == "INBOX", res.message
    assert len(srv.folders["INBOX"].messages) == 1 and not srv.folders["Spam"].messages
    act = _spam_action(db)
    assert act.undone_at is not None
    assert db.scalar(select(MovedMail.rescued_at)) is not None
    entry = db.scalar(select(LogEntry).where(LogEntry.action == "undone"))
    assert "zurück in INBOX" in entry.message and entry.source == "Protokoll"
    assert db.scalar(select(Rule).where(Rule.kind == "white", Rule.value == "angebot@spam.test")) is not None
    # Nächster Lauf (auch rückwirkend) verschiebt sie nicht erneut, keine Rescue-Vorschläge doppelt
    await runner.run_mailbox(mb.id)
    await runner.run_mailbox(mb.id, retro_days=30)
    assert len(srv.folders["INBOX"].messages) == 1
    # Zweites Mal geht nicht
    res = await runner.undo(env.alice.id, act.id)
    assert not res.ok and "Schon rückgängig" in res.message


async def test_undo_control_folder_goes_to_inbox(env, db):
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("mailguard/Blacklist", mail("news@promo.test", msgid="<n1@promo.test>"))
    await runner.run_mailbox(mb.id)
    act = _spam_action(db)
    assert act.src_folder == "mailguard/Blacklist"
    res = await runner.undo(env.alice.id, act.id)
    assert res.ok and res.folder == "INBOX"
    assert not srv.folders["mailguard/Blacklist"].messages


async def test_undo_trash_restores_to_spam(env, db):
    mb, srv = env.mailbox()
    seed_spam(env, db, mb, srv, ours_old=1)
    runner = env.runner()
    await runner.cleanup_mailbox(mb.id)
    assert len(srv.folders["Trash"].messages) == 1
    db.expire_all()
    act = db.scalar(select(MailAction).where(MailAction.action == "trash"))
    res = await runner.undo(env.alice.id, act.id)
    assert res.ok and res.folder == "Spam"
    assert len(srv.folders["Spam"].messages) == 1 and not srv.folders["Trash"].messages
    db.expire_all()
    mm = db.scalar(select(MovedMail))
    assert mm.deleted_at is None and mm.moved_at > utcnow() - timedelta(minutes=1)  # Frist beginnt neu
    assert (await runner.cleanup_mailbox(mb.id)).removed == 0


async def test_undo_limits(env, db):
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("INBOX", mail("a@spam.test", msgid="<a@spam.test>"))
    await runner.run_mailbox(mb.id)
    act = _spam_action(db)
    # fremder Benutzer: Aktion gibt es für ihn nicht
    try:
        await runner.undo(env.bob.id, act.id)
        raise AssertionError("Bob darf Alices Aktion nicht rückgängig machen")
    except undo.ValidationError:
        pass
    # zu alt
    act.created_at = utcnow() - timedelta(days=8)
    db.commit()
    assert not undo.undoable_ids(db, env.alice.id, [act.id])
    res = await runner.undo(env.alice.id, act.id)
    assert not res.ok and "Älter als 7 Tage" in res.message
    # Mail inzwischen weg
    act.created_at = utcnow()
    db.commit()
    srv.folders["Spam"].messages.clear()
    res = await runner.undo(env.alice.id, act.id)
    assert not res.ok and "nicht mehr in Spam" in res.message
    assert _spam_action(db).undone_at is None


async def test_undo_dry_run_not_possible(env, db):
    mb, srv = env.mailbox(dry_run=True)
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("INBOX", mail("b@spam.test", msgid="<b@spam.test>"))
    await runner.run_mailbox(mb.id)
    act = _spam_action(db)
    assert act.dry_run and not undo.undoable_ids(db, env.alice.id, [act.id])
