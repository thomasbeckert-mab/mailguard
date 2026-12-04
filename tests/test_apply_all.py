"""„Regeln auf alle Mails anwenden“: alle Mails der geprüften Ordner, in Blöcken."""
from __future__ import annotations

import asyncio
from datetime import timedelta

from sqlalchemy import select

from app.db.base import utcnow
from app.db.models import Mailbox, MovedMail
from app.services import processing
from tests.test_processing import env, fresh, mail  # noqa: F401  (Fixture)
from tests.test_web import as_user, data, web  # noqa: F401  (Fixtures)


async def test_apply_rules_to_all_mails_in_chunks(env, db, monkeypatch):
    monkeypatch.setattr(processing, "RETRO_CHUNK", 50)
    mb, srv = env.mailbox()
    for i in range(120):
        srv.add("INBOX", mail(f"kunde{i}@ok.test", f"Mail {i}"))
    for i in range(7):
        srv.add("INBOX", mail(f"alt{i}@spam.test", f"Alter Spam {i}"))
    # vom Benutzer früher zurückgeholt: bleibt
    srv.add("INBOX", mail("gerettet@spam.test", "Doch wichtig", msgid="<rescued@spam.test>"))
    db.add(MovedMail(owner_id=env.alice.id, mailbox_id=mb.id, message_id="<rescued@spam.test>",
                     sender="gerettet@spam.test", moved_at=utcnow() - timedelta(days=3),
                     rescued_at=utcnow() - timedelta(days=2)))
    db.commit()
    runner = env.runner()
    first = await runner.run_mailbox(mb.id)  # erster Lauf: nur Startpunkt, nichts geprüft
    assert first.checked == 0 and len(srv.folders["INBOX"].messages) == 128
    srv.commands.clear()
    res = await runner.run_mailbox(mb.id, retro_days=0)
    assert res.checked == 128 and res.moved == 7  # die zurückgeholte wird gelesen, aber nie verschoben
    assert len(srv.folders["Spam"].messages) == 7
    assert any(b"gerettet@spam.test" in m.raw for m in srv.folders["INBOX"].messages.values())
    header_fetches = [c for c in srv.commands if c.startswith("FETCH BODY.PEEK[HEADER]")]
    assert len(header_fetches) >= 3  # 128 Mails in Blöcken zu 50
    assert all("\\Seen" not in m.flags for m in srv.folders["INBOX"].messages.values())
    # neue Mails danach normal
    srv.add("INBOX", mail("neu@spam.test", "Neu"))
    assert (await runner.run_mailbox(mb.id)).moved == 1


def _retro_env(env, monkeypatch, spam=7, ham=3, **mb_kw):
    import app.imap.manager as manager_mod
    import app.jobs.runner as runner_mod

    monkeypatch.setattr(processing, "RETRO_CHUNK", 2)
    monkeypatch.setattr(runner_mod, "RETRO_PAUSE", 0)
    monkeypatch.setattr(runner_mod, "IDLE_RETRY", 0.05)
    monkeypatch.setattr(manager_mod, "BACKOFF_BASE", 0)
    mb, srv = env.mailbox(**mb_kw)
    for i in range(ham):
        srv.add("INBOX", mail(f"kunde{i}@ok.test", f"Mail {i}"))
    for i in range(spam):
        srv.add("INBOX", mail(f"alt{i}@spam.test", f"Alter Spam {i}"))
    return mb, srv


def _header_fetches(srv) -> int:
    return len([c for c in srv.commands if c.startswith("FETCH BODY.PEEK[HEADER]")])


async def test_apply_all_resumes_after_connection_drops(env, db, monkeypatch):
    """iCloud trennt bei langen Läufen. Der Lauf verbindet neu und macht unterhalb des letzten fertigen Blocks
    weiter: am Ende ist aller Spam verschoben, kein Block wurde zweimal bewertet."""
    mb, srv = _retro_env(env, monkeypatch)
    runner = env.runner()
    await runner.run_mailbox(mb.id)  # Startpunkt
    srv.commands.clear()
    logins = len(srv.logins)
    srv.break_after_moves = [2, 1]  # nach dem 2. Block, dann nach dem nächsten Block mit Spam
    res = await runner.run_mailbox(mb.id, retro_days=0)
    assert res is not None and res.moved == 7 and res.checked == 10
    assert len(srv.folders["Spam"].messages) == 7 and len(srv.folders["INBOX"].messages) == 3
    assert len(srv.logins) - logins == 3
    assert _header_fetches(srv) == 5  # 10 Mails in Blöcken zu 2, keiner doppelt
    m = fresh(db, Mailbox, mb.id)
    assert m.status == "ok" and m.error_count == 0


async def test_apply_all_resumes_on_idle_connection(env, db, monkeypatch):
    mb, srv = _retro_env(env, monkeypatch, use_idle=True)
    runner = env.runner()
    await runner.sync_watchers()
    for _ in range(100):
        if runner.watchers[mb.id].active:
            break
        await asyncio.sleep(0.02)
    srv.commands.clear()
    srv.break_after_moves = [1, 1, 1]
    res = await asyncio.wait_for(runner.run_mailbox(mb.id, retro_days=0), timeout=10)
    assert res is not None and res.moved == 7
    assert len(srv.folders["Spam"].messages) == 7
    assert _header_fetches(srv) == 5
    await runner.shutdown()


async def test_apply_all_gives_up_without_progress(env, db, monkeypatch):
    """Bricht schon der erste Block immer wieder ab, wird nicht endlos neu verbunden."""
    mb, srv = _retro_env(env, monkeypatch)
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    logins = len(srv.logins)
    srv.fail_header_fetches = 100
    assert await runner.run_mailbox(mb.id, retro_days=0) is None
    assert len(srv.logins) - logins == 1
    assert len(srv.folders["Spam"].messages) == 0


async def test_apply_all_attempts_are_capped(env, db, monkeypatch):
    """Auch mit Fortschritt höchstens RETRO_ATTEMPTS Versuche."""
    import app.jobs.runner as runner_mod

    mb, srv = _retro_env(env, monkeypatch, spam=20, ham=0)
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    logins = len(srv.logins)
    srv.break_after_moves = [1] * 50
    assert await runner.run_mailbox(mb.id, retro_days=0) is None
    assert len(srv.logins) - logins == runner_mod.RETRO_ATTEMPTS
    assert len(srv.folders["Spam"].messages) == 2 * runner_mod.RETRO_ATTEMPTS


async def test_retro_newest_first(env, db, monkeypatch):
    """Rückwirkend zuerst die neuesten Mails – dort liegt meist der aktuelle Spam."""
    mb, srv = _retro_env(env, monkeypatch, spam=4, ham=0)
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.break_after_moves = [1]  # nach dem ersten Block abbrechen
    inbox = srv.folders["INBOX"].messages
    newest = sorted(inbox[u].raw for u in sorted(inbox)[-2:])
    res = await runner.run_mailbox(mb.id, retro_days=0)
    assert res is not None and res.moved == 4
    assert sorted(m.raw for m in list(srv.folders["Spam"].messages.values())[:2]) == newest


async def test_apply_all_in_dry_run_moves_nothing(env, db):
    mb, srv = env.mailbox(dry_run=True)
    srv.add("INBOX", mail("alt@spam.test", "Alt"))
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    res = await runner.run_mailbox(mb.id, retro_days=0)
    assert res.spam == 1 and res.moved == 0 and len(srv.folders["INBOX"].messages) == 1
    assert db.scalar(select(MovedMail)) is None


def test_button_and_route(web, data):
    c, app = web
    t = as_user(c, "alice", "alice-passwort")
    assert "Regeln auf alle Mails anwenden" in c.get("/mailboxes").text
    r = c.post(f"/mailboxes/{data['mb'].id}/retro", data={"csrf_token": t, "scope": "all"}, follow_redirects=False)
    assert r.status_code == 303
    assert ("retro", data["mb"].id, 0) in app.state.runner.calls
    tb = as_user(c, "bob", "bob-passwort-1")
    assert c.post(f"/mailboxes/{data['mb'].id}/retro", data={"csrf_token": tb, "scope": "all"}).status_code == 404
