"""„Regeln auf alle Mails anwenden“: alle Mails der geprüften Ordner, in Blöcken."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.db.base import utcnow
from app.db.models import MovedMail
from app.services import processing
from tests.test_processing import env, mail  # noqa: F401  (Fixture)
from tests.test_web import as_user, data, web  # noqa: F401  (Fixtures)


async def test_apply_rules_to_all_mails_in_chunks(env, db, monkeypatch):
    monkeypatch.setattr(processing, "MAX_PER_RUN", 50)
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
