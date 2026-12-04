"""Newsletter als Spam: Absender auf die Blacklist, vorhandene Mails aus Posteingang und Newsletter-Ordner in den Spam."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from app.db.models import LogEntry, MailAction, Newsletter, Rule
from app.services.errors import ValidationError
from app.services.newsletter_spam import blacklist_newsletter
from app.services.rules import RuleService
from tests import fake_imap
from tests.test_newsletters import _setup, news_mail
from tests.test_processing import Env, env, fresh, mail  # noqa: F401  (Fixtures)
from tests.test_web import as_user, data, web  # noqa: F401  (Fixtures)


@pytest.fixture(autouse=True)
def from_search(monkeypatch):
    """Der Fake-Server kann zusätzlich SEARCH FROM (Teilstring im From-Header, wie IMAP)."""
    orig = fake_imap.FakeClient.search

    def search(self, criteria):
        if criteria and criteria[0] == "FROM":
            needle = criteria[1].lower().encode()
            out = []
            for uid, m in self.folder.messages.items():
                from_line = next((ln for ln in m.header.split(b"\r\n") if ln.lower().startswith(b"from:")), b"")
                if needle in from_line.lower():
                    out.append(uid)
            return sorted(out)
        return orig(self, criteria)

    monkeypatch.setattr(fake_imap.FakeClient, "search", search)


async def _with_newsletter(env: Env, db):
    mb, srv, runner = await _setup(env, newsletter_folder="Newsletter")
    srv.add("INBOX", news_mail("Woche 1", msgid="<w1@news.test>"))
    await runner.run_mailbox(mb.id)  # erkannt und in den Newsletter-Ordner verschoben
    srv.add("INBOX", news_mail("Woche 2", msgid="<w2@news.test>"))  # ältere Ausgabe noch im Posteingang
    srv.add("INBOX", mail("freund@ok.test", "Grillen?"))
    db.expire_all()
    n = db.scalar(select(Newsletter))
    return mb, srv, runner, n


async def test_mark_spam_blacklists_and_moves_existing(env, db):
    mb, srv, runner, n = await _with_newsletter(env, db)
    assert len(srv.folders["Newsletter"].messages) == 1
    rule, new = blacklist_newsletter(db, env.alice, n)
    db.commit()
    assert new and rule.kind == "black" and rule.type == "address" and rule.value == "team@news.test"
    from app.services.newsletter_spam import move_existing

    async def task(tdb, m, imap):
        return await move_existing(tdb, runner.settings, imap, m, rule.id, "team@news.test")

    moved = await runner.execute(mb.id, task, ignore_backoff=True)
    assert moved == 2
    assert len(srv.folders["Spam"].messages) == 2
    assert not srv.folders["Newsletter"].messages
    assert len(srv.folders["INBOX"].messages) == 1  # die normale Mail bleibt
    db.expire_all()
    n = db.scalar(select(Newsletter))
    assert n.status == "spam" and n.keep_inbox is False
    acts = list(db.scalars(select(MailAction).where(MailAction.action == "move_spam")))
    assert sorted(a.src_folder for a in acts) == ["INBOX", "Newsletter"]  # rückgängig machbar, mit Herkunft
    assert db.scalar(select(LogEntry).where(LogEntry.message.like("Als Spam markiert%")))
    # Neue Ausgaben landen direkt im Spam
    srv.add("INBOX", news_mail("Woche 3", msgid="<w3@news.test>"))
    res = await runner.run_mailbox(mb.id)
    assert res.moved == 1 and len(srv.folders["Spam"].messages) == 3


async def test_mark_spam_existing_rule_and_whitelist_wins(env, db):
    mb, srv, runner, n = await _with_newsletter(env, db)
    rs = RuleService(db)
    old = rs.add_rule(env.alice, "black", "address", "Team@News.test")
    rs.set_enabled(env.alice, old.id, False)
    rs.add_rule(env.alice, "white", "domain", "news.test")  # Whitelist hat Vorrang
    db.commit()
    rule, new = blacklist_newsletter(db, env.alice, n)
    db.commit()
    assert not new and rule.id == old.id and fresh(db, Rule, old.id).enabled
    assert db.scalar(select(LogEntry).where(LogEntry.message.like("%stand schon auf der Blacklist%")))
    from app.services.newsletter_spam import move_existing

    async def task(tdb, m, imap):
        return await move_existing(tdb, runner.settings, imap, m, rule.id, "team@news.test")

    assert await runner.execute(mb.id, task, ignore_backoff=True) == 0
    assert "Spam" not in srv.folders or not srv.folders["Spam"].messages


def test_mark_spam_without_sender(db, env):
    n = Newsletter(owner_id=env.alice.id, list_key="liste.test", list_id="liste.test")
    db.add(n)
    db.flush()
    with pytest.raises(ValidationError):
        blacklist_newsletter(db, env.alice, n)


def test_spam_route_and_isolation(web, data, db):
    from tests.test_newsletters import _newsletter

    c, app = web
    spawned = []

    class Runner:
        settings = None

        async def execute(self, mid, task, ignore_backoff=False):
            return None

        def _spawn(self, coro):
            spawned.append(coro)
            coro.close()

        async def shutdown(self):
            pass

    app.state.runner = Runner()
    n = _newsletter(db, data["alice"])
    db.commit()
    t = as_user(c, "bob", "bob-passwort-1")
    assert c.post(f"/newsletters/{n.id}/spam", data={"csrf_token": t}).status_code == 404
    assert db.scalar(select(Rule).where(Rule.value == n.sender)) is None
    t = as_user(c, "alice", "alice-passwort")
    html = c.get("/newsletters").text
    assert f"/newsletters/{n.id}/spam" in html and "Als Spam" in html
    r = c.post(f"/newsletters/{n.id}/spam", data={"csrf_token": t}, follow_redirects=False)
    assert r.status_code == 303 and len(spawned) == 1  # ein aktives Postfach -> eine Hintergrundaufgabe
    assert fresh(db, Newsletter, n.id).status == "spam"
    assert db.scalar(select(Rule).where(Rule.value == n.sender, Rule.kind == "black")) is not None
    html = c.get("/newsletters").text
    assert f"/newsletters/{n.id}/spam" not in html
