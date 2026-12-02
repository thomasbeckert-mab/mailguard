"""Newsletter: Erkennung, eigener Ordner, Zurückholen, Rückgängig, Abmelden per Klick (RFC 8058)."""
from __future__ import annotations

import httpx
import pytest
from sqlalchemy import select

from app.db.models import LogEntry, MailAction, Newsletter, Rule
from app.rules.base import AuthSummary
from app.rules.message import parse_headers
from app.rules.newsletter import auth_ok, detect
from app.services import newsletters
from app.services.errors import ValidationError
from app.services.mailboxes import MailboxService
from app.services.newsletters import NewsletterService
from app.services.rules import RuleService
from tests.test_processing import Env, env, fresh, mail  # noqa: F401  (Fixtures)
from tests.test_web import as_user, data, web  # noqa: F401  (Fixtures)

AUTH = ("Authentication-Results: mx.example.test; spf=pass smtp.mailfrom=news.test; dkim=pass header.d=news.test; "
        "dmarc=pass header.from=news.test\r\n")
LIST = ("List-Id: Neues von News <weekly.news.test>\r\n"
        "List-Unsubscribe: <mailto:off@news.test?subject=unsubscribe>, <https://news.test/u/abc123>\r\n"
        "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n")


def news_mail(subject="Woche 1", msgid=None, sender="team@news.test", auth=True, extra=""):
    return mail(sender, subject, msgid=msgid, extra=(AUTH if auth else "") + LIST + extra)


# ------------------------------------------------------------------ Erkennung


def test_detect_headers():
    m = parse_headers(news_mail().decode())
    info = detect(m)
    assert info is not None
    assert (info.list_id, info.name, info.sender) == ("weekly.news.test", "Neues von News", "team@news.test")
    assert info.list_key == "weekly.news.test (news.test)"
    assert info.unsubscribe_url == "https://news.test/u/abc123" and info.one_click
    assert info.unsubscribe_mailto == "mailto:off@news.test?subject=unsubscribe"
    plain = parse_headers(mail("freund@ok.test").decode())
    assert detect(plain) is None
    bulk = detect(parse_headers(mail("info@shop.test", extra="Precedence: bulk\r\n").decode()))
    assert bulk is not None and bulk.list_key == "info@shop.test" and bulk.unsubscribe_url is None
    # http (ohne s) und Adressen mit Zugangsdaten zählen nicht; ohne Post-Header kein One-Click
    weird = detect(parse_headers(mail("a@b.test", extra="List-Unsubscribe: <http://b.test/u>, "
                                                        "<https://user:pw@b.test/u>\r\n").decode()))
    assert weird.unsubscribe_url is None and not weird.one_click
    no_post = detect(parse_headers(mail("a@b.test", extra="List-Unsubscribe: <https://b.test/u>\r\n").decode()))
    assert no_post.unsubscribe_url == "https://b.test/u" and not no_post.one_click


@pytest.mark.parametrize("spf,dkim,dmarc,ok", [
    ("pass", None, "pass", True), (None, "pass", None, True), ("pass", None, None, True),
    ("fail", "fail", None, False), ("pass", "pass", "fail", False), (None, None, "pass", True),
    (None, None, None, False), ("pass", None, "temperror", False),
])
def test_auth_ok(spf, dkim, dmarc, ok):
    assert auth_ok(AuthSummary(spf=spf, dkim=dkim, dmarc=dmarc)) is ok


def test_spoofed_list_id_gets_own_entry():
    """Fremde Domain mit kopierter List-Id: eigener Schlüssel, überschreibt die echte Abmeldeadresse nicht."""
    real = detect(parse_headers(news_mail().decode()))
    fake = detect(parse_headers(news_mail(sender="x@boese.test").decode()))
    assert real.list_key != fake.list_key


# ------------------------------------------------------------------ Verarbeitung


async def _setup(env: Env, **kw):
    mb, srv = env.mailbox(authserv_ids="mx.example.test", **kw)
    runner = env.runner()
    await runner.run_mailbox(mb.id)  # Startpunkt
    return mb, srv, runner


async def test_newsletters_go_to_their_folder(env, db):
    mb, srv, runner = await _setup(env, newsletter_folder="Newsletter")
    RuleService(db).add_rule(env.alice, "white", "address", "freunde@verein.test")
    db.commit()
    srv.add("INBOX", news_mail())
    srv.add("INBOX", mail("freund@ok.test", "Grillen?"))
    srv.add("INBOX", mail("angebot@spam.test", "Nur heute", extra=LIST))  # Spam hat Vorrang
    srv.add("INBOX", mail("freunde@verein.test", "Vereinsnews", extra=LIST))  # Whitelist bleibt
    res = await runner.run_mailbox(mb.id)
    assert res.folders[0].newsletters == 1 and res.moved == 1
    subjects = lambda f: sorted(m.raw.split(b"Subject: ")[1].split(b"\r\n")[0].decode()  # noqa: E731
                                for m in srv.folders[f].messages.values())
    assert subjects("Newsletter") == ["Woche 1"]
    assert subjects("INBOX") == ["Grillen?", "Vereinsnews"]
    assert subjects("Spam") == ["Nur heute"]
    db.expire_all()
    rows = {n.list_key: n for n in db.scalars(select(Newsletter))}
    n = rows["weekly.news.test (news.test)"]
    assert n.auth_ok and n.one_click and n.mails == 1 and n.mailbox_id == mb.id and n.status == "active"
    assert any(r.sender == "freunde@verein.test" for r in rows.values())  # erfasst, aber nicht verschoben
    act = db.scalar(select(MailAction).where(MailAction.action == "move_newsletter"))
    assert (act.src_folder, act.dst_folder, act.dry_run) == ("INBOX", "Newsletter", False)
    assert db.scalar(select(LogEntry).where(LogEntry.action == "newsletter")).subject == "Woche 1"


async def test_rescued_newsletter_stays_in_inbox(env, db):
    mb, srv, runner = await _setup(env, newsletter_folder="Newsletter")
    srv.add("INBOX", news_mail(msgid="<w1@news.test>"))
    await runner.run_mailbox(mb.id)
    assert len(srv.folders["Newsletter"].messages) == 1
    # Benutzer holt sie zurück (neue UID in der INBOX)
    srv.add("INBOX", news_mail(msgid="<w1@news.test>"))
    await runner.run_mailbox(mb.id)
    db.expire_all()
    n = db.scalar(select(Newsletter))
    assert n.keep_inbox is True
    assert len(srv.folders["INBOX"].messages) == 1
    # Die nächste Ausgabe bleibt ebenfalls im Posteingang
    srv.add("INBOX", news_mail("Woche 2", msgid="<w2@news.test>"))
    await runner.run_mailbox(mb.id)
    assert len(srv.folders["INBOX"].messages) == 2 and len(srv.folders["Newsletter"].messages) == 1
    assert db.scalar(select(LogEntry).where(LogEntry.message.like("%bleibt künftig im Posteingang%")))


async def test_without_folder_and_in_dry_run_nothing_moves(env, db):
    mb, srv, runner = await _setup(env)
    srv.add("INBOX", news_mail())
    await runner.run_mailbox(mb.id)
    assert len(srv.folders["INBOX"].messages) == 1 and "Newsletter" not in srv.folders
    assert db.scalar(select(Newsletter)) is not None  # erfasst wird trotzdem
    mb2, srv2, runner2 = await _setup(env, host="imap2.example.test",
                                      newsletter_folder="Newsletter", dry_run=True)
    srv2.add("INBOX", news_mail("Dry", msgid="<dry@news.test>"))
    await runner2.run_mailbox(mb2.id)
    assert len(srv2.folders["INBOX"].messages) == 1
    db.expire_all()
    act = db.scalar(select(MailAction).where(MailAction.action == "move_newsletter"))
    assert act.dry_run is True


async def test_undo_newsletter_move(env, db):
    mb, srv, runner = await _setup(env, newsletter_folder="Newsletter")
    srv.add("INBOX", news_mail(msgid="<u1@news.test>"))
    await runner.run_mailbox(mb.id)
    act = db.scalar(select(MailAction).where(MailAction.action == "move_newsletter"))
    res = await runner.undo(env.alice.id, act.id)
    assert res.ok and res.folder == "INBOX"
    assert len(srv.folders["INBOX"].messages) == 1 and not srv.folders["Newsletter"].messages
    await runner.run_mailbox(mb.id)  # zurück in der INBOX: nicht erneut verschieben, Liste bleibt dort
    assert len(srv.folders["INBOX"].messages) == 1
    assert fresh(db, Newsletter, db.scalar(select(Newsletter.id))).keep_inbox is True


def test_newsletter_folder_validation(env, db):
    svc = MailboxService(db, env.settings())
    mb, _ = env.mailbox()
    base = {"provider": "generic", "email": mb.email, "host": mb.host, "port": 993, "security": "ssl"}
    for bad in ("INBOX", "Spam", "Trash"):
        with pytest.raises(ValidationError):
            svc.update(env.alice, mb.id, {**base, "newsletter_folder": bad})
        db.rollback()
    svc.update(env.alice, mb.id, {**base, "newsletter_folder": " Newsletter "})
    assert fresh(db, type(mb), mb.id).newsletter_folder == "Newsletter"


# ------------------------------------------------------------------ Abmelden


def _newsletter(db, owner, **kw) -> Newsletter:
    n = Newsletter(owner_id=owner.id, list_key="weekly.news.test (news.test)", list_id="weekly.news.test",
                   name="Neues von News", sender="team@news.test", unsubscribe_url="https://news.test/u/abc123",
                   one_click=True, auth_ok=True, mails=3)
    for k, v in kw.items():
        setattr(n, k, v)
    db.add(n)
    db.commit()
    return n


def _transport(monkeypatch, status=200):
    seen = []

    def handler(request: httpx.Request):
        seen.append(request)
        return httpx.Response(status)

    monkeypatch.setattr(newsletters, "_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(newsletters, "_public_target", lambda url: None)
    return seen


async def test_unsubscribe_one_click(db, data, monkeypatch):
    seen = _transport(monkeypatch)
    n = _newsletter(db, data["alice"])
    res = await NewsletterService(db).unsubscribe(data["alice"], n.id, blacklist=True)
    db.commit()
    assert res.ok
    (req,) = seen
    assert req.method == "POST" and str(req.url) == "https://news.test/u/abc123"
    assert req.content == b"List-Unsubscribe=One-Click"
    assert req.headers["content-type"] == "application/x-www-form-urlencoded" and "cookie" not in req.headers
    n = fresh(db, Newsletter, n.id)
    assert n.status == "unsubscribed" and n.unsubscribed_at is not None
    assert db.scalar(select(Rule).where(Rule.value == "team@news.test", Rule.kind == "black")) is not None
    assert db.scalar(select(LogEntry).where(LogEntry.action == "unsubscribe")).level == "info"
    with pytest.raises(ValidationError):  # zweimal geht nicht
        await NewsletterService(db).unsubscribe(data["alice"], n.id)


async def test_unsubscribe_failure_and_blockers(db, data, monkeypatch):
    seen = _transport(monkeypatch, status=500)
    n = _newsletter(db, data["alice"])
    res = await NewsletterService(db).unsubscribe(data["alice"], n.id)
    db.commit()
    assert not res.ok and "500" in res.message
    assert fresh(db, Newsletter, n.id).status == "failed"
    for kw in ({"auth_ok": False}, {"one_click": False}, {"unsubscribe_url": None}):
        db.delete(fresh(db, Newsletter, n.id))
        db.commit()
        n = _newsletter(db, data["alice"], **kw)
        with pytest.raises(ValidationError):
            await NewsletterService(db).unsubscribe(data["alice"], n.id)
    assert len(seen) == 1


@pytest.mark.parametrize("url,ok", [
    ("http://news.test/u", False), ("https://127.0.0.1/u", False), ("https://10.0.0.5/u", False),
    ("https://[::1]/u", False), ("https://169.254.169.254/latest", False), ("https://user:pw@1.1.1.1/u", False),
    ("https://1.1.1.1/u", True),
])
def test_only_public_https_targets(url, ok):
    assert (newsletters._public_target(url) is None) is ok


def test_newsletter_pages_and_isolation(web, data, db, monkeypatch):
    c, _ = web
    seen = _transport(monkeypatch)
    n = _newsletter(db, data["alice"])
    t = as_user(c, "bob", "bob-passwort-1")
    assert c.get(f"/newsletters/{n.id}/unsubscribe").status_code == 404
    assert c.post(f"/newsletters/{n.id}/unsubscribe", data={"csrf_token": t}).status_code == 404
    assert "Neues von News" not in c.get("/newsletters").text
    t = as_user(c, "alice", "alice-passwort")
    html = c.get("/newsletters").text
    assert "Neues von News" in html and f"/newsletters/{n.id}/unsubscribe" in html
    assert "Newsletter-Ordner festlegen" in html  # noch kein Ordner gesetzt
    confirm = c.get(f"/newsletters/{n.id}/unsubscribe").text
    assert "https://news.test/u/abc123" in confirm and "Jetzt abmelden" in confirm
    assert seen == []  # GET löst nichts aus
    r = c.post(f"/newsletters/{n.id}/unsubscribe", data={"csrf_token": t}, follow_redirects=False)
    assert r.status_code == 303 and len(seen) == 1
    assert fresh(db, Newsletter, n.id).status == "unsubscribed"
    c.post(f"/newsletters/{n.id}/keep", data={"csrf_token": t, "keep": "1"})
    assert fresh(db, Newsletter, n.id).keep_inbox is True
    c.post(f"/newsletters/{n.id}/delete", data={"csrf_token": t})
    assert fresh(db, Newsletter, n.id) is None
