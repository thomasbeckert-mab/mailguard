"""Tägliche Zusammenfassung: Inhalt, Zeitraum, Links, „Kein Spam“-Seiten, Profil."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.auth.crypto import get_secret_box
from app.config import get_settings
from app.db.base import utcnow
from app.db.models import LogEntry, MailAction, User
from app.services import digest
from tests.test_processing import Env, env, mail  # noqa: F401  (Fixture env)
from tests.test_web import as_user, data, token, web  # noqa: F401  (Fixtures)


def _action(db, owner_id, mailbox_id=None, *, sender="x@spam.test", subject="Angebot", minutes_ago=10, **kw):
    a = MailAction(owner_id=owner_id, mailbox_id=mailbox_id, action="move_spam", message_id=f"<{sender}-{subject}>",
                   src_folder="INBOX", dst_folder="Spam", sender=sender, subject=subject, rule_label="Domain spam.test",
                   created_at=utcnow() - timedelta(minutes=minutes_ago), **kw)
    db.add(a)
    db.flush()
    return a


def _with_apprise(user):
    user.apprise_url_enc = get_secret_box().encrypt("json://localhost/test")
    user.digest_enabled = True


def test_build_and_message_with_links(env, db):
    env.set_env(BASE_URL="https://mail.example.test")
    s = get_settings()
    mb, _ = env.mailbox()
    _action(db, env.alice.id, mb.id, sender="a@spam.test")
    _action(db, env.alice.id, mb.id, sender="dry@spam.test", dry_run=True)  # Dry-Run zählt nicht
    _action(db, env.alice.id, mb.id, sender="old@spam.test", minutes_ago=60 * 30)  # vor dem Zeitraum
    _action(db, env.alice.id, mb.id, sender="undone@spam.test", undone_at=utcnow())  # schon zurückgeholt
    _action(db, env.bob.id, None, sender="bob@spam.test")  # anderer Benutzer
    d = digest.build(db, s, env.alice, utcnow() - timedelta(hours=24))
    assert d.total == 1 and [i.sender for i in d.items] == ["a@spam.test"]
    msg = d.message()
    assert msg.title == "mailguard: 1 neue Spam-Mail"
    assert "a@spam.test – Angebot" in msg.body and "user@imap.example.test" in msg.body
    link = d.items[0].link
    assert link.startswith("https://mail.example.test/nospam/")
    assert digest.read_token(s, link.rsplit("/", 1)[1]) == (env.alice.id, d.items[0].action_id)
    assert digest.read_token(s, link.rsplit("/", 1)[1] + "x") is None


def test_send_for_user_window_and_log(env, db):
    s = get_settings()
    mb, _ = env.mailbox()
    _with_apprise(env.alice)
    env.alice.digest_sent_at = utcnow() - timedelta(hours=2)
    _action(db, env.alice.id, mb.id, sender="neu@spam.test", minutes_ago=30)
    _action(db, env.alice.id, mb.id, sender="alt@spam.test", minutes_ago=180)  # schon in der letzten Zusammenfassung
    sent = []
    assert digest.send_for_user(db, s, env.alice, send=lambda url, m: sent.append((url, m)) or True) == 1
    assert sent[0][0] == "json://localhost/test" and "neu@spam.test" in sent[0][1].body
    assert "alt@spam.test" not in sent[0][1].body
    assert "BASE_URL setzen" in sent[0][1].body  # ohne BASE_URL keine Links
    assert env.alice.digest_sent_at > utcnow() - timedelta(minutes=1)
    # nichts Neues -> nichts senden
    assert digest.send_for_user(db, s, env.alice, send=lambda url, m: sent.append(m) or True) == 0
    assert len(sent) == 1
    entry = db.scalar(select(LogEntry).where(LogEntry.action == "digest"))
    assert "1 Mails gesendet" in entry.message


def test_send_due_only_enabled_and_failure_logged(env, db):
    s = get_settings()
    mb, _ = env.mailbox()
    _with_apprise(env.alice)
    env.alice.digest_sent_at = utcnow() - timedelta(hours=24)
    env.bob.apprise_url_enc = get_secret_box().encrypt("json://localhost/bob")  # Zusammenfassung aus
    _action(db, env.alice.id, mb.id)
    _action(db, env.bob.id, None)
    db.commit()
    urls = []
    assert digest.send_due(db, s, send=lambda url, m: urls.append(url) or True) == 1
    assert urls == ["json://localhost/test"]
    # Versandfehler: protokolliert, Job läuft weiter
    _action(db, env.alice.id, mb.id, sender="z@spam.test", minutes_ago=0)
    db.commit()
    assert digest.send_due(db, s, send=lambda url, m: False) == 0
    assert db.scalar(select(LogEntry).where(LogEntry.action == "digest", LogEntry.level == "error")) is not None


def test_nospam_pages(web, data, db):
    c, app = web
    alice = data["alice"]
    act = _action(db, alice.id, data["mb"].id, sender="wichtig@partner.test")
    db.commit()
    tok = digest.make_token(get_settings(), alice.id, act.id)
    c.cookies.clear()  # ohne Anmeldung
    r = c.get(f"/nospam/{tok}")
    assert r.status_code == 200 and "wichtig@partner.test" in r.text and r.headers["referrer-policy"] == "no-referrer"
    assert not [x for x in app.state.runner.calls if x[0] == "undo"]  # GET handelt nicht
    r = c.post(f"/nospam/{tok}", data={"whitelist": "1"})
    assert r.status_code == 200 and "Erledigt" in r.text
    assert ("undo", alice.id, act.id, True, "Zusammenfassung") in app.state.runner.calls
    assert c.get("/nospam/kaputt").status_code == 404
    # Token für eine fremde Aktion (Benutzer-ID passt nicht) gilt nicht
    bad = digest.make_token(get_settings(), data["bob"].id, act.id)
    assert c.get(f"/nospam/{bad}").status_code == 404
    # schon zurückgeholt -> Hinweis statt Formular
    act.undone_at = utcnow()
    db.commit()
    r = c.get(f"/nospam/{tok}")
    assert "Schon rückgängig" in r.text and "<form" not in r.text


def test_profile_digest_toggle(web, data, db):
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    t = token(c, "/profile")
    r = c.post("/profile/digest", data={"csrf_token": t, "enabled": "1", "action": "save"}, follow_redirects=False)
    db.expire_all()
    assert not db.scalar(select(User).where(User.username == "alice")).digest_enabled  # ohne Apprise nicht
    u = db.scalar(select(User).where(User.username == "alice"))
    u.apprise_url_enc = get_secret_box().encrypt("json://localhost/test")
    db.commit()
    c.post("/profile/digest", data={"csrf_token": t, "enabled": "1", "action": "save"})
    db.expire_all()
    u = db.scalar(select(User).where(User.username == "alice"))
    assert u.digest_enabled and u.digest_sent_at is not None
    assert "Tägliche Zusammenfassung" in c.get("/profile").text
