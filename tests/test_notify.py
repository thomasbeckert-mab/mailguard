"""Benachrichtigungen per Apprise (mit Fake-Versand)."""
from __future__ import annotations

from app.auth.crypto import get_secret_box
from app.config import get_settings
from app.events import bus as ev
from app.services.notify import Notifier, message_for
from app.services.users import UserService


def setup_users(db):
    s = UserService(db, get_settings())
    admin = s.by_username("admin")
    alice = s.create_user("alice", "alice-passwort", actor=admin)
    bob = s.create_user("bob", "bob-passwort-1", actor=admin)
    alice.apprise_url_enc = get_secret_box().encrypt("ntfys://ntfy.sh/alice")
    admin.apprise_url_enc = get_secret_box().encrypt("ntfys://ntfy.sh/admin")
    db.commit()
    return admin, alice, bob


def test_routing_and_preferences(db):
    admin, alice, bob = setup_users(db)
    sent = []
    n = Notifier(send=lambda url, msg: sent.append((url, msg.title)) or True, background=False)
    n.handle(ev.Event(ev.MAILBOX_REAUTH, alice.id, {"email": "a@outlook.de", "message": "Token abgelaufen"}))
    assert sent == [("ntfys://ntfy.sh/alice", "mailguard: Neu anmelden erforderlich")]
    sent.clear()
    n.handle(ev.Event(ev.MAILBOX_ERROR, bob.id, {"email": "b@x.test", "message": "x"}))
    assert sent == []  # Bob hat keine Apprise-URL
    n.handle(ev.Event(ev.DNSBL_PAUSED, None, {"list_name": "ZEN", "reason": "Fehler"}))
    assert sent == [("ntfys://ntfy.sh/admin", "mailguard: DNSBL pausiert")]  # global -> nur Admins
    sent.clear()
    alice.notify_events = [ev.SAFETY_LIMIT]
    db.commit()
    n.handle(ev.Event(ev.MAILBOX_REAUTH, alice.id, {"email": "a", "message": "m"}))
    assert sent == []  # abgewählt
    n.handle(ev.Event(ev.SAFETY_LIMIT, alice.id, {"email": "a", "count": 600, "limit": 500}))
    assert len(sent) == 1


def test_installed_on_bus_and_failures_are_swallowed(db):
    _, alice, _ = setup_users(db)
    calls = []

    def broken(url, msg):
        calls.append(url)
        raise RuntimeError("Netz weg")

    n = Notifier(send=broken, background=False)
    n.install()
    ev.bus.publish(ev.MAILBOX_ERROR, owner_id=alice.id, email="a@x.test", message="Anmeldung abgelehnt.")
    assert calls == ["ntfys://ntfy.sh/alice"]


def test_messages():
    m = message_for(ev.Event(ev.SAFETY_LIMIT, 1, {"email": "a@x.test", "count": 600, "limit": 500}))
    assert "600 Mails" in m.body and "Grenze 500" in m.body
    assert message_for(ev.Event(ev.MAIL_MOVED, 1, {})) is None
