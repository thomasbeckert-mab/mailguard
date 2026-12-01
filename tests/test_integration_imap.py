"""Integrationstest gegen einen echten IMAP-Server (GreenMail im Container).

Am einfachsten über das Skript (startet GreenMail, testet, räumt auf):
    scripts/integration-test.sh

Oder von Hand, z. B.:
    docker run -d -p 3143:3143 -e GREENMAIL_OPTS="-Dgreenmail.setup.test.all \
        -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.auth.disabled" greenmail/standalone:2.1.3
    MAILGUARD_IT_IMAP=localhost:3143 pytest tests/test_integration_imap.py

Ohne MAILGUARD_IT_IMAP werden die Tests übersprungen.
"""
from __future__ import annotations

import os
import uuid

import pytest
from imapclient import IMAPClient

from app.config import get_settings
from app.imap.connection import KEYWORD, ImapConnection
from app.imap.manager import MailboxConnector
from app.services.mailboxes import MailboxService
from app.services.users import UserService
from tests.conftest import fixture_headers

TARGET = os.environ.get("MAILGUARD_IT_IMAP")
pytestmark = pytest.mark.skipif(not TARGET, reason="MAILGUARD_IT_IMAP nicht gesetzt (kein Test-IMAP-Server)")


def _hp():
    host, port = TARGET.rsplit(":", 1)
    return host, int(port)


@pytest.fixture
def account():
    """Eigener Benutzer je Test (GreenMail mit auth.disabled legt ihn beim Login an)."""
    host, port = _hp()
    user = f"it-{uuid.uuid4().hex[:10]}@example.test"
    raw = IMAPClient(host, port=port, ssl=False, timeout=15)
    raw.login(user, "egal")
    for name in ("Spam", "Trash", "Sent"):
        if not raw.folder_exists(name):
            raw.create_folder(name)
    yield user, raw
    try:
        raw.logout()
    except Exception:  # noqa: BLE001
        pass


def conn(user: str) -> ImapConnection:
    host, port = _hp()
    c = ImapConnection(host, port, "none", timeout=15)
    c.connect()
    c.login_password(user, "egal")
    return c


def flags(raw: IMAPClient, folder: str) -> dict[int, set[str]]:
    raw.select_folder(folder, readonly=True)
    return {u: {f.decode() for f in fl} for u, fl in raw.get_flags(raw.search(["ALL"])).items()}


def test_mails_stay_unread_after_fetch_and_move(account):
    user, raw = account
    raw.append("INBOX", fixture_headers("gmail_phish_injected.eml") + b"\r\nBitte hier klicken: https://paypa1.test\r\n")
    raw.append("INBOX", fixture_headers("gmail_pass.eml"))
    assert all("\\Seen" not in f for f in flags(raw, "INBOX").values())

    c = conn(user)
    info = c.select("INBOX")
    assert info.exists == 2 and info.uidvalidity
    uids = c.uids_after(0)
    headers = c.fetch_headers(uids)
    assert len(headers) == 2 and b"paypa1-secure.top" in headers[0].header
    assert b"Bitte hier klicken" in c.fetch_text(uids[0])
    assert c.uids_after(uids[-1]) == []

    # Nach dem Lesen: immer noch ungelesen
    assert all("\\Seen" not in f for f in flags(raw, "INBOX").values())

    c.select("INBOX")
    assert c.add_keyword([uids[0]])
    c.move([uids[0]], "Spam")
    c.logout()

    inbox, spam = flags(raw, "INBOX"), flags(raw, "Spam")
    assert len(inbox) == 1 and len(spam) == 1
    (spam_flags,) = spam.values()
    assert "\\Seen" not in spam_flags, "verschobene Mail muss ungelesen bleiben"
    assert KEYWORD in spam_flags


def test_control_folders_and_uid_delete(account):
    user, raw = account
    c = conn(user)
    assert c.ensure_folder("mailguard.Blacklist") is True
    assert c.ensure_folder("mailguard.Blacklist") is False
    raw.append("Spam", b"From: a@spam.test\r\nSubject: weg\r\n\r\nx\r\n")
    raw.append("Spam", b"From: b@spam.test\r\nSubject: bleibt\r\n\r\nx\r\n", flags=[b"\\Deleted"])
    c.select("Spam")
    first, second = c.all_uids()
    c.delete([first])
    c.logout()
    raw.select_folder("Spam", readonly=True)
    assert raw.search(["ALL"]) == [second]  # nur die eigene Mail entfernt


async def test_full_processing_run(db, account):
    """Startpunkt, neue Spam-Mail, Verschieben – alles gegen den echten Server; Mails bleiben ungelesen."""
    from app.jobs.runner import MailboxRunner
    from app.services.rules import RuleService

    user, raw = account
    host, port = _hp()
    s = UserService(db, get_settings())
    alice = s.create_user("alice", "alice-passwort", actor=s.by_username("admin"))
    RuleService(db).add_rule(alice, "black", "domain", "paypa1-secure.top")
    mb = MailboxService(db, get_settings()).create(alice, {
        "provider": "generic", "email": user, "host": host, "port": port, "security": "none", "password": "egal",
        "spam_folder": "Spam", "trash_folder": "Trash"})
    db.commit()
    raw.append("INBOX", fixture_headers("gmail_pass.eml"))  # vorhanden vor dem ersten Lauf

    runner = MailboxRunner(get_settings())
    first = await runner.run_mailbox(mb.id)
    assert first is not None and first.folders[0].baseline

    raw.append("INBOX", fixture_headers("gmail_phish_injected.eml"))
    raw.append("INBOX", fixture_headers("icloud_pass.eml"))
    res = await runner.run_mailbox(mb.id)
    assert (res.checked, res.moved) == (2, 1)

    inbox, spam = flags(raw, "INBOX"), flags(raw, "Spam")
    assert len(inbox) == 2 and len(spam) == 1
    (spam_flags,) = spam.values()
    assert "\\Seen" not in spam_flags and KEYWORD in spam_flags
    assert all("\\Seen" not in f for f in inbox.values())


async def test_learning_control_folders_and_sent(db, account):
    """Steuerordner und Gesendet-Whitelist gegen den echten Server (Trennzeichen '.')."""
    from sqlalchemy import select

    from app.db.models import Rule
    from app.jobs.runner import MailboxRunner

    user, raw = account
    host, port = _hp()
    s = UserService(db, get_settings())
    alice = s.create_user("alice", "alice-passwort", actor=s.by_username("admin"))
    mb = MailboxService(db, get_settings()).create(alice, {
        "provider": "generic", "email": user, "host": host, "port": port, "security": "none", "password": "egal",
        "spam_folder": "Spam", "trash_folder": "Trash", "sent_folder": "Sent"})
    db.commit()
    raw.append("Sent", f"From: {user}\r\nTo: Oma <oma@familie.test>\r\nCc: verein@club.test\r\n"
                       "Subject: Hallo\r\nMessage-ID: <s1@x>\r\n\r\nText\r\n".encode())
    runner = MailboxRunner(get_settings())
    await runner.run_mailbox(mb.id)
    assert raw.folder_exists("mailguard.Blacklist") and raw.folder_exists("mailguard.Whitelist")
    db.expire_all()
    learned = {r.value for r in db.scalars(select(Rule).where(Rule.owner_id == alice.id, Rule.source == "sent"))}
    assert learned == {"oma@familie.test", "verein@club.test"}

    raw.append("mailguard.Blacklist", b"From: news@promo-mailer.top\r\nSubject: Angebot\r\nMessage-ID: <c1@x>\r\n\r\nx\r\n")
    await runner.run_mailbox(mb.id)
    assert flags(raw, "mailguard.Blacklist") == {}
    (spam_flags,) = flags(raw, "Spam").values()
    assert "\\Seen" not in spam_flags and KEYWORD in spam_flags
    db.expire_all()
    assert db.scalar(select(Rule.value).where(Rule.owner_id == alice.id, Rule.source == "control")) == \
        "news@promo-mailer.top"


async def test_connection_test_via_service(db, account):
    user, _ = account
    host, port = _hp()
    s = UserService(db, get_settings())
    alice = s.create_user("alice", "alice-passwort", actor=s.by_username("admin"))
    svc = MailboxService(db, get_settings(), MailboxConnector(get_settings()))
    mb = svc.create(alice, {"provider": "generic", "email": user, "host": host, "port": port, "security": "none",
                            "password": "egal"})
    rep = await svc.test_connection(alice, mb.id)
    assert rep.ok, rep.message
    assert {"MOVE", "UIDPLUS", "IDLE"} <= set(rep.capabilities)
    assert mb.spam_folder == "Spam" and mb.trash_folder == "Trash" and mb.sent_folder == "Sent"
    assert rep.special.detected_by["junk"] == "name"  # GreenMail kennt kein SPECIAL-USE
    assert mb.status == "ok"
