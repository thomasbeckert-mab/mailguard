"""Mandantentrennung auf Datenebene (die URL-Tests folgen mit der Web-Oberfläche)."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from app.config import get_settings
from app.db.models import LIST_BLACK, Dnsbl, Mailbox, Rule, RuleList
from app.db.scoping import Forbidden, NotFound, get_editable, get_owned, get_visible, owned, visible
from app.services.users import UserService


@pytest.fixture
def two_users(db):
    s = UserService(db, get_settings())
    admin = s.by_username("admin")
    a = s.create_user("alice", "alice-passwort", actor=admin)
    b = s.create_user("bob", "bob-passwort-1", actor=admin)
    for u in (a, b):
        db.add(Mailbox(owner_id=u.id, provider="generic", email=f"{u.username}@ex.org", host="imap.ex.org",
                       username=u.username, auth_type="password"))
        lst = RuleList(owner_id=u.id, kind=LIST_BLACK, name="Persönlich")
        db.add(lst)
        db.flush()
        db.add(Rule(list_id=lst.id, owner_id=u.id, kind=LIST_BLACK, type="domain", value=f"{u.username}-spam.test"))
    glob = RuleList(owner_id=None, kind=LIST_BLACK, name="Global")
    db.add(glob)
    db.flush()
    db.add(Rule(list_id=glob.id, owner_id=None, kind=LIST_BLACK, type="domain", value="global.test"))
    db.add(Dnsbl(owner_id=None, name="ZEN", type="ip", zone="zen.spamhaus.org"))
    db.flush()
    return admin, a, b


def test_owned_returns_only_own(db, two_users):
    _, a, b = two_users
    boxes = db.scalars(owned(Mailbox, a)).all()
    assert [m.email for m in boxes] == ["alice@ex.org"]
    rules = {r.value for r in db.scalars(visible(Rule, a))}
    assert rules == {"alice-spam.test", "global.test"}


def test_foreign_ids_are_not_found(db, two_users):
    _, a, b = two_users
    bobs_box = db.scalar(owned(Mailbox, b))
    with pytest.raises(NotFound):
        get_owned(db, Mailbox, bobs_box.id, a)
    with pytest.raises(NotFound):
        get_visible(db, Mailbox, bobs_box.id, a)
    with pytest.raises(NotFound):
        get_owned(db, Mailbox, "1 OR 1=1", a)  # manipulierte ID


def test_admin_does_not_see_foreign_mailboxes(db, two_users):
    admin, a, _ = two_users
    alices_box = db.scalar(owned(Mailbox, a))
    with pytest.raises(NotFound):
        get_owned(db, Mailbox, alices_box.id, admin)


def test_global_items_editable_only_by_admin(db, two_users):
    admin, a, _ = two_users
    zen = db.scalar(select(Dnsbl))
    assert get_visible(db, Dnsbl, zen.id, a).name == "ZEN"
    with pytest.raises(Forbidden):
        get_editable(db, Dnsbl, zen.id, a)
    assert get_editable(db, Dnsbl, zen.id, admin).id == zen.id


def test_owned_requires_owner_column():
    from app.db.models import FolderState

    with pytest.raises(TypeError):
        owned(FolderState, None)  # type: ignore[arg-type]
