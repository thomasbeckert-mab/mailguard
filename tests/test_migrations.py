"""Migrationen an einer befüllten Datenbank: es darf nichts verloren gehen.

Hintergrund: Ein Tabellen-Neuaufbau (batch_alter_table) löscht in SQLite mit foreign_keys=ON beim
DROP der alten Tabelle per ON DELETE CASCADE alle abhängigen Zeilen – bei users also Postfächer,
Listen, Regeln und den ganzen Verlauf.
"""
from __future__ import annotations

import sqlite3

import pytest
from alembic import command

from app.db.migrate import alembic_config

TABLES = ("users", "sessions", "mailboxes", "folder_state", "lists", "rules", "suggestions", "actions",
          "moved_mails", "log")


def _fill(con: sqlite3.Connection, table: str, values: dict) -> int:
    """Zeile einfügen; alle Pflichtfelder ohne Standardwert bekommen einen passenden Platzhalter."""
    row = dict(values)
    for _cid, name, typ, notnull, default, pk in con.execute(f"PRAGMA table_info({table})"):
        if name in row or pk or not notnull or default is not None:
            continue
        t = (typ or "").upper()
        row[name] = (0 if any(x in t for x in ("INT", "BOOL", "FLOAT", "REAL", "NUMERIC"))
                     else "[]" if "JSON" in t else "2026-12-01 00:00:00" if "DATE" in t else f"{table}-{name}")
    cols = ", ".join(row)
    cur = con.execute(f"INSERT INTO {table} ({cols}) VALUES ({', '.join('?' * len(row))})", list(row.values()))
    return cur.lastrowid


def _counts(path) -> dict[str, int]:
    con = sqlite3.connect(path)
    try:
        return {t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in TABLES}
    finally:
        con.close()


@pytest.mark.parametrize("start", ["0001", "0002", "0003"])
def test_upgrade_keeps_all_user_data(tmp_path, start):
    path = tmp_path / "alt.db"
    cfg = alembic_config(f"sqlite:///{path}")
    command.upgrade(cfg, start)
    con = sqlite3.connect(path)
    uid = _fill(con, "users", {"username": "thomas", "role": "user", "is_active": 1})
    _fill(con, "sessions", {"user_id": uid, "token_hash": "t" * 64})
    mb = _fill(con, "mailboxes", {"owner_id": uid, "provider": "generic", "email": "t@example.test"})
    _fill(con, "folder_state", {"mailbox_id": mb, "folder": "INBOX"})
    lst = _fill(con, "lists", {"owner_id": uid, "kind": "black"})
    _fill(con, "rules", {"list_id": lst, "owner_id": uid, "kind": "black", "type": "domain", "value": "spam.test"})
    _fill(con, "suggestions", {"owner_id": uid, "mailbox_id": mb, "kind": "white", "value": "a@b.test"})
    act = _fill(con, "actions", {"owner_id": uid, "mailbox_id": mb, "action": "move_spam"})
    _fill(con, "moved_mails", {"owner_id": uid, "mailbox_id": mb, "message_id": "<m@x>", "action_id": act})
    _fill(con, "log", {"owner_id": uid, "mailbox_id": mb, "action": "move_spam", "action_id": act})
    con.commit()
    con.close()
    before = _counts(path)
    assert all(before.values())

    command.upgrade(cfg, "head")

    assert _counts(path) == before
    con = sqlite3.connect(path)
    assert con.execute("SELECT owner_id FROM mailboxes").fetchone()[0] == uid
    assert con.execute("PRAGMA foreign_key_check").fetchall() == []
    con.close()
