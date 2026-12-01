"""Grundlagen: Konfiguration, Verschlüsselung, Migration, Ereignis-Bus, Log-Schwärzung."""
from __future__ import annotations

import logging

import pytest
from sqlalchemy import inspect

from app.auth.crypto import SecretBox, SecretBoxError
from app.config import Settings
from app.db.base import get_engine
from app.events.bus import EventBus
from app.logsetup import RedactingFilter, redact


def test_settings_defaults():
    s = Settings.from_env({})
    assert s.spam_retention_days == 30
    assert s.spam_delete_scope == "mailguard"
    assert s.trash_before_delete is True
    assert s.delete_safety_limit == 500
    assert s.poll_interval_minutes == 5
    assert s.dry_run is False
    assert s.allow_registration is False
    assert s.allow_user_subscriptions is True
    assert s.ms_tenant == "consumers"
    assert s.tz == "Europe/Berlin"


def test_settings_invalid_values_fall_back():
    s = Settings.from_env({"SPAM_RETENTION_DAYS": "abc", "SPAM_DELETE_SCOPE": "everything", "DRY_RUN": "ja"})
    assert s.spam_retention_days == 30
    assert s.spam_delete_scope == "mailguard"
    assert s.dry_run is True


@pytest.mark.parametrize("mailbox,expected", [(None, 30), (0, 30), (14, 14), (30, 30), (60, 30)])
def test_retention_can_only_be_shortened(mailbox, expected):
    assert Settings.from_env({"SPAM_RETENTION_DAYS": "30"}).effective_retention(mailbox) == expected


def test_secure_cookie_follows_base_url():
    assert Settings.from_env({"BASE_URL": "https://mail.example.org/"}).secure_cookies is True
    assert Settings.from_env({"BASE_URL": "https://mail.example.org/"}).base_url == "https://mail.example.org"
    assert Settings.from_env({}).secure_cookies is False


def test_secret_box_roundtrip_and_wrong_key():
    box = SecretBox("eins")
    token = box.encrypt_json({"password": "geheim"})
    assert "geheim" not in token
    assert box.decrypt_json(token) == {"password": "geheim"}
    with pytest.raises(SecretBoxError):
        SecretBox("zwei").decrypt(token)
    with pytest.raises(SecretBoxError):
        SecretBox("")


def test_migration_creates_all_tables(db):
    tables = set(inspect(get_engine()).get_table_names())
    expected = {
        "users", "sessions", "mailboxes", "folder_state", "lists", "list_shares", "rules",
        "rule_overrides", "brands", "heuristics", "subscriptions", "subscription_entries",
        "dnsbls", "actions", "moved_mails", "suggestions", "log", "system_settings",
    }
    assert expected <= tables
    cols = {c["name"] for c in inspect(get_engine()).get_columns("rules")}
    assert {"weight", "expires_at", "owner_id", "mailbox_ids"} <= cols


def test_event_bus_isolates_failing_handlers():
    b = EventBus()
    seen = []
    b.subscribe("mail_moved", lambda e: (_ for _ in ()).throw(RuntimeError("kaputt")))
    b.subscribe("mail_moved", lambda e: seen.append(e.data["uid"]))
    b.subscribe("*", lambda e: seen.append("*" + e.name))
    b.publish("mail_moved", owner_id=1, uid=7)
    assert seen == [7, "*mail_moved"]


@pytest.mark.parametrize(
    "raw",
    [
        "login failed password=Sup3rGeheim!",
        '{"refresh_token": "1//0abcDEF"}',
        "Authorization: Bearer eyJhbGciOi.xyz",
        "AUTHENTICATE XOAUTH2 dXNlcj1mb28BYXV0aD1CZWFyZXIgeHl6AQE=",
        "LOGIN t.muster@gmail.com abcdefghijklmnop",
    ],
)
def test_redaction(raw):
    out = redact(raw)
    assert "***" in out
    for secret in ("Sup3rGeheim!", "1//0abcDEF", "eyJhbGciOi.xyz", "dXNlcj1mb28", "abcdefghijklmnop"):
        assert secret not in out


def test_redacting_filter_applies_to_args(caplog):
    logger = logging.getLogger("mailguard.test")
    logger.addFilter(RedactingFilter())
    with caplog.at_level(logging.INFO, logger="mailguard.test"):
        logger.info("token=%s", "abc123secret")
    assert "abc123secret" not in caplog.text
