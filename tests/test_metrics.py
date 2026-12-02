"""Prometheus /metrics: an/aus, Token, Inhalt ohne persönliche Daten."""
from __future__ import annotations

import dataclasses
import re

import pytest
from fastapi.testclient import TestClient

from app.db.models import Dnsbl, Mailbox
from app.events.bus import MAIL_DELETED, MAIL_MOVED, MAILBOX_REAUTH, bus
from app.services import metrics
from tests.test_web import FakeRunner, data  # noqa: F401  (Fixtures)


def client(settings, **kw) -> TestClient:
    from app.main import create_app

    app = create_app(dataclasses.replace(settings, **kw), run_startup=False)
    app.state.runner = FakeRunner()
    return TestClient(app)


def sample(text: str, name: str, **labels) -> float:
    lab = ",".join(f'{k}="{v}"' for k, v in labels.items())
    m = re.search(rf"^{re.escape(name)}{re.escape('{' + lab + '}') if lab else ''} (\S+)$", text, re.M)
    assert m, f"{name}{labels} fehlt"
    return float(m.group(1))


def test_off_by_default(db, settings):
    with client(settings) as c:
        assert c.get("/metrics").status_code == 404


def test_token_required_when_set(db, settings):
    with client(settings, metrics_enabled=True, metrics_token="s3cret") as c:
        r = c.get("/metrics")
        assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
        assert c.get("/metrics", headers={"Authorization": "Bearer falsch"}).status_code == 401
        r = c.get("/metrics", headers={"Authorization": "Bearer s3cret"})
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain; version=0.0.4")


def test_content_is_aggregated_and_private(db, data, settings):
    metrics.counters.install()
    before = metrics.counters.snapshot()
    bus.publish(MAIL_MOVED, owner_id=1, mailbox_id=1, sender="geheim@alice-spam.test", rule_ref="heuristic:auth")
    bus.publish(MAIL_MOVED, owner_id=1, mailbox_id=1, rule_ref="sub:7")
    bus.publish(MAIL_DELETED, owner_id=1, mailbox_id=1, count=4)
    bus.publish(MAILBOX_REAUTH, owner_id=1, mailbox_id=1, email="alice@example.test")
    mb = db.get(Mailbox, data["mb"].id)
    mb.status = "ok"
    db.add(Dnsbl(owner_id=None, name="Spamhaus ZEN", type="ip", zone="zen.test", enabled=True, queries=10, hits=3,
                 errors=1, last_response_ms=25, return_codes=[], error_codes=[]))
    db.commit()
    with client(settings, metrics_enabled=True) as c:
        text = c.get("/metrics").text
    h = before["moved"].get("heuristic", 0)
    assert sample(text, "mailguard_mails_moved_total", reason="heuristic") == h + 1
    assert sample(text, "mailguard_mails_moved_total", reason="subscription") >= 1
    assert sample(text, "mailguard_mails_deleted_total") == before["deleted"] + 4
    assert sample(text, "mailguard_mailbox_errors_total", kind="reauth") == before["mailbox_errors"].get("reauth", 0) + 1
    assert sample(text, "mailguard_spam_last_24h", mode="moved") == 1
    assert sample(text, "mailguard_spam_pending") == 1
    assert sample(text, "mailguard_mailboxes", provider="generic", status="ok") == 1
    assert sample(text, "mailguard_mailbox_up", mailbox_id=mb.id, provider="generic") == 1
    assert sample(text, "mailguard_rules", kind="black", scope="personal") >= 1
    assert sample(text, "mailguard_suggestions_open") == 1
    assert sample(text, "mailguard_dnsbl_hits", dnsbl="Spamhaus ZEN") == 3
    assert sample(text, "mailguard_dnsbl_response_seconds", dnsbl="Spamhaus ZEN") == 0.025
    assert sample(text, "mailguard_users", active="true") == 3
    # Keine persönlichen Daten, keine Namen persönlicher DNSBLs/Abos
    for secret in ("alice", "geheim", "example.test", "bob", "werbung"):
        assert secret not in text.lower(), secret
    # gültiges Textformat: jede Zeile Kommentar oder "name{labels} zahl"
    for line in text.strip().splitlines():
        assert line.startswith("# ") or re.match(r'^[a-z_0-9]+(\{[^}]*\})? -?[0-9.e+-]+$', line), line


@pytest.mark.parametrize("ref,reason", [("heuristic:auth", "heuristic"), ("dnsbl:3", "dnsbl"), ("rule:12", "rule"),
                                        ("sub:4", "subscription"), ("control:black", "control"), (None, "none"),
                                        ("Abo: Meine geheime Liste", "other")])
def test_reason_labels_are_fixed(ref, reason):
    assert metrics.reason_of(ref) == reason
