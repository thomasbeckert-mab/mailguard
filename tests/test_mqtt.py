"""MQTT mit Home-Assistant-Discovery: was veröffentlicht wird, was nicht, und das Aufräumen."""
from __future__ import annotations

import dataclasses
import json
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.config import Settings
from app.db.base import session_factory
from app.db.models import Mailbox, SystemSetting, User
from app.events.bus import MAIL_MOVED, bus
from app.services import mqtt
from tests.test_web import as_user, data, web  # noqa: F401  (Fixtures)
from tests.conftest import ADMIN_PW


class FakeClient:
    def __init__(self, client_id=""):
        self.client_id = client_id
        self.published: list[tuple[str, str, int, bool]] = []
        self.subscribed: list[str] = []
        self.will = None
        self.auth = None
        self.tls = False
        self.on_connect = self.on_disconnect = self.on_message = None

    def username_pw_set(self, user, pw):
        self.auth = (user, pw)

    def tls_set(self):
        self.tls = True

    def will_set(self, topic, payload, qos=0, retain=False):
        self.will = (topic, payload, retain)

    def reconnect_delay_set(self, **_kw):
        pass

    def connect_async(self, host, port, keepalive=60):
        self.target = (host, port)

    def loop_start(self):
        pass

    def loop_stop(self):
        pass

    def disconnect(self):
        pass

    def subscribe(self, topic):
        self.subscribed.append(topic)

    def publish(self, topic, payload, qos=0, retain=False):
        self.published.append((topic, payload, qos, retain))
        return SimpleNamespace(rc=0)

    def topics(self) -> dict[str, str]:
        return {t: p for t, p, _q, _r in self.published}


OK = SimpleNamespace(is_failure=False)


@pytest.fixture
def mset(settings) -> Settings:
    return dataclasses.replace(settings, mqtt_host="broker.test", mqtt_user="mg", mqtt_password="pw",
                               base_url="https://mail.example.test")


def bridge(mset, connect=True) -> tuple[mqtt.MqttBridge, FakeClient]:
    b = mqtt.MqttBridge(mset, session_factory(), client_factory=FakeClient, start_thread=False)
    b.start()
    if connect:
        b._on_connect(b.client, None, None, OK)
    return b, b.client


def test_settings_from_env():
    s = Settings.from_env({"MQTT_HOST": "10.0.0.2", "MQTT_TLS": "true", "MQTT_PREFIX": "/haus/mailguard/"})
    assert (s.mqtt_host, s.mqtt_port, s.mqtt_tls, s.mqtt_prefix) == ("10.0.0.2", 8883, True, "haus/mailguard")
    assert Settings.from_env({}).mqtt_host is None
    assert mqtt.node_id("haus/mailguard") == "haus_mailguard"


def test_connect_publishes_discovery_and_states(db, data, mset):
    b, c = bridge(mset)
    try:
        assert c.auth == ("mg", "pw") and c.target == ("broker.test", 1883)
        assert c.will == ("mailguard/status", "offline", True)
        assert ("mailguard/status", "online", 1, True) in c.published
        assert "homeassistant/status" in c.subscribed
        assert b.refresh() is True
        t = c.topics()
        alice, mb = data["alice"], data["mb"]
        state = json.loads(t[f"mailguard/mailbox/{mb.id}/state"])
        assert state["spam_today"] == 1 and state["error"] == "OFF" and state["reauth"] == "OFF"
        user_state = json.loads(t[f"mailguard/user/{alice.id}/state"])
        assert user_state == {"spam_today": 1, "spam_week": 1, "open_suggestions": 1, "problem": "OFF"}
        cfg = json.loads(t[f"homeassistant/sensor/mailguard/mb{mb.id}_spam_today/config"])
        assert cfg["state_topic"] == f"mailguard/mailbox/{mb.id}/state"
        assert cfg["unique_id"] == f"mailguard_mb{mb.id}_spam_today"
        assert cfg["availability_topic"] == "mailguard/status"
        assert cfg["device"]["via_device"] == f"mailguard_u{alice.id}"
        assert cfg["device"]["configuration_url"] == "https://mail.example.test/mailboxes"
        reauth = json.loads(t[f"homeassistant/binary_sensor/mailguard/mb{mb.id}_reauth/config"])
        assert reauth["device_class"] == "problem" and reauth["payload_on"] == "ON"
        # alles retained
        assert all(r for _t, _p, _q, r in c.published)
        # Bob hat kein Postfach -> kein Gerät; Absender/Betreffs nie im Payload
        assert not any(f"/user/{data['bob'].id}/" in topic for topic in t)
        dump = json.dumps(t)
        assert "Alices Geheimnis" not in dump and "geheim@alice-spam.test" not in dump and "geheim\"" not in dump
        assert b.status()["connected"] and b.status()["entities"] == len(mqtt.USER_ENTITIES) + len(mqtt.MAILBOX_ENTITIES)
    finally:
        b.stop()


def test_only_changes_are_resent_and_errors_show(db, data, mset):
    b, c = bridge(mset)
    try:
        b.refresh()
        n = len(c.published)
        b.refresh()
        assert len(c.published) == n  # nichts geändert, nichts gesendet
        mb = db.get(Mailbox, data["mb"].id)
        mb.status, mb.last_error = "reauth", "Token abgelaufen – bitte neu anmelden"
        db.commit()
        b.refresh()
        new = {t: p for t, p, _q, _r in c.published[n:]}
        assert set(new) == {f"mailguard/mailbox/{mb.id}/state", f"mailguard/user/{data['alice'].id}/state"}
        state = json.loads(new[f"mailguard/mailbox/{mb.id}/state"])
        assert state["reauth"] == "ON" and state["status"] == "reauth" and "Token abgelaufen" in state["last_error"]
        assert json.loads(new[f"mailguard/user/{data['alice'].id}/state"])["problem"] == "ON"
        # Home Assistant startet neu -> alles noch einmal
        before = len(c.published)
        b._on_message(c, None, SimpleNamespace(topic="homeassistant/status", payload=b"online"))
        b.refresh()
        assert len(c.published) - before == n - 1  # ohne die "online"-Meldung der Verbindung
    finally:
        b.stop()


def test_deleted_mailbox_and_inactive_user_are_removed(db, data, mset):
    b, c = bridge(mset)
    try:
        b.refresh()
        mb_id = data["mb"].id
        stored = set(db.get(SystemSetting, mqtt.PUBLISHED_KEY).value)
        assert f"homeassistant/sensor/mailguard/mb{mb_id}_status/config" in stored
        db.delete(db.get(Mailbox, mb_id))
        db.commit()
        n = len(c.published)
        b.refresh()
        cleared = {t for t, p, _q, r in c.published[n:] if p == "" and r}
        assert f"homeassistant/sensor/mailguard/mb{mb_id}_status/config" in cleared
        assert f"mailguard/mailbox/{mb_id}/state" in cleared
        assert f"homeassistant/sensor/mailguard/u{data['alice'].id}_spam_today/config" in cleared  # keine Postfächer mehr
        db.expire_all()
        assert db.get(SystemSetting, mqtt.PUBLISHED_KEY).value == []
    finally:
        b.stop()


def test_cleanup_survives_restart(db, data, mset):
    """Die Liste veröffentlichter Topics liegt in der DB – auch nach einem Neustart wird aufgeräumt."""
    b, _ = bridge(mset)
    b.refresh()
    b.stop()
    data["alice"].is_active = False
    db.commit()
    b2, c2 = bridge(mset)
    try:
        b2.refresh()
        cleared = {t for t, p, _q, _r in c2.published if p == ""}
        assert f"mailguard/mailbox/{data['mb'].id}/state" in cleared
    finally:
        b2.stop()


def test_not_connected_does_nothing_and_events_wake(db, data, mset):
    b, c = bridge(mset, connect=False)
    try:
        assert b.refresh() is False and c.published == []
        assert not b._wake.is_set()
        bus.publish(MAIL_MOVED, owner_id=data["alice"].id, mailbox_id=data["mb"].id)
        assert b._wake.is_set()
        b._on_connect(c, None, None, SimpleNamespace(is_failure=True, __str__=lambda s: "Not authorized"))
        assert b.connected is False and b.last_error
    finally:
        b.stop()
    b._wake.clear()
    bus.publish(MAIL_MOVED, owner_id=data["alice"].id)
    assert not b._wake.is_set()  # nach stop() abgemeldet


def test_real_paho_client_setup(db, mset):
    """Echte paho-Signaturen: Verbindungsaufbau im Hintergrund zu einem Port ohne Broker, dann sauber beenden."""
    s = dataclasses.replace(mset, mqtt_host="127.0.0.1", mqtt_port=1)
    b = mqtt.MqttBridge(s, session_factory(), start_thread=True)
    b.start()
    b.stop()
    assert b.connected is False


def test_admin_system_shows_mqtt_status(web, data):
    c, app = web
    as_user(c, "admin", ADMIN_PW)
    assert "Aus. Mit MQTT_HOST" in c.get("/admin/system").text
    app.state.mqtt = SimpleNamespace(status=lambda: {
        "enabled": True, "connected": True, "broker": "broker.test:1883", "tls": False, "prefix": "mailguard",
        "discovery_prefix": "homeassistant", "last_publish": None, "last_error": None, "entities": 10})
    try:
        html = c.get("/admin/system").text
    finally:
        app.state.mqtt = None
    assert "broker.test:1883" in html and "verbunden" in html
