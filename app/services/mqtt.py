"""MQTT mit Home-Assistant-Discovery.

Je Benutzer (mit Postfächern) und je Postfach ein Gerät in Home Assistant mit Sensoren wie „Spam heute“,
„Offene Vorschläge“, „Fehler“ und „Neu anmelden nötig“ (abgelaufenes Token). Zustände gehen als JSON an
``<MQTT_PREFIX>/user/<id>/state`` bzw. ``<MQTT_PREFIX>/mailbox/<id>/state``, die Verfügbarkeit (Last Will)
an ``<MQTT_PREFIX>/status``. Absender und Betreffs werden nie veröffentlicht.

Ein eigener Hintergrund-Thread aktualisiert jede Minute und – leicht verzögert, damit viele Treffer
zusammengefasst werden – nach Ereignissen (Mail verschoben, Postfach-Fehler …). Veröffentlicht wird nur, was
sich geändert hat; nach jeder (Neu-)Verbindung und wenn Home Assistant neu startet, wieder alles.
Gelöschte Postfächer und Benutzer verschwinden aus Home Assistant (leere Discovery-Nachricht).
"""
from __future__ import annotations

import json
import logging
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import VERSION, Settings
from app.db.base import utcnow
from app.db.models import Mailbox, SystemSetting, User
from app.events import bus as ev
from app.services import stats
from app.services.suggestions import SuggestionService

log = logging.getLogger(__name__)

PUBLISHED_KEY = "mqtt.published"  # zuletzt veröffentlichte Discovery-/Zustands-Topics (zum Aufräumen)
INTERVAL = 60.0
DEBOUNCE = 3.0
REFRESH_EVENTS = (ev.MAIL_MOVED, ev.MAIL_RESCUED, ev.MAIL_DELETED, ev.MAILBOX_ERROR, ev.MAILBOX_REAUTH,
                  ev.SUGGESTION_CREATED)


def node_id(prefix: str) -> str:
    """Topic-/ID-tauglicher Name der Instanz (aus MQTT_PREFIX) – erlaubt mehrere mailguards an einem Broker."""
    return re.sub(r"[^a-zA-Z0-9_-]+", "_", prefix).strip("_") or "mailguard"


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).isoformat(timespec="seconds")


def _on(flag: bool) -> str:
    return "ON" if flag else "OFF"


@dataclass
class Snapshot:
    states: dict[str, str] = field(default_factory=dict)  # Topic -> JSON
    discovery: dict[str, str] = field(default_factory=dict)  # Topic -> JSON (Home-Assistant-Konfiguration)


# Sensoren: (Komponente, Schlüssel, Name, Zusatzkonfiguration)
USER_ENTITIES = [
    ("sensor", "spam_today", "Spam heute", {"icon": "mdi:email-alert", "state_class": "total_increasing",
                                            "unit_of_measurement": "Mails"}),
    ("sensor", "spam_week", "Spam 7 Tage", {"icon": "mdi:email-multiple", "unit_of_measurement": "Mails"}),
    ("sensor", "open_suggestions", "Offene Vorschläge", {"icon": "mdi:lightbulb-question"}),
    ("binary_sensor", "problem", "Postfach-Problem", {"device_class": "problem"}),
]
MAILBOX_ENTITIES = [
    ("sensor", "spam_today", "Spam heute", {"icon": "mdi:email-alert", "state_class": "total_increasing",
                                            "unit_of_measurement": "Mails"}),
    ("sensor", "status", "Status", {"icon": "mdi:email-check", "device_class": "enum",
                                    "options": ["new", "ok", "error", "reauth", "disabled"]}),
    ("binary_sensor", "error", "Fehler", {"device_class": "problem",
                                          "json_attributes_template": '{{ {"last_error": value_json.last_error} | tojson }}'}),
    ("binary_sensor", "reauth", "Neu anmelden nötig", {"device_class": "problem", "icon": "mdi:key-alert"}),
    ("sensor", "last_run", "Letzter Lauf", {"device_class": "timestamp", "entity_category": "diagnostic"}),
    ("binary_sensor", "dry_run", "Dry-Run", {"icon": "mdi:test-tube", "entity_category": "diagnostic"}),
]


def snapshot(db: Session, settings: Settings) -> Snapshot:
    prefix, disc = settings.mqtt_prefix, settings.mqtt_discovery_prefix
    node = node_id(prefix)
    avail = {"availability_topic": f"{prefix}/status", "payload_available": "online",
             "payload_not_available": "offline"}
    origin = {"name": "mailguard", "sw_version": VERSION}
    snap = Snapshot()
    users = db.scalars(select(User).where(User.is_active.is_(True)).order_by(User.id))
    for user in users:
        d = stats.dashboard(db, settings, user)
        if not d.mailboxes:
            continue
        user_dev = f"{node}_u{user.id}"
        user_topic = f"{prefix}/user/{user.id}/state"
        problem = any(r.mailbox.enabled and r.mailbox.status in ("error", "reauth") for r in d.mailboxes)
        snap.states[user_topic] = json.dumps({
            "spam_today": d.today, "spam_week": d.week,
            "open_suggestions": SuggestionService(db).count_open(user), "problem": _on(problem)})
        device = {"identifiers": [user_dev], "name": f"mailguard {user.username}", "manufacturer": "mailguard",
                  "model": "Benutzer", "sw_version": VERSION}
        if settings.base_url:
            device["configuration_url"] = settings.base_url
        for comp, key, name, extra in USER_ENTITIES:
            snap.discovery[f"{disc}/{comp}/{node}/u{user.id}_{key}/config"] = json.dumps(
                _entity(f"{user_dev}_{key}", name, user_topic, key, comp, device, avail, origin, extra))
        for row in d.mailboxes:
            mb = row.mailbox
            mb_dev = f"{node}_mb{mb.id}"
            topic = f"{prefix}/mailbox/{mb.id}/state"
            status = mb.status if mb.enabled else "disabled"
            snap.states[topic] = json.dumps({
                "spam_today": row.hits_today, "status": status, "error": _on(mb.enabled and mb.status == "error"),
                "reauth": _on(mb.enabled and mb.status == "reauth"), "last_run": _iso(mb.last_run_at),
                "last_error": (mb.last_error or "")[:250] if mb.status in ("error", "reauth") else "",
                "dry_run": _on(settings.dry_run or mb.dry_run)})
            mdev = {"identifiers": [mb_dev], "name": f"mailguard {mb.email}", "manufacturer": "mailguard",
                    "model": f"Postfach ({mb.provider})", "via_device": user_dev, "sw_version": VERSION}
            if settings.base_url:
                mdev["configuration_url"] = f"{settings.base_url}/mailboxes"
            for comp, key, name, extra in MAILBOX_ENTITIES:
                snap.discovery[f"{disc}/{comp}/{node}/mb{mb.id}_{key}/config"] = json.dumps(
                    _entity(f"{mb_dev}_{key}", name, topic, key, comp, mdev, avail, origin, extra))
    return snap


def _entity(uid: str, name: str, topic: str, key: str, comp: str, device: dict, avail: dict, origin: dict,
            extra: dict) -> dict[str, Any]:
    cfg: dict[str, Any] = {"name": name, "unique_id": uid, "state_topic": topic,
                           "value_template": f"{{{{ value_json.{key} }}}}", "device": device, "origin": origin, **avail}
    if comp == "binary_sensor":
        cfg.update(payload_on="ON", payload_off="OFF")
    cfg.update(extra)
    if "json_attributes_template" in cfg:
        cfg["json_attributes_topic"] = topic
    return cfg


# ------------------------------------------------------------------ Verbindung


def _paho_client(client_id: str):
    import paho.mqtt.client as mqtt

    return mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)


class MqttBridge:
    def __init__(self, settings: Settings, session_factory: Callable[[], Session],
                 client_factory: Callable[[str], Any] | None = None, start_thread: bool = True):
        self.settings = settings
        self.session_factory = session_factory
        self.prefix = settings.mqtt_prefix
        self.client = (client_factory or _paho_client)(f"{node_id(self.prefix)}-{VERSION}")
        self._start_thread = start_thread
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sent: dict[str, str] = {}  # zuletzt gesendete Payloads (nur Änderungen senden)
        self.connected = False
        self.last_publish: datetime | None = None
        self.last_error: str | None = None
        self.entity_count = 0

    # ---- Lebenszyklus

    def start(self) -> None:
        s, c = self.settings, self.client
        c.on_connect = self._on_connect
        c.on_disconnect = self._on_disconnect
        c.on_message = self._on_message
        if s.mqtt_user:
            c.username_pw_set(s.mqtt_user, s.mqtt_password or None)
        if s.mqtt_tls:
            c.tls_set()
        c.will_set(f"{self.prefix}/status", "offline", qos=1, retain=True)
        c.reconnect_delay_set(min_delay=2, max_delay=120)
        c.connect_async(s.mqtt_host, s.mqtt_port, keepalive=60)
        c.loop_start()
        for name in REFRESH_EVENTS:
            ev.bus.subscribe(name, self._on_event)
        if self._start_thread:
            self._thread = threading.Thread(target=self._worker, name="mqtt", daemon=True)
            self._thread.start()
        log.info("MQTT: verbinde mit %s:%s (Präfix %s)", s.mqtt_host, s.mqtt_port, self.prefix)

    def stop(self) -> None:
        for name in REFRESH_EVENTS:
            ev.bus.unsubscribe(name, self._on_event)
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        try:
            if self.connected:
                self.client.publish(f"{self.prefix}/status", "offline", qos=1, retain=True)
            self.client.disconnect()
            self.client.loop_stop()
        except Exception:  # noqa: BLE001
            log.debug("MQTT: Fehler beim Trennen", exc_info=True)

    def request_refresh(self) -> None:
        self._wake.set()

    def _on_event(self, _event) -> None:
        self.request_refresh()

    def _worker(self) -> None:
        while not self._stop.is_set():
            woke = self._wake.wait(INTERVAL)
            if self._stop.is_set():
                break
            if woke:
                self._stop.wait(DEBOUNCE)  # Treffer eines Laufs zusammenfassen
                self._wake.clear()
            self.refresh()

    # ---- paho-Rückrufe (laufen im Netzwerk-Thread von paho)

    def _on_connect(self, client, _userdata, _flags, reason_code, _properties=None) -> None:
        if getattr(reason_code, "is_failure", False):
            self.connected = False
            self.last_error = f"Verbindung abgelehnt: {reason_code}"
            log.warning("MQTT: %s", self.last_error)
            return
        self.connected = True
        self.last_error = None
        log.info("MQTT: verbunden")
        client.publish(f"{self.prefix}/status", "online", qos=1, retain=True)
        client.subscribe(f"{self.settings.mqtt_discovery_prefix}/status")  # Home Assistant neu gestartet?
        self._sent.clear()  # nach (Neu-)Verbindung alles erneut senden
        self.request_refresh()

    def _on_disconnect(self, _client, _userdata, _flags, reason_code, _properties=None) -> None:
        if self._stop.is_set():
            log.info("MQTT: getrennt")
        elif self.connected:
            log.warning("MQTT: Verbindung getrennt (%s) – verbinde neu", reason_code)
        self.connected = False

    def _on_message(self, _client, _userdata, msg) -> None:
        if msg.topic == f"{self.settings.mqtt_discovery_prefix}/status" and msg.payload == b"online":
            self._sent.clear()
            self.request_refresh()

    # ---- Veröffentlichen

    def refresh(self) -> bool:
        """Zustände und Discovery veröffentlichen. False, wenn nicht verbunden oder fehlgeschlagen."""
        if not self.connected:
            return False
        with self._lock:
            db = self.session_factory()
            try:
                snap = snapshot(db, self.settings)
                current = list(snap.discovery) + list(snap.states)
                row = db.get(SystemSetting, PUBLISHED_KEY)
                previous = set(row.value or []) if row is not None else set()
                # Discovery zuerst, damit Home Assistant die Zustände schon zuordnen kann
                for topic, payload in list(snap.discovery.items()) + list(snap.states.items()):
                    if self._sent.get(topic) != payload:
                        self._publish(topic, payload)
                for topic in sorted(previous - set(current)):  # Gelöschtes aus Home Assistant entfernen
                    self._publish(topic, "")
                    self._sent.pop(topic, None)
                if previous != set(current):
                    if row is None:
                        db.add(SystemSetting(key=PUBLISHED_KEY, value=sorted(current)))
                    else:
                        row.value = sorted(current)
                    db.commit()
                self.entity_count = len(snap.discovery)
                self.last_publish = utcnow()
                return True
            except Exception as exc:  # noqa: BLE001
                db.rollback()
                self.last_error = f"Veröffentlichen fehlgeschlagen: {exc}"
                log.exception("MQTT: Veröffentlichen fehlgeschlagen")
                return False
            finally:
                db.close()

    def _publish(self, topic: str, payload: str) -> None:
        info = self.client.publish(topic, payload, qos=1, retain=True)
        rc = getattr(info, "rc", 0)
        if rc not in (0, None):
            raise RuntimeError(f"publish {topic}: rc={rc}")
        if payload:
            self._sent[topic] = payload

    def status(self) -> dict[str, Any]:
        s = self.settings
        return {"enabled": True, "connected": self.connected, "broker": f"{s.mqtt_host}:{s.mqtt_port}",
                "tls": s.mqtt_tls, "prefix": self.prefix, "discovery_prefix": s.mqtt_discovery_prefix,
                "last_publish": self.last_publish, "last_error": self.last_error, "entities": self.entity_count}
