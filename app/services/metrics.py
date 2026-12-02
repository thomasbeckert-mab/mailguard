"""Prometheus-Metriken (Textformat 0.0.4), zusammengefasst und ohne Absender, Betreffs oder Adressen.

Zähler (``*_total``) zählen Ereignisse seit dem Start des Prozesses – Prometheus kommt mit dem Zurücksetzen
nach einem Neustart zurecht. Alles andere sind Messwerte, die bei jeder Abfrage aus der Datenbank kommen.
Labels haben nur wenige, feste Werte (Grund, Status, Anbieter); Postfächer erscheinen nur mit ihrer ID.
"""
from __future__ import annotations

import threading
import time
from collections import Counter
from datetime import timedelta, timezone
from typing import Iterable

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import VERSION, Settings
from app.db.base import utcnow
from app.db.models import Dnsbl, LogEntry, Mailbox, MovedMail, Rule, Subscription, Suggestion, User
from app.events import bus as ev

REASONS = {"rule": "rule", "sub": "subscription", "heuristic": "heuristic", "dnsbl": "dnsbl", "control": "control"}


def reason_of(rule_ref: str | None) -> str:
    """Treffer-Art aus der Regel-Referenz (z. B. ``heuristic:auth`` -> ``heuristic``) – nie frei wählbare Namen."""
    kind = (rule_ref or "").partition(":")[0].lower()
    return REASONS.get(kind, "other" if kind else "none")


class Counters:
    """Ereigniszähler aus dem Bus (Thread-sicher, Postfach-Läufe laufen parallel)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.moved: Counter[str] = Counter()
        self.rescued = 0
        self.deleted = 0
        self.mailbox_errors: Counter[str] = Counter()
        self.login_failures = 0
        self.suggestions = 0
        self.started = time.time()

    def handle(self, event: ev.Event) -> None:
        with self._lock:
            if event.name == ev.MAIL_MOVED:
                self.moved[reason_of(event.data.get("rule_ref"))] += 1
            elif event.name == ev.MAIL_RESCUED:
                self.rescued += 1
            elif event.name == ev.MAIL_DELETED:
                self.deleted += int(event.data.get("count") or 0)
            elif event.name == ev.MAILBOX_ERROR:
                self.mailbox_errors["error"] += 1
            elif event.name == ev.MAILBOX_REAUTH:
                self.mailbox_errors["reauth"] += 1
            elif event.name == ev.USER_LOGIN_FAILED:
                self.login_failures += 1
            elif event.name == ev.SUGGESTION_CREATED:
                self.suggestions += 1

    def install(self) -> None:
        for name in (ev.MAIL_MOVED, ev.MAIL_RESCUED, ev.MAIL_DELETED, ev.MAILBOX_ERROR, ev.MAILBOX_REAUTH,
                     ev.USER_LOGIN_FAILED, ev.SUGGESTION_CREATED):
            ev.bus.unsubscribe(name, self.handle)  # mehrfacher Start (Tests) zählt nicht doppelt
            ev.bus.subscribe(name, self.handle)

    def snapshot(self) -> dict:
        with self._lock:
            return {"moved": dict(self.moved), "rescued": self.rescued, "deleted": self.deleted,
                    "mailbox_errors": dict(self.mailbox_errors), "login_failures": self.login_failures,
                    "suggestions": self.suggestions, "started": self.started}


counters = Counters()


# ------------------------------------------------------------------ Ausgabe


def _esc(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class _Out:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def metric(self, name: str, kind: str, help_: str, samples: Iterable[tuple[dict, float]]) -> None:
        self.lines.append(f"# HELP {name} {help_}")
        self.lines.append(f"# TYPE {name} {kind}")
        for labels, value in samples:
            lab = ",".join(f'{k}="{_esc(v)}"' for k, v in labels.items())
            self.lines.append(f"{name}{{{lab}}} {_num(value)}" if lab else f"{name} {_num(value)}")

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def _num(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else repr(float(value))


def render(db: Session, settings: Settings, mqtt_connected: bool | None = None) -> str:
    out = _Out()
    now = utcnow()
    c = counters.snapshot()

    out.metric("mailguard_info", "gauge", "Version von mailguard", [({"version": VERSION}, 1)])
    out.metric("mailguard_start_time_seconds", "gauge", "Startzeit des Prozesses (Unix)", [({}, round(c["started"]))])

    # Zähler seit dem Start
    out.metric("mailguard_mails_moved_total", "counter", "In den Spam verschobene Mails nach Treffer-Art",
               [({"reason": r}, n) for r, n in sorted(c["moved"].items())] or [({"reason": "none"}, 0)])
    out.metric("mailguard_mails_rescued_total", "counter", "Vom Benutzer zurückgeholte Mails", [({}, c["rescued"])])
    out.metric("mailguard_mails_deleted_total", "counter", "Nach Ablauf der Frist gelöschte Mails", [({}, c["deleted"])])
    out.metric("mailguard_mailbox_errors_total", "counter", "Verbindungsfehler von Postfächern",
               [({"kind": k}, c["mailbox_errors"].get(k, 0)) for k in ("error", "reauth")])
    out.metric("mailguard_login_failures_total", "counter", "Fehlgeschlagene Anmeldungen an der Oberfläche",
               [({}, c["login_failures"])])
    out.metric("mailguard_suggestions_created_total", "counter", "Neue Vorschläge", [({}, c["suggestions"])])

    # Messwerte aus der Datenbank
    since = now - timedelta(hours=24)
    moved_24h = db.scalar(select(func.count(LogEntry.id)).where(
        LogEntry.action == "move_spam", LogEntry.dry_run.is_(False), LogEntry.created_at >= since)) or 0
    dry_24h = db.scalar(select(func.count(LogEntry.id)).where(
        LogEntry.action == "dry_run", LogEntry.created_at >= since, LogEntry.source != "System")) or 0
    out.metric("mailguard_spam_last_24h", "gauge", "In den letzten 24 Stunden erkannter Spam",
               [({"mode": "moved"}, moved_24h), ({"mode": "dry_run"}, dry_24h)])
    pending = db.scalar(select(func.count(MovedMail.id)).where(
        MovedMail.deleted_at.is_(None), MovedMail.rescued_at.is_(None))) or 0
    out.metric("mailguard_spam_pending", "gauge", "Verschobene Mails, die noch auf das Löschen warten", [({}, pending)])

    users = dict(db.execute(select(User.is_active, func.count(User.id)).group_by(User.is_active)).all())
    out.metric("mailguard_users", "gauge", "Benutzer", [({"active": "true"}, users.get(True, 0)),
                                                        ({"active": "false"}, users.get(False, 0))])

    boxes = list(db.scalars(select(Mailbox).order_by(Mailbox.id)))
    by_status: Counter[tuple[str, str]] = Counter((mb.provider, mb.status if mb.enabled else "disabled") for mb in boxes)
    out.metric("mailguard_mailboxes", "gauge", "Postfächer nach Anbieter und Status",
               [({"provider": p, "status": s}, n) for (p, s), n in sorted(by_status.items())])
    out.metric("mailguard_mailbox_up", "gauge", "1 = letzter Lauf ohne Fehler",
               [({"mailbox_id": mb.id, "provider": mb.provider}, 1 if mb.status == "ok" else 0)
                for mb in boxes if mb.enabled])
    out.metric("mailguard_mailbox_last_run_timestamp_seconds", "gauge", "Zeit des letzten Laufs (Unix)",
               [({"mailbox_id": mb.id}, round(mb.last_run_at.replace(tzinfo=timezone.utc).timestamp()))
                for mb in boxes if mb.enabled and mb.last_run_at])
    out.metric("mailguard_mailbox_dry_run", "gauge", "1 = Postfach im Dry-Run",
               [({"mailbox_id": mb.id}, 1 if (settings.dry_run or mb.dry_run) else 0) for mb in boxes if mb.enabled])

    rules = db.execute(select(Rule.kind, Rule.owner_id.is_(None), func.count(Rule.id))
                       .where(Rule.enabled.is_(True)).group_by(Rule.kind, Rule.owner_id.is_(None))).all()
    out.metric("mailguard_rules", "gauge", "Aktive Listeneinträge",
               [({"kind": k, "scope": "global" if g else "personal"}, n) for k, g, n in sorted(rules)])
    open_sugg = db.scalar(select(func.count(Suggestion.id)).where(Suggestion.status == "open")) or 0
    out.metric("mailguard_suggestions_open", "gauge", "Offene Vorschläge", [({}, open_sugg)])

    subs = db.execute(select(Subscription.status, func.count(Subscription.id), func.sum(Subscription.entry_count))
                      .where(Subscription.enabled.is_(True)).group_by(Subscription.status)).all()
    out.metric("mailguard_subscriptions", "gauge", "Aktive Abos nach Status", [({"status": s}, n) for s, n, _e in subs])
    out.metric("mailguard_subscription_entries", "gauge", "Einträge aller aktiven Abos",
               [({}, sum(int(e or 0) for _s, _n, e in subs))])

    dnsbls = list(db.scalars(select(Dnsbl).where(Dnsbl.owner_id.is_(None), Dnsbl.enabled.is_(True)).order_by(Dnsbl.id)))
    out.metric("mailguard_dnsbl_queries", "gauge", "Abfragen globaler DNSBLs (laufende Summe)",
               [({"dnsbl": d.name}, d.queries) for d in dnsbls])
    out.metric("mailguard_dnsbl_hits", "gauge", "Treffer globaler DNSBLs (laufende Summe)",
               [({"dnsbl": d.name}, d.hits) for d in dnsbls])
    out.metric("mailguard_dnsbl_errors", "gauge", "Fehler globaler DNSBLs (laufende Summe)",
               [({"dnsbl": d.name}, d.errors) for d in dnsbls])
    out.metric("mailguard_dnsbl_paused", "gauge", "1 = globale DNSBL pausiert",
               [({"dnsbl": d.name}, 1 if d.paused else 0) for d in dnsbls])
    out.metric("mailguard_dnsbl_response_seconds", "gauge", "Letzte Antwortzeit globaler DNSBLs",
               [({"dnsbl": d.name}, d.last_response_ms / 1000) for d in dnsbls if d.last_response_ms is not None])

    if mqtt_connected is not None:
        out.metric("mailguard_mqtt_connected", "gauge", "1 = mit dem MQTT-Broker verbunden",
                   [({}, 1 if mqtt_connected else 0)])
    return out.text()

