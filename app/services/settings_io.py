"""Export und Import aller eigenen Einstellungen als JSON – ohne Zugangsdaten.

Enthalten: persönliche Listeneinträge, eigene geteilte Listen (ohne Mitglieder), Abschaltungen globaler
Einträge/Heuristiken/DNSBLs, Postfach-Optionen (ohne Server-Zugang), eigene Abos (keine CardDAV-Zugänge)
und DNSBLs (ohne Schlüssel), Newsletter-Vorlieben und Profil-Optionen (ohne Apprise-URL).

Der Import ergänzt nur: vorhandene Einträge bleiben, Doppeltes wird übersprungen, Postfächer werden nie
angelegt – ihre Optionen werden auf gleichnamige eigene Postfächer (gleiche Adresse) übertragen.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import VERSION, Settings
from app.db.base import utcnow
from app.db.models import (
    LIST_BLACK,
    LIST_WHITE,
    Dnsbl,
    Mailbox,
    Newsletter,
    Rule,
    RuleList,
    RuleOverride,
    Subscription,
    User,
)
from app.events.bus import RULE_CHANGED, bus
from app.i18n import _
from app.services.errors import Forbidden, ValidationError
from app.services.mailboxes import MailboxService
from app.services.notify import ADMIN_EVENTS, USER_EVENTS
from app.services.rules import RuleService, not_shared
from app.services.shared_lists import SharedListService
from app.services.subscriptions import CARDDAV, SubscriptionService

FORMAT = "mailguard-settings"
MAX_BYTES = 10 * 1024 * 1024
MAILBOX_KEYS = ("spam_folder", "trash_folder", "sent_folder", "newsletter_folder", "checked_folders", "retention_days",
                "score_threshold", "dry_run", "use_idle", "enabled", "learn_sent", "control_folders",
                "control_prefix", "control_mode", "received_patterns", "authserv_ids")
RULE_KEYS = ("kind", "type", "value", "header_name", "match_mode", "comment", "source", "enabled", "weight")


def _iso(v: datetime | None) -> str | None:
    return v.isoformat(timespec="seconds") if v else None


def _rule(r: Rule) -> dict[str, Any]:
    d = {k: getattr(r, k) for k in RULE_KEYS}
    if r.expires_at:
        d["expires_at"] = _iso(r.expires_at)
    return d


def export(db: Session, user: User) -> dict[str, Any]:
    rules = db.scalars(select(Rule).where(Rule.owner_id == user.id, not_shared()).order_by(Rule.id))
    shared = db.scalars(select(RuleList).where(RuleList.owner_id == user.id, RuleList.shared.is_(True)))
    boxes = db.scalars(select(Mailbox).where(Mailbox.owner_id == user.id).order_by(Mailbox.id))
    subs = db.scalars(select(Subscription).where(Subscription.owner_id == user.id, Subscription.format != CARDDAV))
    dnsbls = db.scalars(select(Dnsbl).where(Dnsbl.owner_id == user.id))
    return {
        "format": FORMAT, "version": 1, "mailguard": VERSION, "exported_at": _iso(utcnow()), "user": user.username,
        "rules": [_rule(r) for r in rules],
        "shared_lists": [{"name": lst.name, "kind": lst.kind, "rules": [_rule(r) for r in lst.rules]} for lst in shared],
        "overrides": [{"target_type": o.target_type, "target_key": o.target_key}
                      for o in db.scalars(select(RuleOverride).where(RuleOverride.user_id == user.id))],
        "mailboxes": [{"email": b.email, "provider": b.provider, **{k: getattr(b, k) for k in MAILBOX_KEYS}}
                      for b in boxes],
        "subscriptions": [{"name": s.name, "url": s.url, "format": s.format, "kind": s.kind, "rule_type": s.rule_type,
                           "interval_hours": s.interval_hours, "enabled": s.enabled} for s in subs],
        "dnsbls": [{"name": d.name, "type": d.type, "zone": d.zone, "return_codes": d.return_codes,
                    "error_codes": d.error_codes, "weight": d.weight, "query_txt": d.query_txt,
                    "uri_check": d.uri_check, "enabled": d.enabled, "needs_key": bool(d.key_enc)} for d in dnsbls],
        "newsletters": [{"list_key": n.list_key, "keep_inbox": n.keep_inbox}
                        for n in db.scalars(select(Newsletter).where(Newsletter.owner_id == user.id,
                                                                     Newsletter.keep_inbox.is_(True)))],
        "profile": {"notify_events": user.notify_events, "digest_enabled": user.digest_enabled},
    }


def dumps(data: dict[str, Any]) -> bytes:
    return json.dumps(data, ensure_ascii=False, indent=2, default=str).encode()


# ------------------------------------------------------------------ Import


@dataclass
class ImportReport:
    counts: dict[str, int] = field(default_factory=dict)
    skipped: int = 0
    notes: list[str] = field(default_factory=list)

    def add(self, key: str, n: int = 1) -> None:
        self.counts[key] = self.counts.get(key, 0) + n

    @property
    def message(self) -> str:
        labels = {"rules": _("Listeneinträge"), "shared": _("geteilte Listen"), "overrides": _("Abschaltungen"),
                  "mailboxes": _("Postfächer angepasst"), "subscriptions": _("Abos"), "dnsbls": _("DNSBLs"),
                  "newsletters": _("Newsletter-Vorlieben"), "profile": _("Profil")}
        parts = [f"{n} {labels.get(k, k)}" for k, n in self.counts.items() if n]
        text = _("Übernommen: %(parts)s.", parts=", ".join(parts)) if parts else _("Nichts Neues übernommen.")
        if self.skipped:
            text += " " + _("%(n)s schon vorhanden oder ungültig übersprungen.", n=self.skipped)
        return " ".join([text, *self.notes])


def _expires(v: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(v) if v else None
    except (TypeError, ValueError):
        return None


def _add_rules(svc: RuleService, user: User, items: list, report: ImportReport, key: str, list_=None) -> None:
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            report.skipped += 1
            continue
        try:
            rule = svc.add_rule(user, str(item.get("kind") or LIST_BLACK), item.get("type") or None,
                                str(item.get("value") or ""), comment=item.get("comment"),
                                header_name=item.get("header_name"), match_mode=item.get("match_mode"),
                                source=item.get("source") if item.get("source") in
                                ("manual", "sent", "control", "suggestion", "import") else "import",
                                expires_at=_expires(item.get("expires_at")), publish=False, list_=list_)
            rule.enabled = item.get("enabled", True) is not False
            report.add(key)
        except (ValidationError, TypeError, ValueError):
            report.skipped += 1


def import_data(db: Session, settings: Settings, user: User, raw: bytes) -> ImportReport:
    if len(raw) > MAX_BYTES:
        raise ValidationError(_("Datei zu groß (max. 10 MB)."))
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValidationError(_("Keine gültige JSON-Datei.")) from None
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise ValidationError(_("Das ist kein mailguard-Einstellungsexport (Listen-Exporte bitte unter Listen importieren)."))
    report = ImportReport()
    rules = RuleService(db)
    _add_rules(rules, user, data.get("rules"), report, "rules")

    shared = SharedListService(db)
    for item in data.get("shared_lists") or []:
        if not isinstance(item, dict) or item.get("kind") not in (LIST_BLACK, LIST_WHITE):
            report.skipped += 1
            continue
        lst = db.scalar(select(RuleList).where(RuleList.owner_id == user.id, RuleList.shared.is_(True),
                                               RuleList.name == str(item.get("name") or "")[:200]))
        if lst is None:
            try:
                lst = shared.create(user, str(item.get("name") or ""), item["kind"])
                report.add("shared")
            except ValidationError:
                report.skipped += 1
                continue
        _add_rules(rules, user, item.get("rules"), report, "rules", list_=lst)

    for item in data.get("overrides") or []:
        if isinstance(item, dict) and item.get("target_type") and item.get("target_key"):
            try:
                rules.set_override(user, str(item["target_type"]), str(item["target_key"]), True)
                report.add("overrides")
            except ValidationError:
                report.skipped += 1

    mbs = MailboxService(db, settings)
    own = {b.email.lower(): b for b in mbs.list(user)}
    for item in data.get("mailboxes") or []:
        mb = own.get(str((item or {}).get("email", "")).lower()) if isinstance(item, dict) else None
        if mb is None:
            report.skipped += 1
            continue
        changes = {k: item[k] for k in MAILBOX_KEYS if k in item}
        base = {"provider": mb.provider, "email": mb.email, "host": mb.host, "port": mb.port, "security": mb.security,
                "username": mb.username, "auth_type": mb.auth_type}
        try:
            with db.begin_nested():
                mbs.update(user, mb.id, {**base, **changes})
            report.add("mailboxes")
        except ValidationError as exc:
            report.notes.append(f"{mb.email}: {exc.message}")

    subs = SubscriptionService(db, settings)
    have_urls = set(db.scalars(select(Subscription.url).where(Subscription.owner_id == user.id)))
    for item in data.get("subscriptions") or []:
        if not isinstance(item, dict) or item.get("url") in have_urls or item.get("format") == CARDDAV:
            report.skipped += 1
            continue
        try:
            with db.begin_nested():
                s = subs.create(user, name=str(item.get("name") or "Abo"), url=str(item.get("url") or ""),
                                fmt=str(item.get("format") or "txt"), kind=str(item.get("kind") or LIST_BLACK),
                                rule_type=str(item.get("rule_type") or "domain"),
                                interval_hours=int(item.get("interval_hours") or 24))
                s.enabled = item.get("enabled", True) is not False
            report.add("subscriptions")
        except (ValidationError, Forbidden, ValueError, TypeError):
            report.skipped += 1  # z. B. eigene Abos vom Admin nicht erlaubt

    from app.services.dnsbl import DnsblService

    dsvc = DnsblService(db, settings)
    have_zones = set(db.scalars(select(func.lower(Dnsbl.zone)).where(Dnsbl.owner_id == user.id)))
    for item in data.get("dnsbls") or []:
        if not isinstance(item, dict) or str(item.get("zone", "")).lower() in have_zones:
            report.skipped += 1
            continue
        try:
            with db.begin_nested():
                dsvc.create(user, name=str(item.get("name") or ""), type_=str(item.get("type") or ""),
                            zone=str(item.get("zone") or ""), return_codes=item.get("return_codes") or [],
                            error_codes=item.get("error_codes") or [], weight=item.get("weight"),
                            query_txt=bool(item.get("query_txt")), uri_check=bool(item.get("uri_check")),
                            enabled=bool(item.get("enabled")) and not item.get("needs_key"))
            report.add("dnsbls")
            if item.get("needs_key"):
                report.notes.append(_("DNSBL „%(v)s“ braucht einen Schlüssel – bitte eintragen und einschalten.", v=item.get('name')))
        except (ValidationError, Forbidden, ValueError, TypeError):
            report.skipped += 1

    for item in data.get("newsletters") or []:
        if isinstance(item, dict) and item.get("keep_inbox") and item.get("list_key"):
            n = db.scalar(select(Newsletter).where(Newsletter.owner_id == user.id,
                                                   Newsletter.list_key == str(item["list_key"])))
            if n is not None and not n.keep_inbox:
                n.keep_inbox = True
                report.add("newsletters")

    profile = data.get("profile") or {}
    if isinstance(profile, dict):
        allowed = set(USER_EVENTS) | (set(ADMIN_EVENTS) if user.is_admin else set())
        events = profile.get("notify_events")
        if isinstance(events, list):
            user.notify_events = [e for e in events if e in allowed]
            report.add("profile")
        if isinstance(profile.get("digest_enabled"), bool):
            user.digest_enabled = profile["digest_enabled"]

    db.flush()
    bus.publish(RULE_CHANGED, owner_id=None, imported_settings=user.id)
    return report
