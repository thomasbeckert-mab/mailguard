"""Baut aus der Datenbank das RuleSet eines Benutzers und den Kontext eines Postfachs.

RuleSets werden je Benutzer gecacht und bei `rule_changed` / `list_updated` verworfen.
Abonnierte Listen (oft 100.000+ Einträge) werden je Abo nur einmal indiziert und von allen
Benutzern gemeinsam genutzt.
"""
from __future__ import annotations

import threading
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import (
    Brand,
    Dnsbl,
    HeuristicConfig,
    ListShare,
    Mailbox,
    Rule,
    RuleList,
    RuleOverride,
    Subscription,
    SubscriptionEntry,
    User,
)
from app.dnsbl.checker import DnsblList
from app.events import bus as events
from app.providers.base import generic_patterns_for, get_profile
from app.rules.base import HEURISTICS, EvalContext, RuleEntry
from app.rules.brands import BrandDef
from app.rules.engine import (
    L_GLOBAL_BLACK,
    L_GLOBAL_WHITE,
    L_PERSONAL_BLACK,
    L_PERSONAL_WHITE,
    EntryGroup,
    RuleSet,
)

PERSONAL_LABELS = {
    "manual": "Persönlich",
    "sent": "Gesendet",
    "control": "Steuerordner",
    "suggestion": "Vorschlag",
    "import": "Import",
}
GLOBAL_LABEL = "Global (Admin)"


def _overrides(db: Session, user: User) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for o in db.scalars(select(RuleOverride).where(RuleOverride.user_id == user.id)):
        out.setdefault(o.target_type, set()).add(o.target_key)
    return out


def rule_to_entry(rule: Rule, label: str) -> RuleEntry:
    return RuleEntry(
        ref=f"rule:{rule.id}",
        kind=rule.kind,
        type=rule.type,
        value=rule.value,
        source=rule.source if rule.owner_id is not None else "global",
        label=label,
        rule_id=rule.id,
        header_name=rule.header_name,
        match_mode=rule.match_mode,
        mailbox_ids=tuple(rule.mailbox_ids) if rule.mailbox_ids else None,
        weight=rule.weight,
    )


def resolve_zone(zone: str, key_enc: str | None) -> str | None:
    """Setzt den Zugangsschlüssel in die Zone ein ({key}); ohne eigenen Schlüssel gilt
    SPAMHAUS_DQS_KEY. Fehlt ein nötiger Schlüssel, ist die Liste nicht nutzbar (None)."""
    if "{key}" not in zone:
        return zone
    key = None
    if key_enc:
        from app.auth.crypto import SecretBoxError, get_secret_box

        try:
            key = get_secret_box().decrypt(key_enc)
        except SecretBoxError:
            key = None
    if not key:
        from app.config import get_settings

        key = get_settings().spamhaus_dqs_key
    if not key:
        return None
    return zone.replace("{key}", key.strip())


def dnsbl_to_list(d: Dnsbl) -> DnsblList | None:
    zone = resolve_zone(d.zone, d.key_enc)
    if zone is None:
        return None
    return DnsblList(
        id=d.id,
        name=d.name,
        type=d.type,
        zone=zone,
        return_codes=list(d.return_codes or []),
        error_codes=list(d.error_codes or []),
        query_txt=d.query_txt,
        uri_check=d.uri_check,
        weight=d.weight,
        owner_id=d.owner_id,
    )


class SubscriptionIndexCache:
    """Ein Index je Abo, geteilt zwischen allen Benutzern."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict[int, tuple[Any, EntryGroup]] = {}

    def get(self, db: Session, sub: Subscription) -> EntryGroup:
        version = (sub.entry_count, sub.last_success_at, sub.name, sub.rule_type, sub.kind)
        with self._lock:
            cached = self._data.get(sub.id)
            if cached and cached[0] == version:
                return cached[1]
        label = f"Abo: {sub.name}"
        group = EntryGroup(title=label)
        values = db.scalars(select(SubscriptionEntry.value).where(SubscriptionEntry.subscription_id == sub.id))
        for value in values:
            group.add(RuleEntry(ref=f"sub:{sub.id}", kind=sub.kind, type=sub.rule_type, value=value,
                                source="subscription", label=label))
        group.finalize()
        with self._lock:
            self._data[sub.id] = (version, group)
        return group

    def drop(self, sub_id: int | None = None) -> None:
        with self._lock:
            if sub_id is None:
                self._data.clear()
            else:
                self._data.pop(sub_id, None)


subscription_cache = SubscriptionIndexCache()


def build_ruleset(db: Session, user: User) -> RuleSet:
    now = utcnow()
    ov = _overrides(db, user)
    rs = RuleSet(owner_id=user.id)

    personal = {"white": EntryGroup(), "black": EntryGroup()}
    global_ = {"white": EntryGroup(), "black": EntryGroup()}
    # Geteilte Listen: eigene und mit mir geteilte (Einträge gelten wie persönliche)
    member_of = select(ListShare.list_id).where(ListShare.user_id == user.id)
    shared_names = dict(db.execute(select(RuleList.id, RuleList.name).where(
        RuleList.shared.is_(True), or_(RuleList.owner_id == user.id, RuleList.id.in_(member_of)))).all())
    q = select(Rule).where(
        or_(Rule.owner_id == user.id, Rule.owner_id.is_(None), Rule.list_id.in_(list(shared_names) or [-1])),
        Rule.enabled.is_(True),
        or_(Rule.expires_at.is_(None), Rule.expires_at > now),
    )
    for rule in db.scalars(q):
        if rule.list_id in shared_names:
            if rule.expires_at is not None and (rs.valid_until is None or rule.expires_at < rs.valid_until):
                rs.valid_until = rule.expires_at
            personal[rule.kind].add(rule_to_entry(rule, f"Geteilt: {shared_names[rule.list_id]}"))
            continue
        if rule.expires_at is not None and (rs.valid_until is None or rule.expires_at < rs.valid_until):
            rs.valid_until = rule.expires_at
        if rule.owner_id is None:
            if str(rule.id) in ov.get("rule", set()):
                continue
            global_[rule.kind].add(rule_to_entry(rule, GLOBAL_LABEL))
        else:
            personal[rule.kind].add(rule_to_entry(rule, PERSONAL_LABELS.get(rule.source, "Persönlich")))

    rs.add_group(L_PERSONAL_WHITE, personal["white"])
    rs.add_group(L_GLOBAL_WHITE, global_["white"])
    rs.add_group(L_PERSONAL_BLACK, personal["black"])
    rs.add_group(L_GLOBAL_BLACK, global_["black"])

    subs = db.scalars(
        select(Subscription).where(
            or_(Subscription.owner_id == user.id, Subscription.owner_id.is_(None)),
            Subscription.enabled.is_(True),
            Subscription.entry_count > 0,
        )
    )
    for sub in subs:
        if str(sub.id) in ov.get("subscription", set()):
            continue
        group = subscription_cache.get(db, sub)
        if sub.kind == "white":
            rs.groups[L_PERSONAL_WHITE if sub.owner_id else L_GLOBAL_WHITE].append(group)
        else:
            rs.groups[L_GLOBAL_BLACK].append(group)

    configs = {c.key: c for c in db.scalars(select(HeuristicConfig))}
    for key, cls in HEURISTICS.items():
        cfg = configs.get(key)
        enabled = cfg.enabled if cfg else cls.default_enabled
        if not enabled or key in ov.get("heuristic", set()):
            continue
        rs.heuristics.append(cls(weight=cfg.weight if cfg else None, options=(cfg.options if cfg else None)))

    for d in db.scalars(
        select(Dnsbl).where(
            or_(Dnsbl.owner_id == user.id, Dnsbl.owner_id.is_(None)),
            Dnsbl.enabled.is_(True),
            Dnsbl.paused.is_(False),
        ).order_by(Dnsbl.id)
    ):
        if d.owner_id is None and str(d.id) in ov.get("dnsbl", set()):
            continue
        lst = dnsbl_to_list(d)
        if lst is not None:
            rs.dnsbls.append(lst)

    rs.brands = [
        BrandDef.make(b.name, b.domains)
        for b in db.scalars(
            select(Brand).where(or_(Brand.owner_id == user.id, Brand.owner_id.is_(None)), Brand.enabled.is_(True))
        )
    ]
    rs.disabled_refs = frozenset(f"sub_entry:{k.lower()}" for k in ov.get("sub_entry", set()))
    return rs


class RuleSetCache:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict[int, RuleSet] = {}

    def get(self, db: Session, user: User) -> RuleSet:
        with self._lock:
            rs = self._data.get(user.id)
        if rs is not None and rs.valid_until is not None and utcnow() >= rs.valid_until:
            rs = None  # ein befristeter Eintrag ist abgelaufen – ohne ihn neu bauen
        if rs is None:
            rs = build_ruleset(db, user)
            with self._lock:
                self._data[user.id] = rs
        return rs

    def invalidate(self, owner_id: int | None = None) -> None:
        with self._lock:
            if owner_id is None:
                self._data.clear()
            else:
                self._data.pop(owner_id, None)


ruleset_cache = RuleSetCache()


def _on_change(event: events.Event) -> None:
    if event.name == events.LIST_UPDATED and event.data.get("subscription_id"):
        subscription_cache.drop(event.data["subscription_id"])
    ruleset_cache.invalidate(event.owner_id)


def install_cache_hooks() -> None:
    events.bus.subscribe(events.RULE_CHANGED, _on_change)
    events.bus.subscribe(events.LIST_UPDATED, _on_change)


def provider_patterns(mailbox: Mailbox) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(authserv-Muster, Received-Muster) eines Postfachs – eigene Einstellungen vor Anbieterprofil."""
    profile = get_profile(mailbox.provider)
    authserv = tuple(mailbox.authserv_ids or ()) or profile.authserv_patterns
    received = tuple(mailbox.received_patterns or ()) or profile.received_patterns
    if mailbox.provider == "generic" and (not authserv or not received):
        g_auth, g_recv = generic_patterns_for(mailbox.email, mailbox.host)
        authserv = authserv or g_auth
        received = received or g_recv
    return authserv, received


def context_for(mailbox: Mailbox | None, ruleset: RuleSet, **extra: Any) -> EvalContext:
    """Bewertungskontext eines Postfachs (Anbieter-Muster, Marken, Optionen)."""
    if mailbox is None:
        return EvalContext(owner_id=ruleset.owner_id, brands=ruleset.brands, now=utcnow(), **extra)
    profile = get_profile(mailbox.provider)
    authserv, _ = provider_patterns(mailbox)
    return EvalContext(
        owner_id=mailbox.owner_id,
        mailbox_id=mailbox.id,
        provider=profile,
        authserv_patterns=authserv,
        allow_missing_authserv=profile.allow_missing_authserv,
        brands=ruleset.brands,
        now=utcnow(),
        **extra,
    )
