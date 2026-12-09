"""Abonnements externer Listen per URL.

- Einträge liegen getrennt von manuellen Regeln (subscription_entries), schreibgeschützt,
  und werden bei jeder erfolgreichen Aktualisierung vollständig ersetzt.
- Schrumpfschutz: leere Liste oder mehr als 50 % Schwund -> verwerfen, alte Version bleibt aktiv.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import timedelta

import httpx
from sqlalchemy import delete, insert, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.base import utcnow
from app.db.models import LIST_BLACK, LIST_WHITE, Subscription, SubscriptionEntry, User
from app.db.scoping import get_editable, visible
from app.events.bus import LIST_UPDATED, SUBSCRIPTION_ERROR, bus
from app.auth.crypto import get_secret_box
from app.i18n import _
from app.lists import carddav
from app.lists.fetch import FetchError, check_url, fetch_list
from app.lists.parsers import FORMATS, ParseError, parse
from app.lists.templates import TEMPLATES
from app.lists.validation import normalize_subscription_value
from app.services.errors import Forbidden, NotFound, ValidationError

log = logging.getLogger(__name__)

SHRINK_LIMIT = 0.5  # mehr als 50 % kleiner -> verwerfen
MIN_INTERVAL_HOURS = 1


@dataclass
class RefreshOutcome:
    status: str  # ok | not_modified | rejected | error
    message: str
    entries: int = 0


def _validate(name: str, url: str, fmt: str, kind: str, rule_type: str, interval_hours: int) -> None:
    if not name.strip():
        raise ValidationError(_("Bitte einen Namen angeben."), "name")
    try:
        check_url(url)
    except FetchError as exc:
        raise ValidationError(str(exc), "url") from None
    if fmt not in FORMATS and fmt != CARDDAV:
        raise ValidationError(_("Unbekanntes Format."), "format")
    if kind not in (LIST_WHITE, LIST_BLACK):
        raise ValidationError(_("Bitte Whitelist oder Blacklist wählen."), "kind")
    if rule_type not in ("address", "domain"):
        raise ValidationError(_("Abos enthalten Adressen oder Domains."), "rule_type")
    if interval_hours < MIN_INTERVAL_HOURS:
        raise ValidationError(_("Das Intervall muss mindestens 1 Stunde betragen."), "interval_hours")


CARDDAV = "carddav"


class SubscriptionService:
    def __init__(self, db: Session, settings: Settings, http: httpx.AsyncClient | None = None):
        self.db = db
        self.settings = settings
        self.http = http

    # ------------------------------------------------------------------ Verwalten

    def list_visible(self, actor: User) -> list[Subscription]:
        return list(self.db.scalars(visible(Subscription, actor).order_by(Subscription.owner_id.is_not(None), Subscription.name)))

    def get(self, actor: User, sub_id: int) -> Subscription:
        from app.db.scoping import get_visible

        return get_visible(self.db, Subscription, sub_id, actor)

    def _check_create(self, actor: User, global_: bool) -> None:
        if global_ and not actor.is_admin:
            raise Forbidden()
        if not global_ and not (self.settings.allow_user_subscriptions or actor.is_admin):
            raise Forbidden()

    def create(
        self,
        actor: User,
        *,
        name: str,
        url: str,
        fmt: str = "txt",
        kind: str = LIST_BLACK,
        rule_type: str = "domain",
        interval_hours: int = 24,
        global_: bool = False,
        template_key: str | None = None,
    ) -> Subscription:
        self._check_create(actor, global_)
        _validate(name, url, fmt, kind, rule_type, interval_hours)
        sub = Subscription(
            owner_id=None if global_ else actor.id,
            name=name.strip()[:200],
            url=url.strip(),
            format=fmt,
            kind=kind,
            rule_type=rule_type,
            interval_hours=interval_hours,
            template_key=template_key,
            status="pending",
        )
        self.db.add(sub)
        self.db.flush()
        return sub

    def create_carddav(self, actor: User, *, name: str, url: str, username: str, password: str,
                       interval_hours: int = 12) -> Subscription:
        """Kontakte eines CardDAV-Adressbuchs als persönliche Whitelist (Adressen)."""
        self._check_create(actor, False)
        if not (username or "").strip() or not password:
            raise ValidationError(_("Bitte Benutzername und (App-)Passwort angeben."), "username")
        sub = self.create(actor, name=name or "Kontakte", url=url, fmt=CARDDAV, kind=LIST_WHITE,
                          rule_type="address", interval_hours=interval_hours)
        sub.auth_enc = get_secret_box().encrypt_json({"username": username.strip(), "password": password})
        return sub

    def create_from_template(self, actor: User, key: str, global_: bool = False) -> Subscription:
        t = TEMPLATES.get(key)
        if t is None:
            raise NotFound()
        return self.create(actor, name=t.name, url=t.url, fmt=t.format, kind=t.kind, rule_type=t.rule_type,
                           interval_hours=t.interval_hours, global_=global_, template_key=t.key)

    def update(self, actor: User, sub_id: int, **fields) -> Subscription:
        sub = get_editable(self.db, Subscription, sub_id, actor)
        data = {
            "name": fields.get("name", sub.name),
            "url": fields.get("url", sub.url),
            "fmt": fields.get("fmt", sub.format),
            "kind": fields.get("kind", sub.kind),
            "rule_type": fields.get("rule_type", sub.rule_type),
            "interval_hours": int(fields.get("interval_hours", sub.interval_hours)),
        }
        _validate(**data)
        reset = data["url"] != sub.url or data["fmt"] != sub.format or data["rule_type"] != sub.rule_type
        sub.name, sub.url, sub.format = data["name"].strip(), data["url"].strip(), data["fmt"]
        sub.kind, sub.rule_type, sub.interval_hours = data["kind"], data["rule_type"], data["interval_hours"]
        if "enabled" in fields:
            sub.enabled = bool(fields["enabled"])
        if reset:  # neue Quelle: Zwischenstände verwerfen, Schrumpfschutz neu beginnen
            sub.etag = sub.last_modified = None
            self._replace_entries(sub, [])
            sub.status, sub.status_reason = "pending", None
        bus.publish(LIST_UPDATED, owner_id=sub.owner_id, subscription_id=sub.id)
        return sub

    def delete(self, actor: User, sub_id: int) -> None:
        sub = get_editable(self.db, Subscription, sub_id, actor)
        owner_id, sid = sub.owner_id, sub.id
        self.db.delete(sub)
        self.db.flush()
        bus.publish(LIST_UPDATED, owner_id=owner_id, subscription_id=sid)

    # ------------------------------------------------------------------ Aktualisieren

    def due(self) -> list[Subscription]:
        now = utcnow()
        subs = self.db.scalars(select(Subscription).where(Subscription.enabled.is_(True)))
        return [s for s in subs if s.last_fetch_at is None or s.last_fetch_at + timedelta(hours=s.interval_hours) <= now]

    async def refresh_by_actor(self, actor: User, sub_id: int) -> RefreshOutcome:
        sub = get_editable(self.db, Subscription, sub_id, actor)  # globale nur durch Admins
        return await self.refresh(sub)

    async def refresh(self, sub: Subscription) -> RefreshOutcome:
        sub.last_fetch_at = utcnow()
        if sub.format == CARDDAV:
            return await self._refresh_carddav(sub)
        try:
            fetched = await fetch_list(sub.url, sub.etag, sub.last_modified, client=self.http)
        except FetchError as exc:
            return self._fail(sub, str(exc))
        if fetched.not_modified:
            if sub.status in ("pending", "error") and sub.entry_count > 0:
                sub.status, sub.status_reason = "ok", None
            return RefreshOutcome("not_modified", "Unverändert seit dem letzten Abruf.", sub.entry_count)
        try:
            parsed = parse(fetched.content, sub.format)
        except ParseError as exc:
            return self._fail(sub, f"Liste nicht lesbar: {exc}")

        sub_etag, sub_lm = fetched.etag, fetched.last_modified
        out = self._apply(sub, [e.value for e in parsed.entries], parsed.skipped)
        if out.status == "ok":
            sub.etag, sub.last_modified = sub_etag, sub_lm
        return out

    def _apply(self, sub: Subscription, raw_values: list[str], invalid: int, where: str = "") -> RefreshOutcome:
        values: list[str] = []
        seen: set[str] = set()
        for raw in raw_values:
            v = normalize_subscription_value(sub.rule_type, raw)
            if v is None:
                invalid += 1
                continue
            if v not in seen:
                seen.add(v)
                values.append(v)

        old = sub.entry_count
        if not values:
            return self._reject(sub, "Neue Version ist leer, alte bleibt aktiv." if old else "Liste enthält keine gültigen Einträge.")
        if old and len(values) < old * (1 - SHRINK_LIMIT):
            pct = round(100 * (1 - len(values) / old))
            return self._reject(sub, f"Neue Version {pct} % kleiner, alte bleibt aktiv.")

        self._replace_entries(sub, values)
        sub.last_success_at = utcnow()
        sub.status = "ok"
        sub.status_reason = f"{invalid} ungültige Zeilen übersprungen" if invalid else None
        bus.publish(LIST_UPDATED, owner_id=sub.owner_id, subscription_id=sub.id)
        log.info("Abo %s aktualisiert: %d Einträge", sub.id, len(values))
        return RefreshOutcome("ok", f"{len(values)} Einträge geladen{where}.", len(values))

    async def _refresh_carddav(self, sub: Subscription) -> RefreshOutcome:
        creds = get_secret_box().decrypt_json(sub.auth_enc) if sub.auth_enc else {}
        try:
            res = await carddav.fetch_contacts(sub.url, creds.get("username", ""), creds.get("password", ""),
                                               client=self.http)
        except FetchError as exc:
            return self._fail(sub, str(exc))
        return self._apply(sub, res.emails, 0, (" aus 1 Adressbuch" if res.books == 1 else f" aus {res.books} Adressbüchern"))

    async def refresh_due(self) -> dict[int, RefreshOutcome]:
        out = {}
        for sub in self.due():
            out[sub.id] = await self.refresh(sub)
            self.db.commit()
        return out

    # ------------------------------------------------------------------ intern

    def _replace_entries(self, sub: Subscription, values: list[str]) -> None:
        self.db.execute(delete(SubscriptionEntry).where(SubscriptionEntry.subscription_id == sub.id))
        for start in range(0, len(values), 10000):
            self.db.execute(
                insert(SubscriptionEntry),
                [{"subscription_id": sub.id, "value": v} for v in values[start : start + 10000]],
            )
        sub.entry_count = len(values)

    def _reject(self, sub: Subscription, reason: str) -> RefreshOutcome:
        # Die alte Version bleibt aktiv; der ETag wird NICHT übernommen, damit beim nächsten
        # Mal erneut geprüft wird.
        sub.status, sub.status_reason = "rejected", reason
        log.warning("Abo %s verworfen: %s", sub.id, reason)
        bus.publish(SUBSCRIPTION_ERROR, owner_id=sub.owner_id, subscription_id=sub.id, reason=reason, name=sub.name)
        return RefreshOutcome("rejected", reason, sub.entry_count)

    def _fail(self, sub: Subscription, reason: str) -> RefreshOutcome:
        sub.status, sub.status_reason = "error", reason
        log.warning("Abo %s: %s", sub.id, reason)
        bus.publish(SUBSCRIPTION_ERROR, owner_id=sub.owner_id, subscription_id=sub.id, reason=reason, name=sub.name)
        return RefreshOutcome("error", reason, sub.entry_count)
