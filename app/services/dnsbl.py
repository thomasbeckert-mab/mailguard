"""DNSBL-Listen verwalten, testen, Zähler pflegen und bei Fehlern automatisch pausieren."""
from __future__ import annotations

import logging
from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.auth.crypto import get_secret_box
from app.config import Settings, get_settings
from app.db.models import Dnsbl, User
from app.db.scoping import get_editable, get_visible, visible
from app.dnsbl.checker import DnsblChecker, ListStats, domain_query_name, ip_query_name
from app.dnsbl.codes import CodeSpecError, classify, validate_spec
from app.dnsbl.resolver import DnsResolver, DnsResolverBase
from app.dnsbl.templates import TEMPLATES
from app.events.bus import DNSBL_PAUSED, RULE_CHANGED, bus
from app.i18n import N_, _
from app.rules.loader import dnsbl_to_list, resolve_zone
from app.services.errors import Forbidden, NotFound, ValidationError

log = logging.getLogger(__name__)

PAUSE_AFTER_ERRORS = 5
TYPES = ("ip", "rhsbl", "uribl", "dnswl")
TYPE_LABELS = {"ip": "IP", "rhsbl": "RHSBL", "uribl": "URIBL", "dnswl": N_("Whitelist")}

_resolver: DnsResolver | None = None


def get_resolver(settings: Settings | None = None) -> DnsResolver:
    global _resolver
    if _resolver is None:
        _resolver = DnsResolver((settings or get_settings()).dnsbl_resolver)
    return _resolver


def reset_resolver() -> None:
    global _resolver
    _resolver = None


@dataclass
class TestResult:
    ok: bool
    message: str
    query: str | None = None
    codes: list[str] | None = None


def _code_weight(value) -> float | None:
    """Optionales Punkte-Gewicht eines Rückgabecodes (leer = Gewicht der Liste)."""
    if value is None or value == "":
        return None
    try:
        w = float(str(value).replace(",", "."))
    except ValueError:
        raise ValidationError(_("Punkte bitte als Zahl angeben, z. B. 2 oder 2,5."), "return_codes") from None
    if not 0 <= w <= 100:
        raise ValidationError(_("Punkte müssen zwischen 0 und 100 liegen."), "return_codes")
    return w


def _check_codes(return_codes: list[dict], error_codes: list[str]) -> tuple[list[dict], list[str]]:
    try:
        rc = []
        for r in return_codes:
            if not str(r.get("match", "")).strip():
                continue
            code = {"match": validate_spec(r["match"]), "meaning": (r.get("meaning") or "").strip()[:100]}
            w = _code_weight(r.get("weight"))
            if w is not None:
                code["weight"] = w
            rc.append(code)
        ec = [validate_spec(e) for e in error_codes if e.strip()]
    except (CodeSpecError, KeyError) as exc:
        raise ValidationError(str(exc), "return_codes") from None
    if not rc:
        raise ValidationError(_("Mindestens ein Rückgabecode muss als Treffer gelten."), "return_codes")
    return rc, ec


class DnsblService:
    def __init__(self, db: Session, settings: Settings, resolver: DnsResolverBase | None = None):
        self.db = db
        self.settings = settings
        self._resolver = resolver

    @property
    def resolver(self) -> DnsResolverBase:
        return self._resolver or get_resolver(self.settings)

    # ------------------------------------------------------------------ Verwalten

    def list_visible(self, actor: User) -> list[Dnsbl]:
        return list(self.db.scalars(visible(Dnsbl, actor).order_by(Dnsbl.owner_id.is_not(None), Dnsbl.id)))

    def get(self, actor: User, dnsbl_id: int) -> Dnsbl:
        return get_visible(self.db, Dnsbl, dnsbl_id, actor)

    def _check_create(self, actor: User, global_: bool) -> None:
        if global_ and not actor.is_admin:
            raise Forbidden()
        if not global_ and not (self.settings.allow_user_subscriptions or actor.is_admin):
            raise Forbidden()

    def create(self, actor: User, *, name: str, type_: str, zone: str, return_codes: list[dict],
               error_codes: list[str] | None = None, key: str | None = None, weight: float | None = None,
               query_txt: bool = False, uri_check: bool = False, global_: bool = False, enabled: bool = False,
               test_entry: str | None = None, terms_url: str | None = None, description: str | None = None,
               template_key: str | None = None, blocks_public_resolvers: bool = False) -> Dnsbl:
        self._check_create(actor, global_)
        if not name.strip():
            raise ValidationError(_("Bitte einen Namen angeben."), "name")
        if type_ not in TYPES:
            raise ValidationError(_("Unbekannter Listentyp."), "type")
        zone = zone.strip().strip(".").lower()
        if not zone or " " in zone or "." not in zone:
            raise ValidationError(_("Bitte eine gültige Zone angeben, z. B. zen.spamhaus.org."), "zone")
        rc, ec = _check_codes(return_codes, error_codes or [])
        d = Dnsbl(
            owner_id=None if global_ else actor.id, name=name.strip()[:200], type=type_, zone=zone,
            key_enc=get_secret_box().encrypt(key.strip()) if key and key.strip() else None,
            return_codes=rc, error_codes=ec, weight=weight, query_txt=query_txt,
            uri_check=uri_check and type_ == "rhsbl", enabled=enabled, test_entry=test_entry,
            terms_url=terms_url, description=description, template_key=template_key,
            blocks_public_resolvers=blocks_public_resolvers,
        )
        self.db.add(d)
        self.db.flush()
        bus.publish(RULE_CHANGED, owner_id=d.owner_id, dnsbl_id=d.id)
        return d

    def create_from_template(self, actor: User, key: str, global_: bool = False) -> Dnsbl:
        t = TEMPLATES.get(key)
        if t is None:
            raise NotFound()
        zone = t.zone
        if t.dqs_zone and self.settings.spamhaus_dqs_key:
            zone = t.dqs_zone
        return self.create(
            actor, name=t.name, type_=t.type, zone=zone, return_codes=list(t.return_codes),
            error_codes=list(t.error_codes), query_txt=t.query_txt, uri_check=t.uri_check, global_=global_,
            test_entry=t.test_entry, terms_url=t.terms_url, description=t.description, template_key=t.key,
            blocks_public_resolvers=t.blocks_public_resolvers, weight=None if t.type == "dnswl" else t.weight,
        )

    def set_enabled(self, actor: User, dnsbl_id: int, enabled: bool) -> Dnsbl:
        d = get_editable(self.db, Dnsbl, dnsbl_id, actor)
        if enabled and resolve_zone(d.zone, d.key_enc) is None:
            raise ValidationError(_("Für diese Liste fehlt der Zugangsschlüssel (z. B. SPAMHAUS_DQS_KEY)."))
        d.enabled = bool(enabled)
        if enabled:  # Einschalten hebt eine automatische Pause auf
            d.paused, d.paused_reason, d.consecutive_errors = False, None, 0
        bus.publish(RULE_CHANGED, owner_id=d.owner_id, dnsbl_id=d.id)
        return d

    def update(self, actor: User, dnsbl_id: int, **fields) -> Dnsbl:
        d = get_editable(self.db, Dnsbl, dnsbl_id, actor)
        if "name" in fields:
            if not str(fields["name"]).strip():
                raise ValidationError(_("Bitte einen Namen angeben."), "name")
            d.name = str(fields["name"]).strip()[:200]
        if "return_codes" in fields or "error_codes" in fields:
            d.return_codes, d.error_codes = _check_codes(
                fields.get("return_codes", d.return_codes), fields.get("error_codes", d.error_codes)
            )
        if "key" in fields:
            k = (fields["key"] or "").strip()
            d.key_enc = get_secret_box().encrypt(k) if k else None
        if "weight" in fields:
            d.weight = None if d.type == "dnswl" else _code_weight(fields["weight"])
        for attr in ("query_txt", "uri_check"):
            if attr in fields:
                setattr(d, attr, fields[attr])
        bus.publish(RULE_CHANGED, owner_id=d.owner_id, dnsbl_id=d.id)
        return d

    def delete(self, actor: User, dnsbl_id: int) -> None:
        d = get_editable(self.db, Dnsbl, dnsbl_id, actor)
        owner_id = d.owner_id
        self.db.delete(d)
        self.db.flush()
        bus.publish(RULE_CHANGED, owner_id=owner_id)

    # ------------------------------------------------------------------ Testen

    async def test_entry(self, actor: User, dnsbl_id: int) -> TestResult:
        """Fragt den offiziellen Testeintrag ab. Erfolg = Liste antwortet ohne Fehlercode."""
        d = get_visible(self.db, Dnsbl, dnsbl_id, actor)
        lst = dnsbl_to_list(d)
        if lst is None:
            return TestResult(False, _("Zugangsschlüssel fehlt."))
        if not d.test_entry:
            return TestResult(False, _("Für diese Liste ist kein Testeintrag bekannt."))
        is_ip = d.type in ("ip", "dnswl")
        name = ip_query_name(d.test_entry, lst.zone) if is_ip else domain_query_name(d.test_entry, lst.zone)
        ans = await self.resolver.query(name, "A")
        shown = name.replace(lst.zone, d.zone) if lst.zone != d.zone else name  # Schlüssel nicht anzeigen
        if ans.timeout:
            return TestResult(False, _("Zeitüberschreitung – Resolver oder Liste nicht erreichbar."), shown)
        if ans.error:
            return TestResult(False, _("DNS-Fehler: %(error)s", error=ans.error), shown)
        if ans.nxdomain or not ans.values:
            if d.blocks_public_resolvers and not self.settings.dnsbl_resolver:
                return TestResult(False, _("Keine Antwort auf den Testeintrag. Diese Liste beantwortet Anfragen über "
                                         "öffentliche Resolver (z. B. 8.8.8.8) nicht – eigenen Resolver "
                                         "(DNSBL_RESOLVER) verwenden."), shown)
            return TestResult(False, _("Testeintrag nicht gelistet – Zone falsch oder Liste abgeschaltet?"), shown)
        c = classify(ans.values, lst.return_codes, lst.error_codes)
        codes = ", ".join(c.all_codes)
        if c.error:
            text = _("Liste meldet %(error)s.", error=c.error)
            if d.blocks_public_resolvers or not self.settings.dnsbl_resolver:
                text += " " + _("Der Resolver wird vermutlich als öffentlich blockiert – eigenen Resolver "
                                "(DNSBL_RESOLVER) verwenden.")
            return TestResult(False, text, shown, c.all_codes)
        if c.listed:
            return TestResult(True, _("Liste antwortet korrekt: %(codes)s (%(meaning)s).", codes=codes,
                                      meaning=c.meaning or _("Treffer")), shown, c.all_codes)
        return TestResult(True, _("Liste antwortet: %(codes)s (gilt laut Rückgabecodes nicht als Treffer).", codes=codes),
                          shown, c.all_codes)

    def resolver_status(self) -> dict:
        r = self.resolver
        custom = bool(self.settings.dnsbl_resolver)
        return {
            "custom": custom,
            "nameservers": getattr(r, "nameservers", []),
            "warning": None if custom else (
                _("Kein eigener Resolver gesetzt (DNSBL_RESOLVER). Spamhaus, URIBL und DNSWL.org "
                "beantworten Anfragen über öffentliche Resolver nicht oder nur mit Fehlercodes.")
            ),
        }

    # ------------------------------------------------------------------ Zähler und Pause

    def record_stats(self, stats: dict[int, ListStats]) -> list[Dnsbl]:
        """Zähler fortschreiben; nach PAUSE_AFTER_ERRORS Fehlercodes in Folge pausieren."""
        paused = []
        for list_id, s in stats.items():
            if not s.queries:
                continue
            d = self.db.get(Dnsbl, list_id)
            if d is None:
                continue
            d.queries += s.queries
            d.hits += s.hits
            d.errors += s.errors
            if s.last_ms is not None:
                d.last_response_ms = s.last_ms
            if s.error_codes and not s.successes:
                d.consecutive_errors += s.error_codes
            elif s.successes:
                d.consecutive_errors = 0
            if not d.paused and d.consecutive_errors >= PAUSE_AFTER_ERRORS:
                d.paused = True
                d.paused_reason = f"Automatisch pausiert nach {d.consecutive_errors} Fehlern in Folge."
                paused.append(d)
                log.warning("DNSBL %s (%s) pausiert", d.id, d.name)
                bus.publish(DNSBL_PAUSED, owner_id=d.owner_id, dnsbl_id=d.id, list_name=d.name,
                            reason=d.paused_reason)
                bus.publish(RULE_CHANGED, owner_id=d.owner_id, dnsbl_id=d.id)
        return paused

    def checker(self) -> DnsblChecker:
        return DnsblChecker(self.resolver)
