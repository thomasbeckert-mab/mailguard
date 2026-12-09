"""Prüfen und Normalisieren von Listeneinträgen je Regeltyp."""
from __future__ import annotations

import re
from dataclasses import dataclass

from app.i18n import N_, _
from app.rules.domain import clean_domain_value
from app.rules.header import HEADER_NAME_RE
from app.rules.message import normalize_address
from app.rules.regex import validate_regex

RULE_TYPE_LABELS = {
    "address": N_("Exakte Adresse"),
    "domain": "Domain",
    "wildcard": "Wildcard",
    "regex": "Regex",
    "subject": N_("Betreff"),
    "header": "Header",
}
LIST_RULE_TYPES = tuple(RULE_TYPE_LABELS)

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)(\.[a-z0-9_](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
_ADDR_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}$")


class InvalidValue(ValueError):
    pass


@dataclass
class NormalizedRule:
    type: str
    value: str
    header_name: str | None = None
    match_mode: str | None = None


def guess_type(value: str) -> str | None:
    v = value.strip()
    if not v:
        return None
    if v.startswith("@") and "*" not in v and "?" not in v:
        return "domain"
    if "*" in v or "?" in v:
        return "wildcard"
    if "@" in v:
        return "address"
    if _DOMAIN_RE.match(clean_domain_value(v) or "-"):
        return "domain"
    return None


def normalize_rule(type_: str | None, value: str, header_name: str | None = None,
                   match_mode: str | None = None) -> NormalizedRule:
    value = (value or "").strip()
    if not value:
        raise InvalidValue(_("Bitte einen Wert angeben."))
    if len(value) > 500:
        raise InvalidValue(_("Der Wert ist zu lang (max. 500 Zeichen)."))
    type_ = (type_ or "").strip().lower() or guess_type(value)
    if type_ not in LIST_RULE_TYPES:
        raise InvalidValue(_("Unbekannter oder nicht erkennbarer Regeltyp."))
    mode = (match_mode or "").strip().lower() or None

    if type_ == "address":
        addr = normalize_address(value)
        if not addr or not _ADDR_RE.match(addr) or "*" in addr:
            raise InvalidValue(_("Keine gültige E-Mail-Adresse."))
        return NormalizedRule("address", addr)

    if type_ == "domain":
        d = clean_domain_value(value)
        if not d or not _DOMAIN_RE.match(d):
            raise InvalidValue(_("Keine gültige Domain."))
        return NormalizedRule("domain", d)

    if type_ == "wildcard":
        v = value.lower()
        if " " in v or v.replace("*", "").replace("?", "").strip(".@") == "":
            raise InvalidValue(_("Dieses Muster würde (fast) alles treffen."))
        return NormalizedRule("wildcard", v)

    if type_ == "regex":
        if err := validate_regex(value):
            raise InvalidValue(err)
        return NormalizedRule("regex", value)

    if type_ == "subject":
        if mode not in (None, "contains", "regex"):
            raise InvalidValue(_("Unbekannter Vergleich für Betreff."))
        if mode == "regex" and (err := validate_regex(value)):
            raise InvalidValue(err)
        return NormalizedRule("subject", value, match_mode=mode if mode == "regex" else None)

    # header
    name = (header_name or "").strip()
    if not name:
        if ":" not in value:
            raise InvalidValue(_("Header bitte als „Name: Wert“ angeben, z. B. „X-Mailer: MassMail“."))
        name, value = (p.strip() for p in value.split(":", 1))
    if not name or not HEADER_NAME_RE.match(name):
        raise InvalidValue(_("Ungültiger Header-Name."))
    if not value:
        raise InvalidValue(_("Bitte einen Wert für den Header angeben."))
    if mode not in (None, "contains", "regex", "wildcard"):
        raise InvalidValue(_("Unbekannter Vergleich für Header."))
    if mode == "regex" and (err := validate_regex(value)):
        raise InvalidValue(err)
    return NormalizedRule("header", value, header_name=name, match_mode=mode)


def normalize_subscription_value(rule_type: str, value: str) -> str | None:
    """Für Abos: nur Adressen bzw. Domains, ungültige Werte -> None."""
    try:
        return normalize_rule(rule_type, value).value
    except InvalidValue:
        return None
