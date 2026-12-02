"""Plugin-Schnittstelle der Regel-Engine.

Jeder Regeltyp ist ein Plugin mit `evaluate(message, ctx) -> list[Hit]`.
- Listen-Regeltypen (Adresse, Domain, Wildcard, Regex, Betreff, Header) sammeln ihre Einträge
  per `add()` und bauen in `finalize()` einen Index – so bleiben auch 100.000+ Einträge schnell.
- Heuristiken werten die Nachricht direkt aus.
Neue Regeltypen: Klasse schreiben und mit `@register_matcher` / `@register_heuristic` anmelden.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, ClassVar

from app.rules.message import ParsedMessage

WHITE = "white"
BLACK = "black"


@dataclass(frozen=True)
class RuleEntry:
    """Ein Listeneintrag, wie ihn die Engine sieht (unabhängig von der DB)."""

    ref: str  # eindeutige Referenz: rule:12 | sub:3 | heuristic:auth | dnsbl:4
    kind: str  # white|black
    type: str
    value: str
    source: str  # manual|sent|control|suggestion|import|global|subscription|heuristic|dnsbl
    label: str = ""  # Anzeige, z. B. "Abo: Wegwerf-Domains"
    rule_id: int | None = None
    header_name: str | None = None
    match_mode: str | None = None
    mailbox_ids: tuple[int, ...] | None = None
    weight: float | None = None  # None = absolut

    def applies_to(self, mailbox_id: int | None) -> bool:
        return self.mailbox_ids is None or mailbox_id is None or mailbox_id in self.mailbox_ids


@dataclass
class Hit:
    ref: str
    kind: str  # white|black
    rule_type: str
    source: str
    label: str  # was gegriffen hat, z. B. "Domain tempmail-box.net"
    reason: str = ""  # warum, z. B. "„PayPal“ ≠ paypa1-secure.top"
    layer: int = 0
    rule_id: int | None = None
    weight: float | None = None
    value: str | None = None
    source_label: str = ""  # z. B. "Persönlich", "Global (Admin)", "Abo: Wegwerf-Domains"
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class DnsblOutcome:
    """Ergebnis einer DNSBL-Abfrage (wird vom dnsbl-Modul geliefert)."""

    list_id: int
    name: str
    type: str  # ip|rhsbl|uribl|dnswl
    query: str  # abgefragter Wert (IP oder Domain)
    listed: bool = False
    codes: list[str] = field(default_factory=list)
    meaning: str | None = None
    txt: str | None = None
    error: str | None = None  # z. B. Spamhaus-Fehlercode 127.255.255.x
    timeout: bool = False
    weight: float | None = None
    owner_id: int | None = None
    response_ms: int | None = None


@dataclass
class AuthSummary:
    """Ausgewertete Authentication-Results des eigenen Anbieters."""

    authserv_id: str | None = None
    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None
    trusted_headers: int = 0
    ignored_headers: int = 0
    details: dict[str, str] = field(default_factory=dict)

    def as_text(self) -> str:
        parts = [f"{k}={v or 'none'}" for k, v in (("spf", self.spf), ("dkim", self.dkim), ("dmarc", self.dmarc))]
        return " · ".join(parts)


@dataclass
class EvalContext:
    owner_id: int | None = None
    mailbox_id: int | None = None
    provider: Any = None  # app.providers.base.ProviderProfile
    authserv_patterns: tuple[str, ...] = ()
    allow_missing_authserv: bool = False
    brands: list[Any] = field(default_factory=list)  # app.rules.brands.BrandDef
    protected_domains: tuple[str, ...] = ()
    dnsbl: list[DnsblOutcome] | None = None  # None = nicht abgefragt
    sender_ip: str | None = None
    sender_ip_source: str | None = None
    now: datetime | None = None
    heuristic_options: dict[str, dict[str, Any]] = field(default_factory=dict)
    rspamd: Any = None  # app.services.rspamd.RspamdResult; None = nicht abgefragt
    _cache: dict[str, Any] = field(default_factory=dict)

    def cached(self, key: str, fn):
        if key not in self._cache:
            self._cache[key] = fn()
        return self._cache[key]


class Matcher:
    """Basis für Listen-Regeltypen."""

    type_key: ClassVar[str]
    description: ClassVar[str] = ""

    def __init__(self) -> None:
        self.count = 0

    def add(self, entry: RuleEntry) -> bool:
        """Eintrag aufnehmen; False, wenn ungültig (wird dann übersprungen)."""
        raise NotImplementedError

    def finalize(self) -> None:  # noqa: B027 – optional
        pass

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        raise NotImplementedError

    @staticmethod
    def make_hit(entry: RuleEntry, label: str, reason: str = "") -> Hit:
        return Hit(
            ref=entry.ref,
            kind=entry.kind,
            rule_type=entry.type,
            source=entry.source,
            label=label,
            reason=reason,
            rule_id=entry.rule_id,
            weight=entry.weight,
            value=entry.value,
            source_label=entry.label,
        )


class Heuristic:
    key: ClassVar[str]
    title: ClassVar[str]
    description: ClassVar[str] = ""
    example: ClassVar[str] = ""
    default_enabled: ClassVar[bool] = True
    default_options: ClassVar[dict[str, Any]] = {}
    # Punkte je Signal (Punktesystem); einstellbar über options["weights"]
    default_weights: ClassVar[dict[str, float]] = {"default": 5.0}
    weight_labels: ClassVar[dict[str, str]] = {}

    def __init__(self, weight: float | None = None, options: dict[str, Any] | None = None):
        opts = dict(options or {})
        custom = opts.pop("weights", None) or {}
        self.options = {**self.default_options, **opts}
        self.weights = {k: float(v) for k, v in self.default_weights.items()}
        for k, v in custom.items():
            if k in self.weights and isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= 100:
                self.weights[k] = float(v)
        if weight is not None and len(self.weights) == 1:  # Altfeld HeuristicConfig.weight
            self.weights[next(iter(self.weights))] = float(weight)
        self.weight = max(self.weights.values())

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        raise NotImplementedError

    def weight_for(self, *signals: str) -> float:
        """Punkte für das stärkste der genannten Signale (ohne Angabe: das einzige/erste Signal)."""
        if not signals:
            return next(iter(self.weights.values()))
        return max(self.weights.get(s, 0.0) for s in signals)

    def hit(self, label: str, reason: str, *, signals: tuple[str, ...] = (), **details: Any) -> Hit:
        return Hit(
            ref=f"heuristic:{self.key}",
            kind=BLACK,
            rule_type=f"heuristic:{self.key}",
            source="heuristic",
            label=label,
            reason=reason,
            weight=self.weight_for(*signals),
            source_label="Heuristik",
            details=details,
        )


MATCHERS: dict[str, type[Matcher]] = {}
HEURISTICS: dict[str, type[Heuristic]] = {}


def register_matcher(cls: type[Matcher]) -> type[Matcher]:
    MATCHERS[cls.type_key] = cls
    return cls


def register_heuristic(cls: type[Heuristic]) -> type[Heuristic]:
    HEURISTICS[cls.key] = cls
    return cls


def load_plugins() -> None:
    """Importiert alle mitgelieferten Regelmodule (registriert sie)."""
    from app.rules import (  # noqa: F401
        address,
        attachments,
        auth,
        display_name,
        domain,
        header,
        lookalike,
        regex,
        reply_to,
        rspamd,
        subject,
        wildcard,
    )
