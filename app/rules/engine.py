"""Regel-Engine: Ebenen, Vorrang, alle Treffer, Prüfschritte.

Ebenen (Vorrang von oben nach unten):
  1 Persönliche Whitelist (inkl. Gesendet, Steuerordner, persönliche Whitelist-Abos)
  2 Globale Whitelist (Admin, globale Whitelist-Abos)
  3 DNSWL (Online-Whitelists)
  4 Persönliche Blacklist
  5 Globale Blacklist und abonnierte Blacklists
  6 Heuristiken und DNSBL

Die Engine wertet ALLE Ebenen aus und liefert alle Treffer. Die Entscheidung trifft eine
austauschbare Strategie – in Phase 1 "Whitelist gewinnt immer, sonst erster Blacklist-Treffer",
in Phase 2 kommt ein Punktesystem dazu (Gewichte stecken bereits in jedem Treffer).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from app.rules.authresults import summary_for
from app.rules.base import (
    BLACK,
    MATCHERS,
    WHITE,
    AuthSummary,
    DnsblOutcome,
    EvalContext,
    Heuristic,
    Hit,
    Matcher,
    RuleEntry,
    load_plugins,
)
from app.rules.message import ParsedMessage

load_plugins()

L_PERSONAL_WHITE, L_GLOBAL_WHITE, L_DNSWL, L_PERSONAL_BLACK, L_GLOBAL_BLACK, L_HEURISTIC = 1, 2, 3, 4, 5, 6

LAYER_TITLES = {
    L_PERSONAL_WHITE: "Persönliche Whitelist",
    L_GLOBAL_WHITE: "Globale Whitelist",
    L_DNSWL: "DNSWL",
    L_PERSONAL_BLACK: "Persönliche Blacklist",
    L_GLOBAL_BLACK: "Globale Blacklist & Abos",
    L_HEURISTIC: "Heuristiken & DNSBL",
}
LAYER_KIND = {1: WHITE, 2: WHITE, 3: WHITE, 4: BLACK, 5: BLACK, 6: BLACK}

SOURCE_NAMES = {"sent": "Gesendet", "control": "Steuerordner", "suggestion": "Vorschlag", "import": "Import",
                "manual": "Manuell", "global": "Global", "subscription": "Abo"}


# --------------------------------------------------------------------------- Bausteine


class EntryGroup:
    """Einträge einer Ebene oder eines Abos, aufgeteilt auf die Matcher je Regeltyp."""

    def __init__(self, title: str | None = None) -> None:
        self.title = title
        self.matchers: dict[str, Matcher] = {}
        self.count = 0
        self.by_source: dict[str, int] = {}
        self.invalid = 0

    def add(self, entry: RuleEntry) -> bool:
        cls = MATCHERS.get(entry.type)
        if cls is None:
            self.invalid += 1
            return False
        m = self.matchers.get(entry.type)
        if m is None:
            m = self.matchers[entry.type] = cls()
        if not m.add(entry):
            self.invalid += 1
            return False
        self.count += 1
        self.by_source[entry.source] = self.by_source.get(entry.source, 0) + 1
        return True

    def finalize(self) -> "EntryGroup":
        for m in self.matchers.values():
            m.finalize()
        return self

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        hits: list[Hit] = []
        for m in self.matchers.values():
            hits.extend(m.evaluate(message, ctx))
        return hits


@dataclass
class DnsblDef:
    id: int
    name: str
    type: str  # ip|rhsbl|uribl|dnswl
    zone: str
    weight: float | None = None
    owner_id: int | None = None


@dataclass
class RuleSet:
    """Alles, was für die Bewertung eines Benutzers nötig ist (aus der DB gebaut, gecacht)."""

    owner_id: int | None = None
    groups: dict[int, list[EntryGroup]] = field(default_factory=lambda: {1: [], 2: [], 4: [], 5: []})
    heuristics: list[Heuristic] = field(default_factory=list)
    dnsbls: list[DnsblDef] = field(default_factory=list)
    disabled_refs: frozenset[str] = frozenset()  # z. B. "sub_entry:3:tempmail.com"
    brands: list = field(default_factory=list)  # BrandDef

    def add_group(self, layer: int, group: EntryGroup) -> None:
        self.groups.setdefault(layer, []).append(group.finalize())

    @property
    def dnswl(self) -> list[DnsblDef]:
        return [d for d in self.dnsbls if d.type == "dnswl"]

    @property
    def dnsbl_black(self) -> list[DnsblDef]:
        return [d for d in self.dnsbls if d.type != "dnswl"]


@dataclass
class Step:
    number: int
    layer: int
    title: str
    detail: str
    status: str  # hit | no_hit | timeout | error | skipped
    hits: list[Hit] = field(default_factory=list)


@dataclass
class Evaluation:
    decision: str  # spam | ham | none
    deciding: Hit | None
    hits: list[Hit]
    steps: list[Step]
    auth: AuthSummary
    from_addr: str
    from_domain: str
    sender_ip: str | None
    sender_ip_source: str | None

    @property
    def whitelisted(self) -> bool:
        return self.decision == "ham"

    @property
    def is_spam(self) -> bool:
        return self.decision == "spam"

    @property
    def black_hits(self) -> list[Hit]:
        return [h for h in self.hits if h.kind == BLACK]

    @property
    def white_hits(self) -> list[Hit]:
        return [h for h in self.hits if h.kind == WHITE]

    def summary(self) -> str:
        if self.decision == "ham":
            return f"Whitelist: {self.deciding.label}" if self.deciding else "Whitelist"
        if self.decision == "spam":
            n = len(self.black_hits)
            regel = "Regel greift" if n == 1 else "Regeln greifen"
            return f"{n} {regel}, keine Whitelist. Entscheidend: {self.deciding.label} (erste Regel mit Treffer)."
        return "Keine Regel greift."


# --------------------------------------------------------------------------- Entscheidung


class DecisionStrategy(Protocol):
    def decide(self, hits: list[Hit]) -> tuple[str, Hit | None]: ...


class AbsoluteStrategy:
    """Phase 1: Whitelist gewinnt immer, sonst der erste Blacklist-Treffer in Vorrang-Reihenfolge."""

    def decide(self, hits: list[Hit]) -> tuple[str, Hit | None]:
        ordered = sorted(hits, key=lambda h: h.layer)  # stabil: Reihenfolge innerhalb der Ebene bleibt
        white = [h for h in ordered if h.kind == WHITE]
        if white:
            return "ham", white[0]
        black = [h for h in ordered if h.kind == BLACK]
        if black:
            return "spam", black[0]
        return "none", None


# --------------------------------------------------------------------------- Engine


class RuleEngine:
    def __init__(self, ruleset: RuleSet, strategy: DecisionStrategy | None = None):
        self.ruleset = ruleset
        self.strategy = strategy or AbsoluteStrategy()

    # Schnelltest, ob eine Mail auf einer Whitelist steht (z. B. um DNSBL-Abfragen zu sparen)
    def whitelisted(self, message: ParsedMessage, ctx: EvalContext) -> bool:
        for layer in (L_PERSONAL_WHITE, L_GLOBAL_WHITE):
            for group in self.ruleset.groups.get(layer, []):
                if self._filter(group.evaluate(message, ctx)):
                    return True
        return False

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> Evaluation:
        steps: list[Step] = []
        all_hits: list[Hit] = []

        def add_step(layer: int, title: str, detail: str, hits: list[Hit], status: str | None = None) -> None:
            for h in hits:
                h.layer = layer
            all_hits.extend(hits)
            st = status or ("hit" if hits else "no_hit")
            steps.append(Step(len(steps) + 1, layer, title, detail, st, hits))

        # Ebenen 1, 2: Whitelists
        for layer in (L_PERSONAL_WHITE, L_GLOBAL_WHITE):
            hits, detail = self._eval_groups(layer, message, ctx)
            add_step(layer, LAYER_TITLES[layer], detail, hits)

        # Ebene 3: DNSWL
        for d in self.ruleset.dnswl:
            self._dnsbl_step(d, L_DNSWL, ctx, add_step)

        # Ebenen 4, 5: Blacklists
        for layer in (L_PERSONAL_BLACK, L_GLOBAL_BLACK):
            hits, detail = self._eval_groups(layer, message, ctx)
            add_step(layer, LAYER_TITLES[layer], detail, hits)

        # Ebene 6: Heuristiken und DNSBL
        for heur in self.ruleset.heuristics:
            try:
                hits = heur.evaluate(message, ctx)
            except Exception as exc:  # noqa: BLE001 – eine kaputte Heuristik stoppt nicht die Prüfung
                add_step(L_HEURISTIC, f"Heuristik: {heur.title}", f"Fehler: {exc}", [], "error")
                continue
            detail = "; ".join(h.reason for h in hits) if hits else self._heuristic_nohit_detail(heur, message, ctx)
            add_step(L_HEURISTIC, f"Heuristik: {heur.title}", detail, hits)
        for d in self.ruleset.dnsbl_black:
            self._dnsbl_step(d, L_HEURISTIC, ctx, add_step)

        decision, deciding = self.strategy.decide(all_hits)
        return Evaluation(
            decision=decision,
            deciding=deciding,
            hits=sorted(all_hits, key=lambda h: h.layer),
            steps=steps,
            auth=summary_for(message, ctx),
            from_addr=message.from_addr,
            from_domain=message.from_domain,
            sender_ip=ctx.sender_ip,
            sender_ip_source=ctx.sender_ip_source,
        )

    # ------------------------------------------------------------------ intern

    def _filter(self, hits: list[Hit]) -> list[Hit]:
        """Vom Benutzer deaktivierte Einzeleinträge (z. B. aus Abos) entfernen."""
        disabled = self.ruleset.disabled_refs
        if not disabled:
            return hits
        out = []
        for h in hits:
            if h.ref in disabled:
                continue
            if h.ref.startswith("sub:") and f"sub_entry:{h.ref[4:]}:{(h.value or '').lower()}" in disabled:
                continue
            out.append(h)
        return out

    def _eval_groups(self, layer: int, message: ParsedMessage, ctx: EvalContext) -> tuple[list[Hit], str]:
        hits: list[Hit] = []
        groups = self.ruleset.groups.get(layer, [])
        own = [g for g in groups if g.title is None]
        subs = [g for g in groups if g.title is not None]
        for g in groups:
            hits.extend(self._filter(g.evaluate(message, ctx)))

        parts = []
        own_count = sum(g.count for g in own)
        if own:
            text = f"{own_count:,} {'Eintrag' if own_count == 1 else 'Einträge'}".replace(",", ".")
            extras = []
            for src, n in sorted(self._merge_sources(own).items(), key=lambda x: -x[1]):
                if src in ("sent", "control") and n:
                    extras.append(f"{n:,} aus {SOURCE_NAMES[src]}".replace(",", "."))
            if extras:
                text += " geprüft, inkl. " + ", ".join(extras)
            parts.append(text)
        for g in subs:
            hit_here = any(h.source_label == g.title for h in hits)
            n = f"{g.count:,}".replace(",", " ")
            parts.append(f"{g.title} ({n}): {'enthalten' if hit_here else 'nicht enthalten'}")
        if not parts:
            parts.append("keine Einträge")
        return hits, " · ".join(parts)

    @staticmethod
    def _merge_sources(groups: list[EntryGroup]) -> dict[str, int]:
        out: dict[str, int] = {}
        for g in groups:
            for k, v in g.by_source.items():
                out[k] = out.get(k, 0) + v
        return out

    @staticmethod
    def _heuristic_nohit_detail(heur: Heuristic, message: ParsedMessage, ctx: EvalContext) -> str:
        if heur.key in ("auth", "dkim"):
            s = summary_for(message, ctx)
            if not s.trusted_headers:
                return "kein Authentication-Results-Header des eigenen Anbieters"
            return f"{s.as_text()} laut {s.authserv_id}"
        return "unauffällig"

    def _dnsbl_step(self, d: DnsblDef, layer: int, ctx: EvalContext, add_step) -> None:
        kind = WHITE if d.type == "dnswl" else BLACK
        prefix = "" if d.type == "dnswl" else "DNSBL: "
        title = f"{prefix}{d.name}"
        if ctx.dnsbl is None:
            add_step(layer, title, "nicht abgefragt", [], "skipped")
            return
        outcomes = [o for o in ctx.dnsbl if o.list_id == d.id]
        if not outcomes:
            reason = "keine Absender-IP sicher bestimmbar" if d.type in ("ip", "dnswl") and not ctx.sender_ip else "nichts abzufragen"
            add_step(layer, title, reason, [], "skipped")
            return
        hits, details, status = [], [], "no_hit"
        for o in outcomes:
            if o.listed and not o.error:
                code = ", ".join(o.codes)
                hits.append(
                    Hit(
                        ref=f"dnsbl:{d.id}",
                        kind=kind,
                        rule_type=f"dnsbl:{d.type}",
                        source="dnsbl",
                        label=f"{d.name} ({code})" if code else d.name,
                        reason=f"{o.query} gelistet" + (f": {o.meaning}" if o.meaning else "")
                        + (f" – {o.txt}" if o.txt else ""),
                        weight=o.weight if o.weight is not None else d.weight,
                        value=o.query,
                        source_label="DNSWL" if kind == WHITE else "DNSBL",
                        details={"codes": o.codes, "txt": o.txt},
                    )
                )
                details.append(f"{o.query} gelistet ({', '.join(o.codes)})")
            elif o.timeout:
                details.append(f"Zeitüberschreitung bei {o.query}, ohne Ergebnis weitergemacht")
                status = "timeout" if status == "no_hit" else status
            elif o.error:
                details.append(f"Fehler bei {o.query}: {o.error}")
                status = "error"
            else:
                details.append(f"{o.query} nicht gelistet")
        add_step(layer, title, "; ".join(details), hits, "hit" if hits else status)


# --------------------------------------------------------------------------- Hilfen für Tests & Tester


def entry(
    ref: str,
    kind: str,
    type_: str,
    value: str,
    source: str = "manual",
    label: str = "Persönlich",
    **kw,
) -> RuleEntry:
    return RuleEntry(ref=ref, kind=kind, type=type_, value=value, source=source, label=label, **kw)


def group_of(entries: list[RuleEntry], title: str | None = None) -> EntryGroup:
    g = EntryGroup(title)
    for e in entries:
        g.add(e)
    return g


__all__ = [
    "AbsoluteStrategy",
    "DnsblDef",
    "DnsblOutcome",
    "EntryGroup",
    "Evaluation",
    "RuleEngine",
    "RuleSet",
    "Step",
    "entry",
    "group_of",
]
