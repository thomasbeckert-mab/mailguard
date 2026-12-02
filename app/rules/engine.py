"""Regel-Engine: Ebenen, Vorrang, alle Treffer, Prüfschritte.

Ebenen (Vorrang von oben nach unten):
  1 Persönliche Whitelist (inkl. Gesendet, Steuerordner, persönliche Whitelist-Abos)
  2 Globale Whitelist (Admin, globale Whitelist-Abos)
  3 DNSWL (Online-Whitelists)
  4 Persönliche Blacklist
  5 Globale Blacklist und abonnierte Blacklists
  6 Heuristiken und DNSBL

Die Engine wertet ALLE Ebenen aus und liefert alle Treffer. Die Entscheidung trifft eine
austauschbare Strategie:
  - ScoreStrategy (Standard): Whitelist gewinnt immer, Treffer ohne Gewicht (feste Blacklist-
    Einträge) sind absolut, gewichtete Treffer (Heuristiken, DNSBL) werden addiert – Spam ab
    dem Schwellwert des Postfachs.
  - AbsoluteStrategy (Phase 1): erster Blacklist-Treffer entscheidet, Gewichte zählen nicht.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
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

DEFAULT_THRESHOLD = 5.0  # Punkte, ab denen gewichtete Treffer eine Mail zu Spam machen
DEFAULT_DNSBL_WEIGHT = 5.0  # für DNSBLs ohne eigenes Gewicht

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
    valid_until: datetime | None = None  # nächster Ablauf eines befristeten Eintrags – danach neu bauen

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
class Decision:
    decision: str  # spam | ham | none
    deciding: Hit | None = None
    score: float | None = None  # Summe der gewichteten Treffer (None = Strategie ohne Punkte)
    threshold: float | None = None
    parts: list[tuple[Hit, float]] = field(default_factory=list)  # gezählte Treffer mit Punkten
    absolute: bool = False  # durch einen Treffer ohne Gewicht entschieden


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
    score: float | None = None
    threshold: float | None = None
    score_parts: list[tuple[Hit, float]] = field(default_factory=list)
    absolute: bool = False

    def score_text(self) -> str | None:
        """z. B. "DMARC = fail 5 + URIBL 4 = 9 / 5 Punkte" – None, wenn keine Punkte gezählt wurden."""
        if self.score is None or not self.score_parts:
            return None
        parts = " + ".join(f"{h.label} {_num(w)}" for h, w in self.score_parts)
        return f"{parts} = {_num(self.score)} / {_num(self.threshold)} Punkte"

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
            if self.score is not None and not self.absolute:
                return f"Spam nach Punkten, keine Whitelist: {self.score_text()}."
            n = len(self.black_hits)
            regel = "Regel greift" if n == 1 else "Regeln greifen"
            how = "fester Blacklist-Eintrag" if self.score is not None else "erste Regel mit Treffer"
            return f"{n} {regel}, keine Whitelist. Entscheidend: {self.deciding.label} ({how})."
        if self.score_parts:
            return f"Unter dem Schwellwert, kein Spam: {self.score_text()}."
        return "Keine Regel greift."


# --------------------------------------------------------------------------- Entscheidung


def _num(v: float | None) -> str:
    return "–" if v is None else f"{v:g}".replace(".", ",")


class DecisionStrategy(Protocol):
    def decide(self, hits: list[Hit]) -> Decision: ...


class AbsoluteStrategy:
    """Phase 1: Whitelist gewinnt immer, sonst der erste Blacklist-Treffer in Vorrang-Reihenfolge."""

    def decide(self, hits: list[Hit]) -> Decision:
        ordered = sorted(hits, key=lambda h: h.layer)  # stabil: Reihenfolge innerhalb der Ebene bleibt
        white = [h for h in ordered if h.kind == WHITE]
        if white:
            return Decision("ham", white[0])
        black = [h for h in ordered if h.kind == BLACK]
        if black:
            return Decision("spam", black[0], absolute=True)
        return Decision("none")


class ScoreStrategy:
    """Punktesystem: Whitelist gewinnt immer; Blacklist-Treffer ohne Gewicht sind absolut;
    gewichtete Treffer werden addiert – je Regel (Heuristik, DNSBL) zählt nur ihr stärkster Treffer."""

    def __init__(self, threshold: float | None = None):
        self.threshold = float(threshold) if threshold is not None and threshold > 0 else DEFAULT_THRESHOLD

    def decide(self, hits: list[Hit]) -> Decision:
        ordered = sorted(hits, key=lambda h: h.layer)
        white = [h for h in ordered if h.kind == WHITE]
        black = [h for h in ordered if h.kind == BLACK]
        best: dict[str, Hit] = {}
        for h in black:
            if h.weight is not None and (h.ref not in best or h.weight > best[h.ref].weight):
                best[h.ref] = h
        parts = sorted(((h, float(h.weight)) for h in best.values()), key=lambda x: -x[1])
        score = sum(w for _, w in parts)
        if white:
            return Decision("ham", white[0], score, self.threshold, parts)
        absolute = [h for h in black if h.weight is None]
        if absolute:
            return Decision("spam", absolute[0], score, self.threshold, parts, absolute=True)
        if parts and score >= self.threshold:
            return Decision("spam", parts[0][0], score, self.threshold, parts)
        return Decision("none", None, score, self.threshold, parts)


# --------------------------------------------------------------------------- Engine


class RuleEngine:
    def __init__(self, ruleset: RuleSet, strategy: DecisionStrategy | None = None):
        self.ruleset = ruleset
        self.strategy = strategy or ScoreStrategy()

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

        d = self.strategy.decide(all_hits)
        return Evaluation(
            decision=d.decision,
            deciding=d.deciding,
            score=d.score,
            threshold=d.threshold,
            score_parts=d.parts,
            absolute=d.absolute,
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
        if heur.key == "rspamd":
            if ctx.rspamd is None:
                return "nicht abgefragt (RSPAMD_URL nicht gesetzt oder Mail nicht geladen)"
            return ctx.rspamd.text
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
                        weight=None if kind == WHITE else (
                            o.weight if o.weight is not None else
                            d.weight if d.weight is not None else DEFAULT_DNSBL_WEIGHT),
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
    "DEFAULT_THRESHOLD",
    "AbsoluteStrategy",
    "Decision",
    "ScoreStrategy",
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
