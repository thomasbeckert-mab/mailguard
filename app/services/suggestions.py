"""Vorschläge für Whitelist/Blacklist – nur für den jeweiligen Benutzer, nie automatisch übernommen.

Gründe:
- rescued        Mail wurde aus dem Spam zurückgeholt -> Whitelist-Kandidat (Regel nennen, Abschalten anbieten)
- user_spam      Benutzer hat die Mail selbst in den Spam geschoben -> Blacklist-Kandidat
- conflict       Empfänger einer gesendeten Mail steht auf einer Blacklist -> Whitelist-Kandidat
- control_domain mehrere Adressen einer Domain über mailguard/Blacklist gelernt -> ganze Domain sperren
"""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import LIST_BLACK, LIST_WHITE, Rule, Suggestion, User
from app.db.scoping import get_owned
from app.events.bus import SUGGESTION_CREATED, bus
from app.i18n import _
from app.lists.validation import InvalidValue, normalize_rule
from app.services.errors import ValidationError
from app.services.rules import RuleService

REASONS = ("rescued", "user_spam", "conflict", "control_domain")


class SuggestionService:
    def __init__(self, db: Session):
        self.db = db

    # ------------------------------------------------------------------ Anlegen

    def _already_listed(self, owner_id: int, kind: str, value_type: str, value: str) -> bool:
        return bool(self.db.scalar(select(func.count(Rule.id)).where(
            Rule.owner_id == owner_id, Rule.kind == kind, Rule.type == value_type,
            func.lower(Rule.value) == value.lower(), Rule.enabled.is_(True))))

    def add(self, owner_id: int, kind: str, value: str, reason: str, *, value_type: str = "address",
            detail: str | None = None, detail_template: str | None = None, rule_ref: str | None = None,
            rule_label: str | None = None, mailbox_id: int | None = None) -> Suggestion | None:
        """Legt einen Vorschlag an oder zählt einen offenen hoch.

        detail_template darf {n} enthalten (Anzahl), z. B. "{n}× von dir selbst in den Spam verschoben".
        """
        if kind not in (LIST_WHITE, LIST_BLACK) or reason not in REASONS:
            raise ValueError("unbekannter Vorschlag")
        try:
            value = normalize_rule(value_type, value).value
        except InvalidValue:
            return None
        if self._already_listed(owner_id, kind, value_type, value):
            return None
        base = select(Suggestion).where(Suggestion.owner_id == owner_id, Suggestion.kind == kind,
                                        func.lower(Suggestion.value) == value.lower(), Suggestion.reason == reason)
        if self.db.scalar(base.where(Suggestion.status == "dismissed")):
            return None  # einmal verworfen: nicht erneut nerven
        s = self.db.scalar(base.where(Suggestion.status == "open"))
        if s is None:
            s = Suggestion(owner_id=owner_id, kind=kind, value=value, value_type=value_type, reason=reason,
                           mailbox_id=mailbox_id, count=0)
            self.db.add(s)
            created = True
        else:
            created = False
        s.count = (s.count or 0) + 1
        s.updated_at = utcnow()
        if rule_ref:
            s.rule_ref, s.rule_label = rule_ref, rule_label
        if detail_template:
            s.detail = detail_template.format(n=s.count)[:1000]
        elif detail:
            s.detail = detail[:1000]
        self.db.flush()
        if created:
            bus.publish(SUGGESTION_CREATED, owner_id=owner_id, suggestion_id=s.id, kind=kind, reason=reason)
        return s

    # ------------------------------------------------------------------ Lesen

    def list_open(self, user: User, limit: int = 200) -> list[Suggestion]:
        return list(self.db.scalars(select(Suggestion).where(
            Suggestion.owner_id == user.id, Suggestion.status == "open"
        ).order_by(Suggestion.updated_at.desc()).limit(limit)))

    def count_open(self, user: User) -> int:
        return self.db.scalar(select(func.count(Suggestion.id)).where(
            Suggestion.owner_id == user.id, Suggestion.status == "open")) or 0

    # ------------------------------------------------------------------ Entscheiden

    def accept(self, user: User, suggestion_id: int, *, disable_rule: bool = False) -> Suggestion:
        s = get_owned(self.db, Suggestion, suggestion_id, user)
        if s.status != "open":
            raise ValidationError(_("Dieser Vorschlag ist schon erledigt."))
        rules = RuleService(self.db)
        if not self._already_listed(user.id, s.kind, s.value_type, s.value):
            rules.add_rule(user, s.kind, s.value_type, s.value, source="suggestion",
                           comment=(s.detail or "")[:200] or None)
        if disable_rule and s.rule_ref:
            self._disable(user, s.rule_ref, s.value)
        s.status = "accepted"
        s.updated_at = utcnow()
        self.db.flush()
        return s

    def dismiss(self, user: User, suggestion_id: int) -> Suggestion:
        s = get_owned(self.db, Suggestion, suggestion_id, user)
        s.status = "dismissed"
        s.updated_at = utcnow()
        self.db.flush()
        return s

    def _disable(self, user: User, ref: str, value: str) -> None:
        """Die Regel, die gegriffen hat, für diesen Benutzer abschalten."""
        rules = RuleService(self.db)
        kind, _x, key = ref.partition(":")
        if kind == "rule":
            rule = self.db.get(Rule, int(key))
            if rule is None:
                return
            if rule.owner_id == user.id:
                rules.set_enabled(user, rule.id, False)
            elif rule.owner_id is None:
                rules.set_override(user, "rule", rule.id, True)
        elif kind == "heuristic":
            rules.set_override(user, "heuristic", key, True)
        elif kind == "dnsbl":
            rules.set_override(user, "dnsbl", key, True)
        elif kind == "sub":
            # nur den einen Abo-Eintrag abschalten, nicht das ganze Abo
            domain = value.rsplit("@", 1)[-1]
            rules.set_override(user, "sub_entry", f"{key}:{domain}", True)
            rules.set_override(user, "sub_entry", f"{key}:{value}", True)
