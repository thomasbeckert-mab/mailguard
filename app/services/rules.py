"""Listen und Regeln: anlegen, ändern, löschen, für sich abschalten (Service-Schicht)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    LIST_BLACK,
    LIST_WHITE,
    SOURCE_GLOBAL,
    SOURCE_MANUAL,
    Mailbox,
    Rule,
    RuleList,
    RuleOverride,
    User,
)
from app.db.scoping import get_editable, get_visible
from app.events.bus import RULE_CHANGED, bus
from app.lists.validation import InvalidValue, normalize_rule
from app.services.errors import Forbidden, ValidationError

OVERRIDE_TYPES = ("rule", "subscription", "sub_entry", "heuristic", "dnsbl")
PERSONAL_SOURCES = ("manual", "sent", "control", "suggestion", "import")
LIST_NAMES = {
    (False, LIST_WHITE): "Persönliche Whitelist",
    (False, LIST_BLACK): "Persönliche Blacklist",
    (True, LIST_WHITE): "Globale Whitelist",
    (True, LIST_BLACK): "Globale Blacklist",
}


@dataclass
class RuleFilter:
    kind: str | None = None
    source: str | None = None  # manual|sent|control|suggestion|import|global
    search: str | None = None
    include_global: bool = True
    limit: int = 500
    offset: int = 0


def _check_kind(kind: str) -> str:
    if kind not in (LIST_WHITE, LIST_BLACK):
        raise ValidationError("Unbekannte Liste (erwartet Whitelist oder Blacklist).", "kind")
    return kind


class RuleService:
    def __init__(self, db: Session):
        self.db = db

    # ------------------------------------------------------------------ Listen

    def get_list(self, owner: User | None, kind: str) -> RuleList:
        """Standardliste eines Benutzers (owner) oder global (owner=None); wird bei Bedarf angelegt."""
        _check_kind(kind)
        owner_id = owner.id if owner else None
        q = select(RuleList).where(RuleList.kind == kind, RuleList.readonly.is_(False))
        q = q.where(RuleList.owner_id == owner_id) if owner_id else q.where(RuleList.owner_id.is_(None))
        lst = self.db.scalar(q.order_by(RuleList.id))
        if lst is None:
            lst = RuleList(owner_id=owner_id, kind=kind, name=LIST_NAMES[(owner_id is None, kind)])
            self.db.add(lst)
            self.db.flush()
        return lst

    def _target_list(self, actor: User, kind: str, global_: bool) -> RuleList:
        if global_ and not actor.is_admin:
            raise Forbidden()
        return self.get_list(None if global_ else actor, kind)

    # ------------------------------------------------------------------ Regeln

    def _check_mailboxes(self, actor: User, mailbox_ids: list[int] | None, global_: bool) -> list[int] | None:
        if not mailbox_ids:
            return None
        if global_:
            raise ValidationError("Globale Regeln gelten immer für alle Postfächer.", "mailbox_ids")
        ids = sorted({int(i) for i in mailbox_ids})
        owned = set(self.db.scalars(select(Mailbox.id).where(Mailbox.owner_id == actor.id, Mailbox.id.in_(ids))))
        if owned != set(ids):
            raise ValidationError("Unbekanntes Postfach.", "mailbox_ids")
        return ids

    def exists(self, lst: RuleList, type_: str, value: str, header_name: str | None = None) -> Rule | None:
        q = select(Rule).where(Rule.list_id == lst.id, Rule.type == type_, func.lower(Rule.value) == value.lower())
        if header_name:
            q = q.where(func.lower(Rule.header_name) == header_name.lower())
        return self.db.scalar(q)

    def add_rule(
        self,
        actor: User,
        kind: str,
        type_: str | None,
        value: str,
        *,
        comment: str | None = None,
        mailbox_ids: list[int] | None = None,
        source: str = SOURCE_MANUAL,
        global_: bool = False,
        header_name: str | None = None,
        match_mode: str | None = None,
        weight: float | None = None,
        expires_at: datetime | None = None,
        publish: bool = True,
    ) -> Rule:
        lst = self._target_list(actor, _check_kind(kind), global_)
        try:
            norm = normalize_rule(type_, value, header_name, match_mode)
        except InvalidValue as exc:
            raise ValidationError(str(exc), "value") from None
        if self.exists(lst, norm.type, norm.value, norm.header_name):
            raise ValidationError("Diesen Eintrag gibt es in der Liste schon.", "value")
        rule = Rule(
            list_id=lst.id,
            owner_id=lst.owner_id,
            kind=kind,
            type=norm.type,
            value=norm.value,
            header_name=norm.header_name,
            match_mode=norm.match_mode,
            mailbox_ids=self._check_mailboxes(actor, mailbox_ids, global_),
            comment=(comment or "").strip()[:500] or None,
            source=SOURCE_GLOBAL if global_ else source,
            weight=weight,
            expires_at=expires_at,
        )
        self.db.add(rule)
        self.db.flush()
        if publish:
            bus.publish(RULE_CHANGED, owner_id=lst.owner_id, rule_id=rule.id)
        return rule

    def get_rule(self, actor: User, rule_id: int) -> Rule:
        return get_visible(self.db, Rule, rule_id, actor)

    def update_rule(self, actor: User, rule_id: int, *, value: str | None = None, type_: str | None = None,
                    comment: str | None = None, mailbox_ids: list[int] | None = None,
                    header_name: str | None = None, match_mode: str | None = None) -> Rule:
        rule = get_editable(self.db, Rule, rule_id, actor)
        if value is not None or type_ is not None:
            try:
                norm = normalize_rule(type_ or rule.type, value if value is not None else rule.value,
                                      header_name if header_name is not None else rule.header_name,
                                      match_mode if match_mode is not None else rule.match_mode)
            except InvalidValue as exc:
                raise ValidationError(str(exc), "value") from None
            dup = self.exists(rule.rule_list, norm.type, norm.value, norm.header_name)
            if dup is not None and dup.id != rule.id:
                raise ValidationError("Diesen Eintrag gibt es in der Liste schon.", "value")
            rule.type, rule.value, rule.header_name, rule.match_mode = norm.type, norm.value, norm.header_name, norm.match_mode
        if comment is not None:
            rule.comment = comment.strip()[:500] or None
        if mailbox_ids is not None:
            rule.mailbox_ids = self._check_mailboxes(actor, mailbox_ids, rule.owner_id is None)
        bus.publish(RULE_CHANGED, owner_id=rule.owner_id, rule_id=rule.id)
        return rule

    def set_enabled(self, actor: User, rule_id: int, enabled: bool) -> Rule:
        rule = get_editable(self.db, Rule, rule_id, actor)
        rule.enabled = bool(enabled)
        bus.publish(RULE_CHANGED, owner_id=rule.owner_id, rule_id=rule.id)
        return rule

    def delete_rule(self, actor: User, rule_id: int) -> None:
        rule = get_editable(self.db, Rule, rule_id, actor)
        owner_id = rule.owner_id
        self.db.delete(rule)
        self.db.flush()
        bus.publish(RULE_CHANGED, owner_id=owner_id, rule_id=rule_id)

    def list_rules(self, actor: User, f: RuleFilter | None = None) -> tuple[list[Rule], int]:
        f = f or RuleFilter()
        cond = [Rule.owner_id == actor.id]
        if f.include_global:
            cond = [or_(Rule.owner_id == actor.id, Rule.owner_id.is_(None))]
        q = select(Rule).where(*cond)
        if f.kind:
            q = q.where(Rule.kind == _check_kind(f.kind))
        if f.source == "global":
            q = q.where(Rule.owner_id.is_(None))
        elif f.source:
            q = q.where(Rule.owner_id == actor.id, Rule.source == f.source)
        if f.search:
            like = f"%{f.search.strip().lower()}%"
            q = q.where(or_(func.lower(Rule.value).like(like), func.lower(Rule.comment).like(like)))
        total = self.db.scalar(select(func.count()).select_from(q.subquery())) or 0
        rows = self.db.scalars(
            q.order_by(Rule.owner_id.is_(None), Rule.created_at.desc()).limit(f.limit).offset(f.offset)
        )
        return list(rows), total

    def counts(self, actor: User) -> dict[str, int]:
        rows = self.db.execute(
            select(Rule.kind, func.count(Rule.id))
            .where(or_(Rule.owner_id == actor.id, Rule.owner_id.is_(None)))
            .group_by(Rule.kind)
        ).all()
        return {k: n for k, n in rows}

    # ------------------------------------------------------------------ "Für mich aus"

    def set_override(self, user: User, target_type: str, target_key: str | int, disabled: bool) -> None:
        if target_type not in OVERRIDE_TYPES:
            raise ValidationError("Unbekanntes Ziel.")
        key = str(target_key).strip().lower() if target_type == "sub_entry" else str(target_key).strip()
        if not key:
            raise ValidationError("Unbekanntes Ziel.")
        if target_type == "rule":
            rule = get_visible(self.db, Rule, key, user)
            if rule.owner_id is not None:
                raise ValidationError("Eigene Einträge bitte direkt deaktivieren.")
        existing = self.db.scalar(
            select(RuleOverride).where(
                RuleOverride.user_id == user.id,
                RuleOverride.target_type == target_type,
                RuleOverride.target_key == key,
            )
        )
        if disabled and existing is None:
            self.db.add(RuleOverride(user_id=user.id, target_type=target_type, target_key=key))
        elif not disabled and existing is not None:
            self.db.delete(existing)
        self.db.flush()
        bus.publish(RULE_CHANGED, owner_id=user.id, override=target_type)

    def overrides(self, user: User, target_type: str | None = None) -> set[str]:
        q = select(RuleOverride.target_key).where(RuleOverride.user_id == user.id)
        if target_type:
            q = q.where(RuleOverride.target_type == target_type)
        return set(self.db.scalars(q))

    def clear_personal(self, actor: User, kind: str, source: str | None = None) -> int:
        q = delete(Rule).where(Rule.owner_id == actor.id, Rule.kind == _check_kind(kind))
        if source:
            q = q.where(Rule.source == source)
        n = self.db.execute(q).rowcount or 0
        bus.publish(RULE_CHANGED, owner_id=actor.id)
        return n
