"""Geteilte Listen (z. B. „Familienliste“): eine Black- oder Whitelist, die mehrere Benutzer gemeinsam nutzen.

Die Liste gehört ihrem Ersteller; er lädt andere Benutzer per Benutzername ein und legt fest, ob sie Einträge
hinzufügen und entfernen dürfen. Für alle Mitglieder wirken die Einträge wie eigene (für alle ihre
Postfächer). Sichtbar sind nur Name, Einträge und die Benutzernamen der Mitglieder – nie Postfächer.
"""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from app.db.models import LIST_BLACK, LIST_WHITE, ListShare, Rule, RuleList, User
from app.db.scoping import NotFound
from app.events.bus import RULE_CHANGED, bus
from app.i18n import _
from app.services.errors import Forbidden, ValidationError
from app.services.rules import RuleService

MAX_LISTS = 20
MAX_MEMBERS = 20


@dataclass
class SharedView:
    lst: RuleList
    owner: str
    is_owner: bool
    can_edit: bool
    members: list[tuple[int, str, bool]]  # (user_id, username, can_edit)
    rules: list[Rule]


class SharedListService:
    def __init__(self, db: Session):
        self.db = db

    # ---- Zugriff

    def _share(self, lst: RuleList, user: User) -> ListShare | None:
        return self.db.scalar(select(ListShare).where(ListShare.list_id == lst.id, ListShare.user_id == user.id))

    def get(self, user: User, list_id: int) -> RuleList:
        lst = self.db.get(RuleList, list_id)
        if lst is None or not lst.shared or (lst.owner_id != user.id and self._share(lst, user) is None):
            raise NotFound()
        return lst

    def _owned(self, user: User, list_id: int) -> RuleList:
        lst = self.get(user, list_id)
        if lst.owner_id != user.id:
            raise Forbidden()
        return lst

    def can_edit(self, user: User, lst: RuleList) -> bool:
        if lst.owner_id == user.id:
            return True
        share = self._share(lst, user)
        return bool(share and share.can_edit)

    def _editable(self, user: User, list_id: int) -> RuleList:
        lst = self.get(user, list_id)
        if not self.can_edit(user, lst):
            raise Forbidden()
        return lst

    def _changed(self, lst: RuleList) -> None:
        bus.publish(RULE_CHANGED, owner_id=None, shared_list=lst.id)  # Regelsätze aller Mitglieder neu bauen

    # ---- Übersicht

    def views(self, user: User) -> list[SharedView]:
        member_of = select(ListShare.list_id).where(ListShare.user_id == user.id)
        lists = list(self.db.scalars(select(RuleList).where(
            RuleList.shared.is_(True), or_(RuleList.owner_id == user.id, RuleList.id.in_(member_of)))
            .order_by(RuleList.name)))
        out = []
        for lst in lists:
            owner = self.db.get(User, lst.owner_id)
            members = [(uid, name, edit) for uid, name, edit in self.db.execute(
                select(User.id, User.username, ListShare.can_edit).join(ListShare, ListShare.user_id == User.id)
                .where(ListShare.list_id == lst.id).order_by(User.username))]
            rules = list(self.db.scalars(select(Rule).where(Rule.list_id == lst.id).order_by(Rule.created_at.desc())))
            out.append(SharedView(lst, owner.username if owner else "?", lst.owner_id == user.id,
                                  self.can_edit(user, lst), members, rules))
        return out

    def count(self, user: User) -> int:
        member_of = select(ListShare.list_id).where(ListShare.user_id == user.id)
        return self.db.scalar(select(func.count(RuleList.id)).where(
            RuleList.shared.is_(True), or_(RuleList.owner_id == user.id, RuleList.id.in_(member_of)))) or 0

    # ---- Listen verwalten (nur der Ersteller)

    def create(self, user: User, name: str, kind: str) -> RuleList:
        name = (name or "").strip()
        if not name:
            raise ValidationError(_("Bitte einen Namen angeben, z. B. „Familienliste“."), "name")
        if kind not in (LIST_BLACK, LIST_WHITE):
            raise ValidationError(_("Bitte Blacklist oder Whitelist wählen."), "kind")
        n = self.db.scalar(select(func.count(RuleList.id)).where(RuleList.owner_id == user.id,
                                                                 RuleList.shared.is_(True))) or 0
        if n >= MAX_LISTS:
            raise ValidationError(_("Höchstens %(MAX_LISTS)s geteilte Listen.", MAX_LISTS=MAX_LISTS))
        lst = RuleList(owner_id=user.id, kind=kind, name=name[:200], shared=True)
        self.db.add(lst)
        self.db.flush()
        return lst

    def delete(self, user: User, list_id: int) -> None:
        lst = self._owned(user, list_id)
        self.db.execute(delete(ListShare).where(ListShare.list_id == lst.id))
        self.db.delete(lst)
        self.db.flush()
        self._changed(lst)

    def share(self, user: User, list_id: int, username: str, can_edit: bool = False) -> User:
        lst = self._owned(user, list_id)
        other = self.db.scalar(select(User).where(func.lower(User.username) == (username or "").strip().lower(),
                                                  User.is_active.is_(True)))
        if other is None:
            raise ValidationError(_("Diesen Benutzer gibt es nicht."), "username")
        if other.id == user.id:
            raise ValidationError(_("Die Liste gehört dir schon."), "username")
        share = self._share(lst, other)
        if share is None:
            members = self.db.scalar(select(func.count(ListShare.id)).where(ListShare.list_id == lst.id)) or 0
            if members >= MAX_MEMBERS:
                raise ValidationError(_("Höchstens %(MAX_MEMBERS)s Mitglieder je Liste.", MAX_MEMBERS=MAX_MEMBERS))
            share = ListShare(list_id=lst.id, user_id=other.id)
            self.db.add(share)
        share.can_edit = bool(can_edit)
        self.db.flush()
        self._changed(lst)
        return other

    def unshare(self, user: User, list_id: int, member_id: int) -> None:
        lst = self.get(user, list_id)
        if lst.owner_id != user.id and member_id != user.id:  # Mitglieder dürfen nur sich selbst entfernen
            raise Forbidden()
        self.db.execute(delete(ListShare).where(ListShare.list_id == lst.id, ListShare.user_id == member_id))
        self._changed(lst)

    # ---- Einträge (Ersteller und Mitglieder mit Bearbeiten-Recht)

    def add_entry(self, user: User, list_id: int, value: str, type_: str | None = None,
                  comment: str | None = None) -> Rule:
        lst = self._editable(user, list_id)
        owner = self.db.get(User, lst.owner_id)
        note = (comment or "").strip()
        if user.id != lst.owner_id:
            note = f"{note} (von {user.username})".strip()
        return RuleService(self.db).add_rule(owner, lst.kind, type_ or None, value, comment=note or None,
                                             list_=lst)

    def _entry(self, user: User, list_id: int, rule_id: int) -> Rule:
        lst = self._editable(user, list_id)
        rule = self.db.get(Rule, rule_id)
        if rule is None or rule.list_id != lst.id:
            raise NotFound()
        return rule

    def remove_entry(self, user: User, list_id: int, rule_id: int) -> str:
        rule = self._entry(user, list_id, rule_id)
        value = rule.value
        self.db.delete(rule)
        self.db.flush()
        self._changed(rule.rule_list)
        return value

    def toggle_entry(self, user: User, list_id: int, rule_id: int, enabled: bool) -> Rule:
        rule = self._entry(user, list_id, rule_id)
        rule.enabled = bool(enabled)
        self._changed(rule.rule_list)
        return rule
