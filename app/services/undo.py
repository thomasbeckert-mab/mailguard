"""Aktionen rückgängig machen (bis UNDO_DAYS Tage zurück).

- „In Spam“ (move_spam): Mail aus dem Spam-Ordner zurück in den Ursprungsordner. Kam sie aus
  einem Steuerordner, geht sie in die INBOX (sonst würde sie gleich wieder gelernt).
  Die Mail gilt danach als zurückgeholt: mailguard verschiebt sie nicht erneut.
- „Papierkorb“ (trash, Aufräumlauf): Mail aus dem Papierkorb zurück in den Spam-Ordner; die
  Löschfrist beginnt neu.
Endgültig gelöschte Mails lassen sich nicht zurückholen.

Gesucht wird die Mail über ihre Message-ID (die UID ändert sich beim Verschieben).
Erst alle IMAP-Schritte, dann die Datenbank (SQLite: keine Schreibsperre über IMAP-Wartezeiten).
"""
from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import LIST_WHITE, MailAction, Mailbox, MovedMail, User
from app.events.bus import MAIL_RESCUED, bus
from app.i18n import _
from app.imap.manager import AsyncImap
from app.services import actions
from app.services.errors import ValidationError
from app.services.rules import RuleService

log = logging.getLogger(__name__)

UNDO_DAYS = 7
UNDOABLE = ("move_spam", "trash", "move_newsletter")


@dataclass
class UndoResult:
    ok: bool
    message: str
    folder: str | None = None


def blocker(act: MailAction, now: datetime | None = None) -> str | None:
    """Warum sich die Aktion nicht rückgängig machen lässt – oder None."""
    now = now or utcnow()
    if act.action not in UNDOABLE:
        return _("Diese Aktion lässt sich nicht rückgängig machen.")
    if act.dry_run:
        return _("Im Dry-Run wurde nichts verschoben.")
    if act.undone_at is not None:
        return _("Schon rückgängig gemacht.")
    if act.created_at < now - timedelta(days=UNDO_DAYS):
        return _("Älter als %(UNDO_DAYS)s Tage.", UNDO_DAYS=UNDO_DAYS)
    if not act.message_id or act.message_id.startswith("<uid-"):
        return _("Die Mail hat keine Message-ID und lässt sich nicht wiederfinden.")
    if not act.dst_folder or not act.mailbox_id:
        return _("Unvollständige Aktion.")
    return None


def undoable_ids(db: Session, owner_id: int, action_ids: Iterable[int | None]) -> set[int]:
    ids = {i for i in action_ids if i}
    if not ids:
        return set()
    now = utcnow()
    rows = db.scalars(select(MailAction).where(MailAction.owner_id == owner_id, MailAction.id.in_(ids),
                                               MailAction.action.in_(UNDOABLE),
                                               MailAction.created_at >= now - timedelta(days=UNDO_DAYS)))
    return {a.id for a in rows if blocker(a, now) is None}


def _target(act: MailAction, mailbox: Mailbox) -> str:
    if act.action == "trash":
        return mailbox.spam_folder or "INBOX"
    src = act.src_folder or "INBOX"
    prefix = (mailbox.control_prefix or "mailguard").strip("/.")
    if src.startswith((prefix + "/", prefix + ".")):  # aus einem Steuerordner -> INBOX
        return "INBOX"
    return src


def load_for(db: Session, owner_id: int, action_id: int) -> MailAction:
    act = db.get(MailAction, action_id)
    if act is None or act.owner_id != owner_id:  # fremde Aktionen gibt es für diesen Benutzer nicht
        raise ValidationError(_("Aktion nicht gefunden."))
    return act


async def undo_action(db: Session, imap: AsyncImap, mailbox: Mailbox, act: MailAction, *, whitelist: bool = False,
                      via: str = "Protokoll") -> UndoResult:
    if act.mailbox_id != mailbox.id or act.owner_id != mailbox.owner_id:
        return UndoResult(False, _("Aktion gehört nicht zu diesem Postfach."))
    if reason := blocker(act):
        return UndoResult(False, reason)
    target = _target(act, mailbox)

    # 1. IMAP: Mail im Zielordner der Aktion suchen und zurückschieben
    await imap.select(act.dst_folder)
    uids = await imap.search_message_id(act.message_id)
    if not uids:
        return UndoResult(False, _("Mail nicht mehr in %(dst_folder)s – schon verschoben oder gelöscht?", dst_folder=act.dst_folder))
    if target != "INBOX" and not await imap.folder_exists(target):
        target = "INBOX"
    await imap.move(uids, target)

    # 2. Datenbank
    now = utcnow()
    act.undone_at = now
    rows = list(db.scalars(select(MovedMail).where(MovedMail.mailbox_id == mailbox.id,
                                                   MovedMail.message_id == act.message_id)))
    for mm in rows if act.action in ("move_spam", "trash") else []:  # Newsletter haben keinen MovedMail-Eintrag
        if act.action == "move_spam":
            mm.rescued_at = mm.rescued_at or now  # nicht erneut verschieben, nicht löschen
        else:
            mm.deleted_at = None  # wieder im Spam, Löschfrist beginnt neu
            mm.moved_at = now
    note, shown = "", ""  # note: Protokolleintrag (gespeichert, Deutsch); shown: Antwort in der Sprache der Anfrage
    if whitelist and act.sender and act.action == "move_spam":
        user = db.get(User, mailbox.owner_id)
        try:
            RuleService(db).add_rule(user, LIST_WHITE, "address", act.sender, comment=f"Rückgängig ({via})")
            note, shown = " Absender auf die Whitelist gesetzt.", " " + _("Absender auf die Whitelist gesetzt.")
        except ValidationError:
            note, shown = " Absender stand schon auf der Whitelist.", " " + _("Absender stand schon auf der Whitelist.")
    label = {"trash": "Löschung", "move_newsletter": "Verschieben in den Newsletter-Ordner"}.get(
        act.action, "Verschieben in den Spam")
    actions.log(db, mailbox.owner_id, "undone", mailbox=mailbox, source=via, sender=act.sender,
                subject=act.subject, rule_label=act.rule_label, action_id=act.id,
                message=f"{label} rückgängig gemacht – zurück in {target}.{note}")
    if act.action == "move_spam":
        bus.publish(MAIL_RESCUED, owner_id=mailbox.owner_id, mailbox_id=mailbox.id, message_id=act.message_id,
                    sender=act.sender, rule_ref=(act.details or {}).get("rule_ref"), rule_label=act.rule_label,
                    folder=target, via="undo")
    log.info("Postfach %s: Aktion %s rückgängig gemacht (%s)", mailbox.id, act.id, via)
    return UndoResult(True, _("Zurück in %(folder)s.", folder=target) + shown, target)
