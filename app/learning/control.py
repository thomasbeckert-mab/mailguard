"""Steuerung über Ordner im Postfach.

- mailguard legt je Postfach "<Präfix>/Blacklist" und "<Präfix>/Whitelist" an (Name anpassbar, abschaltbar)
- Mail in Blacklist-Ordner -> Absender auf die persönliche Blacklist, Mail in den Spam-Ordner
- Mail in Whitelist-Ordner -> Absender auf die persönliche Whitelist, Mail in die INBOX
- wahlweise Adresse oder ganze Domain (Einstellung je Postfach, Standard Adresse)
- jede Aktion im Protokoll mit Quelle "Steuerordner"
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import LIST_BLACK, LIST_WHITE, Mailbox, MovedMail, Rule, User
from app.events.bus import MAIL_MOVED, MAIL_RESCUED, RULE_CHANGED, bus
from app.imap.folders import control_folder_names
from app.imap.manager import AsyncImap
from app.rules.message import parse_headers
from app.services import actions
from app.services.errors import ValidationError
from app.services.rules import RuleService
from app.services.suggestions import SuggestionService

log = logging.getLogger(__name__)

MAX_PER_RUN = 200
DOMAIN_SUGGESTION_AFTER = 3  # so viele Adressen derselben Domain -> ganze Domain vorschlagen
SOURCE = "Steuerordner"


@dataclass
class ControlResult:
    created: list[str] = field(default_factory=list)
    blacklisted: int = 0
    whitelisted: int = 0
    skipped: int = 0
    new_black_rule_ids: list[int] = field(default_factory=list)  # für die rückwirkende Prüfung


async def _delimiter(imap: AsyncImap) -> str:
    folders = await imap.list_folders()
    for f in folders:
        if f.delimiter:
            return f.delimiter
    return "/"


async def process_control_folders(db: Session, imap: AsyncImap, mailbox: Mailbox, user: User) -> ControlResult:
    res = ControlResult()
    if not mailbox.control_folders:
        return res
    black_folder, white_folder = control_folder_names(mailbox.control_prefix, await _delimiter(imap))
    for name in (black_folder, white_folder):
        if await imap.ensure_folder(name):
            res.created.append(name)
            actions.log(db, user.id, "folder_created", mailbox=mailbox, source=SOURCE,
                        message=f"Steuerordner {name} angelegt")
            db.commit()  # sofort festhalten – nicht über die folgenden IMAP-Wartezeiten offen halten
    await _handle(db, imap, mailbox, user, black_folder, LIST_BLACK, res)
    await _handle(db, imap, mailbox, user, white_folder, LIST_WHITE, res)
    return res


async def _handle(db: Session, imap: AsyncImap, mailbox: Mailbox, user: User, folder: str, kind: str,
                  res: ControlResult) -> None:
    info = await imap.select(folder)
    if not info.exists:
        return
    target = mailbox.spam_folder if kind == LIST_BLACK else "INBOX"
    if not target:
        actions.log(db, user.id, "error", mailbox=mailbox, source=SOURCE, level="error",
                    message=f"{folder}: kein Spam-Ordner festgelegt – Mails bleiben liegen")
        return
    uids = (await imap.all_uids())[:MAX_PER_RUN]
    headers = await imap.fetch_headers(uids)
    rules = RuleService(db)
    mode = mailbox.control_mode or "address"
    moved_uids: list[int] = []
    learned: dict[str, dict] = {}  # je Wert eine Protokollzeile pro Lauf – nicht eine je Mail
    for h in headers:
        msg = parse_headers(h.header, uid=h.uid, folder=folder)
        value = msg.from_domain if mode == "domain" else msg.from_addr
        if not value:
            res.skipped += 1
            moved_uids.append(h.uid)  # trotzdem zurückverschieben, nichts gelernt
            continue
        entry = learned.get(value.lower())
        if entry is None:
            added = False
            try:
                rule = rules.add_rule(user, kind, "domain" if mode == "domain" else "address", value,
                                      source="control", comment=f"aus {folder}", publish=False)
                added = True
                if kind == LIST_BLACK:
                    res.new_black_rule_ids.append(rule.id)
            except ValidationError:
                pass  # schon vorhanden – kein zweiter Eintrag
            _forget_opposite(db, user, kind, value, mode)
            entry = learned[value.lower()] = {"value": value, "added": added, "sender": msg.from_addr,
                                              "subject": msg.subject, "count": 0}
        entry["count"] += 1
        moved_uids.append(h.uid)
        label = f"Ordner {folder}"
        if kind == LIST_BLACK:
            res.blacklisted += 1
            act = actions.record_action(db, mailbox, "move_spam", uid=h.uid, message_id=msg.message_id, src=folder,
                                        dst=target, sender=msg.from_addr, subject=msg.subject, source=SOURCE,
                                        details={"rule_ref": "control:black"})
            db.add(MovedMail(owner_id=user.id, mailbox_id=mailbox.id,
                             message_id=msg.message_id or f"<uid-{h.uid}@{folder}>", sender=msg.from_addr,
                             rule_label=label, rule_ref="control:black", action_id=act.id))
            bus.publish(MAIL_MOVED, owner_id=user.id, mailbox_id=mailbox.id, message_id=msg.message_id,
                        sender=msg.from_addr, rule_ref="control:black", source=SOURCE)
            if mode == "address" and msg.from_domain:
                _maybe_suggest_domain(db, user, mailbox, msg.from_domain, folder)
        else:
            res.whitelisted += 1
            actions.record_action(db, mailbox, "move_inbox", uid=h.uid, message_id=msg.message_id, src=folder,
                                  dst=target, sender=msg.from_addr, subject=msg.subject, source=SOURCE,
                                  details={"rule_ref": "control:white"})
            _mark_rescued(db, mailbox, msg.message_id, msg.from_addr)

    for e in learned.values():
        more = f" · {e['count']} Mails" if e["count"] > 1 else ""
        actions.log(db, user.id, "learned", mailbox=mailbox, source=SOURCE, sender=e["sender"],
                    subject=e["subject"] if e["count"] == 1 else f"{e['subject']} (+{e['count'] - 1} weitere)",
                    rule_label=f"Ordner {folder}",
                    message=f"{'Blacklist' if kind == LIST_BLACK else 'Whitelist'}: {e['value']}{more}"
                            + ("" if e["added"] else " (war schon eingetragen)"))

    if moved_uids:
        if kind == LIST_BLACK:
            await imap.add_keyword(moved_uids)
        await imap.move(moved_uids, target)
        bus.publish(RULE_CHANGED, owner_id=user.id, control=kind)
        log.info("Postfach %s: %d Mails aus %s gelernt", mailbox.id, len(moved_uids), folder)


def _forget_opposite(db: Session, user: User, kind: str, value: str, mode: str) -> None:
    """Wer bewusst whitelistet, will die eigene Blacklist-Regel für denselben Wert nicht mehr (und umgekehrt)."""
    other = LIST_WHITE if kind == LIST_BLACK else LIST_BLACK
    for rule in db.scalars(select(Rule).where(
            Rule.owner_id == user.id, Rule.kind == other, Rule.type == ("domain" if mode == "domain" else "address"),
            func.lower(Rule.value) == value.lower(), Rule.enabled.is_(True))):
        rule.enabled = False


def _mark_rescued(db: Session, mailbox: Mailbox, message_id: str, sender: str) -> None:
    if not message_id:
        return
    for mm in db.scalars(select(MovedMail).where(MovedMail.mailbox_id == mailbox.id,
                                                 MovedMail.message_id == message_id,
                                                 MovedMail.rescued_at.is_(None), MovedMail.deleted_at.is_(None))):
        mm.rescued_at = utcnow()
        bus.publish(MAIL_RESCUED, owner_id=mailbox.owner_id, mailbox_id=mailbox.id, message_id=message_id,
                    sender=sender, rule_ref=mm.rule_ref, rule_label=mm.rule_label, folder="INBOX", via="control")


def _maybe_suggest_domain(db: Session, user: User, mailbox: Mailbox, domain: str, folder: str) -> None:
    n = db.scalar(select(func.count(MovedMail.id)).where(  # autoflush: zählt die gerade erfasste Mail mit
        MovedMail.owner_id == user.id, MovedMail.rule_ref == "control:black",
        func.lower(MovedMail.sender).like(f"%@{domain.lower()}"))) or 0
    if n >= DOMAIN_SUGGESTION_AFTER:
        SuggestionService(db).add(user.id, LIST_BLACK, domain, "control_domain", value_type="domain",
                                  mailbox_id=mailbox.id,
                                  detail=f"Ganze Domain: {n} Mails in {folder} abgelegt")
