"""Automatische Whitelist aus dem Gesendet-Ordner.

- Erster Lauf: Gesendet-Ordner der letzten 24 Monate, danach nur neue Mails
- Alle Empfänger (To, Cc) kommen auf die persönliche Whitelist, Quelle "Gesendet"
- Eigene Adressen werden nicht aufgenommen; Adressen auf einer Blacklist ebenfalls nicht –
  sie werden stattdessen als Konflikt-Vorschlag angezeigt
"""
from __future__ import annotations

import email
import logging
from dataclasses import dataclass
from datetime import date, timedelta
from email.policy import compat32
from email.utils import getaddresses

from sqlalchemy import func, insert, select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import LIST_WHITE, FolderState, Mailbox, Rule, User
from app.events.bus import RULE_CHANGED, bus
from app.imap.manager import AsyncImap
from app.rules.engine import L_GLOBAL_BLACK, L_PERSONAL_BLACK, RuleEngine
from app.rules.loader import context_for, ruleset_cache
from app.rules.message import normalize_address, parse_headers
from app.services import actions
from app.services.rules import RuleService
from app.services.suggestions import SuggestionService

log = logging.getLogger(__name__)

INITIAL_MONTHS = 24
MAX_INITIAL = 20000
MAX_PER_RUN = 2000


@dataclass
class SentResult:
    scanned: int = 0
    added: int = 0
    conflicts: int = 0
    initial: bool = False


def sent_label(mailbox: Mailbox) -> str:
    return f"Gesendet: {mailbox.email}"


def learned_count(db: Session, mailbox: Mailbox) -> int:
    return db.scalar(select(func.count(Rule.id)).where(
        Rule.owner_id == mailbox.owner_id, Rule.source == "sent", Rule.comment == sent_label(mailbox))) or 0


def _addresses(raw: bytes) -> tuple[set[str], set[str]]:
    """(Empfänger, Absender) aus den Header-Feldern einer gesendeten Mail."""
    msg = email.message_from_bytes(raw, policy=compat32)
    recipients = {normalize_address(a) for _, a in getaddresses(msg.get_all("To", []) + msg.get_all("Cc", []))}
    senders = {normalize_address(a) for _, a in getaddresses(msg.get_all("From", []))}
    recipients.discard("")
    senders.discard("")
    return recipients, senders


def own_addresses(db: Session, user: User) -> set[str]:
    return {e.lower() for e in db.scalars(select(Mailbox.email).where(Mailbox.owner_id == user.id))}


async def learn_from_sent(db: Session, imap: AsyncImap, mailbox: Mailbox, user: User) -> SentResult:
    res = SentResult()
    folder = mailbox.sent_folder
    if not mailbox.learn_sent or not folder:
        return res
    info = await imap.select(folder, readonly=True)
    state = db.scalar(select(FolderState).where(FolderState.mailbox_id == mailbox.id, FolderState.folder == folder))
    if state is None or state.uidvalidity != info.uidvalidity or not mailbox.sent_initial_done:
        since = date.today() - timedelta(days=INITIAL_MONTHS * 31)
        uids = (await imap.uids_since(since))[-MAX_INITIAL:] if info.exists else []
        res.initial = True
        if state is None:
            state = FolderState(mailbox_id=mailbox.id, folder=folder)
            db.add(state)
        state.uidvalidity = info.uidvalidity
    else:
        uids = (await imap.uids_after(state.last_uid))[:MAX_PER_RUN]
    if not uids:
        if res.initial:
            mailbox.sent_initial_done = True
            state.last_uid = max(state.last_uid or 0, (info.uidnext or 1) - 1)
        return res

    fields = await imap.fetch_header_fields(uids, ("FROM", "TO", "CC"))
    res.scanned = len(fields)
    recipients: set[str] = set()
    own = own_addresses(db, user)
    for raw in fields.values():
        r, s = _addresses(raw)
        recipients |= r
        own |= s  # Absender gesendeter Mails sind eigene Adressen (auch Aliase)
    recipients -= own

    existing = {v.lower() for v in db.scalars(select(Rule.value).where(
        Rule.owner_id == user.id, Rule.kind == LIST_WHITE, Rule.type == "address"))}
    candidates = sorted(a for a in recipients if a not in existing)

    if candidates:
        ruleset = ruleset_cache.get(db, user)
        engine = RuleEngine(ruleset)
        ctx = context_for(mailbox, ruleset)
        white_list = RuleService(db).get_list(user, LIST_WHITE)
        suggestions = SuggestionService(db)
        rows = []
        now = utcnow()
        for addr in candidates:
            ev = engine.evaluate(parse_headers(f"From: {addr}\n\n".encode()), ctx)
            black = [h for h in ev.hits if h.layer in (L_PERSONAL_BLACK, L_GLOBAL_BLACK)]
            if black:
                res.conflicts += 1
                h = black[0]
                suggestions.add(user.id, LIST_WHITE, addr, "conflict", rule_ref=h.ref, rule_label=h.label,
                                mailbox_id=mailbox.id,
                                detail=f"Du hast an diese Adresse geschrieben, sie steht aber auf: {h.label} "
                                       f"({h.source_label}).")
                continue
            rows.append({"list_id": white_list.id, "owner_id": user.id, "kind": LIST_WHITE, "type": "address",
                         "value": addr, "source": "sent", "comment": sent_label(mailbox), "enabled": True,
                         "hits": 0, "created_at": now})
        for start in range(0, len(rows), 5000):
            db.execute(insert(Rule), rows[start : start + 5000])
        res.added = len(rows)
        if rows:
            bus.publish(RULE_CHANGED, owner_id=user.id, learned=len(rows))
            actions.log(db, user.id, "learned", mailbox=mailbox, source="Gesendet",
                        rule_label=f"Ordner {folder}",
                        message=f"{len(rows)} Empfänger auf die Whitelist übernommen"
                                + (" (erster Lauf, 24 Monate)" if res.initial else ""))

    state.last_uid = max(state.last_uid or 0, max(uids))
    if res.initial:
        mailbox.sent_initial_done = True
    log.info("Postfach %s: Gesendet ausgewertet – %d Mails, %d neue Kontakte, %d Konflikte",
             mailbox.id, res.scanned, res.added, res.conflicts)
    return res
