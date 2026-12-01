"""Lernen aus dem, was der Benutzer selbst mit Mails macht.

- Zurückgeholt: Eine von mailguard verschobene Mail taucht wieder in der INBOX auf
  -> Absender als Whitelist-Kandidat, die Regel, die gegriffen hat, wird genannt
- Selbst in den Spam verschoben: Eine Mail taucht neu im Spam-Ordner auf, stammt nicht von
  mailguard und wurde schon VOR dem letzten Lauf empfangen – sie lag also beim letzten Lauf
  noch woanders. (Vom Anbieter-Spamfilter direkt einsortierte Mails sind jünger und zählen nicht.)
  -> Absender als Blacklist-Kandidat
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import LIST_BLACK, LIST_WHITE, FolderState, Mailbox, MovedMail, User
from app.imap.connection import KEYWORD
from app.imap.manager import AsyncImap
from app.learning.sent import own_addresses
from app.rules.message import parse_headers
from app.services.suggestions import SuggestionService

log = logging.getLogger(__name__)

MAX_PER_RUN = 500


@dataclass
class SpamObservation:
    new: int = 0
    user_moved: int = 0
    baseline: bool = False


def suggest_rescue(db: Session, mailbox: Mailbox, sender: str, rule_ref: str | None, rule_label: str | None) -> None:
    if not sender:
        return
    detail = "Aus dem Spam zurückgeholt."
    if rule_label:
        detail += f" Gegriffen hat: {rule_label}."
        if rule_ref and not rule_ref.startswith("control:"):
            detail += " Regel für diesen Absender deaktivieren?"
    SuggestionService(db).add(mailbox.owner_id, LIST_WHITE, sender, "rescued", rule_ref=rule_ref,
                              rule_label=rule_label, mailbox_id=mailbox.id, detail=detail)


def _utc_naive(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.astimezone()
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


async def observe_spam_folder(db: Session, imap: AsyncImap, mailbox: Mailbox, user: User,
                              previous_run_at: datetime | None) -> SpamObservation:
    res = SpamObservation()
    folder = mailbox.spam_folder
    if not folder:
        return res
    info = await imap.select(folder, readonly=True)
    state = db.scalar(select(FolderState).where(FolderState.mailbox_id == mailbox.id, FolderState.folder == folder))
    if state is None or state.uidvalidity != info.uidvalidity or previous_run_at is None:
        uids = await imap.all_uids() if info.exists else []
        if state is None:
            state = FolderState(mailbox_id=mailbox.id, folder=folder)
            db.add(state)
        state.uidvalidity = info.uidvalidity
        state.last_uid = max(uids) if uids else max(0, (info.uidnext or 1) - 1)
        res.baseline = True
        return res

    uids = (await imap.uids_after(state.last_uid))[:MAX_PER_RUN]
    if not uids:
        return res
    res.new = len(uids)
    headers = await imap.fetch_headers(uids)
    msgs = [(h, parse_headers(h.header, uid=h.uid, folder=folder)) for h in headers]
    ids = [m.message_id for _, m in msgs if m.message_id]
    ours = set(db.scalars(select(MovedMail.message_id).where(MovedMail.mailbox_id == mailbox.id,
                                                             MovedMail.message_id.in_(ids)))) if ids else set()
    own = own_addresses(db, user)
    suggestions = SuggestionService(db)
    for h, msg in msgs:
        if KEYWORD in h.flags or (msg.message_id and msg.message_id in ours):
            continue  # von mailguard verschoben
        received = _utc_naive(h.internal_date)
        if received is None or received >= previous_run_at:
            continue  # frisch zugestellt (z. B. Spamfilter des Anbieters)
        if not msg.from_addr or msg.from_addr in own:
            continue
        res.user_moved += 1
        suggestions.add(user.id, LIST_BLACK, msg.from_addr, "user_spam", mailbox_id=mailbox.id,
                        detail_template="{n}× von dir selbst in den Spam verschoben (" + mailbox.email + ")")
    state.last_uid = max(state.last_uid or 0, max(uids))
    if res.user_moved:
        log.info("Postfach %s: %d Mails vom Benutzer in den Spam verschoben", mailbox.id, res.user_moved)
    return res
