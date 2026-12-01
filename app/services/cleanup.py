"""Täglicher Aufräumlauf: Mails im Spam-Ordner nach Ablauf der gültigen Frist entfernen.

- Alter ab Verschiebezeitpunkt aus der DB; bei SPAM_DELETE_SCOPE=all für fremd einsortierte
  Mails INTERNALDATE als Fallback
- TRASH_BEFORE_DELETE=true: in den Papierkorb verschieben (der Anbieter leert ihn selbst),
  sonst \\Deleted + UID EXPUNGE – so sind nur die betroffenen Mails berührt
- DELETE_SAFETY_LIMIT: wären mehr Mails betroffen, bricht der Lauf ab und warnt
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.base import utcnow
from app.db.models import MovedMail, Mailbox
from app.events.bus import MAIL_DELETED, SAFETY_LIMIT, bus
from app.imap.manager import AsyncImap
from app.services import actions

log = logging.getLogger(__name__)


@dataclass
class CleanupResult:
    mailbox_id: int
    retention_days: int
    candidates: int = 0
    removed: int = 0
    mode: str = "trash"  # trash | delete
    dry_run: bool = False
    aborted: str | None = None
    skipped: str | None = None


def _to_utc_naive(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.astimezone()  # imapclient liefert lokale Zeit ohne Zeitzone
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


class CleanupService:
    def __init__(self, db: Session, settings: Settings):
        self.db = db
        self.settings = settings

    def retention_label(self, mailbox: Mailbox, days: int) -> str:
        if mailbox.retention_days and mailbox.retention_days < self.settings.spam_retention_days:
            return f"Löschfrist {days} Tage (Postfach)"
        return f"SPAM_RETENTION_DAYS = {days}"

    async def run(self, imap: AsyncImap, mailbox: Mailbox) -> CleanupResult:
        days = self.settings.effective_retention(mailbox.retention_days)
        dry = self.settings.dry_run or bool(mailbox.dry_run)
        res = CleanupResult(mailbox.id, days, dry_run=dry)
        spam = mailbox.spam_folder
        if not spam:
            res.skipped = "kein Spam-Ordner festgelegt"
            return res

        info = await imap.select(spam)
        uids = await imap.all_uids() if info.exists else []
        cutoff = utcnow() - timedelta(days=days)

        moved_rows = list(self.db.scalars(select(MovedMail).where(
            MovedMail.mailbox_id == mailbox.id, MovedMail.deleted_at.is_(None), MovedMail.rescued_at.is_(None))))
        by_id: dict[str, MovedMail] = {}
        for mm in moved_rows:
            if mm.message_id not in by_id or mm.moved_at > by_id[mm.message_id].moved_at:
                by_id[mm.message_id] = mm

        ids = await imap.fetch_message_ids(uids) if uids else {}
        present = set(ids.values())
        targets: list[tuple[int, MovedMail | None]] = []
        for uid, mid in ids.items():
            mm = by_id.get(mid)
            if mm is not None:
                if mm.moved_at < cutoff:
                    targets.append((uid, mm))
        if self.settings.spam_delete_scope == "all":
            foreign = [u for u, mid in ids.items() if mid not in by_id]
            if foreign:
                dates = await imap.fetch_internal_dates(foreign)
                for uid in foreign:
                    d = _to_utc_naive(dates.get(uid))
                    if d is not None and d < cutoff:
                        targets.append((uid, None))

        # Einträge zu Mails, die es im Spam-Ordner nicht mehr gibt (vom Benutzer oder Anbieter gelöscht)
        now = utcnow()
        for mm in moved_rows:
            if mm.moved_at < cutoff and mm.message_id not in present:
                mm.deleted_at = now

        res.candidates = len(targets)
        if not targets:
            self.db.commit()
            return res

        limit = self.settings.delete_safety_limit
        if len(targets) > limit:
            res.aborted = (f"{len(targets)} Mails wären betroffen – mehr als DELETE_SAFETY_LIMIT ({limit}). "
                           "Aufräumen abgebrochen, nichts gelöscht.")
            actions.log(self.db, mailbox.owner_id, "safety_limit", mailbox=mailbox, source="System", level="warning",
                        rule_label=self.retention_label(mailbox, days), message=res.aborted)
            bus.publish(SAFETY_LIMIT, owner_id=mailbox.owner_id, mailbox_id=mailbox.id, count=len(targets),
                        limit=limit, email=mailbox.email)
            log.warning("Postfach %s: %s", mailbox.id, res.aborted)
            self.db.commit()
            return res

        trash = mailbox.trash_folder
        use_trash = self.settings.trash_before_delete and bool(trash) and trash != spam
        res.mode = "trash" if use_trash else "delete"
        if self.settings.trash_before_delete and not use_trash:
            log.info("Postfach %s: kein Papierkorb bekannt – lösche direkt", mailbox.id)
        target_uids = sorted(u for u, _ in targets)

        if not dry:
            if use_trash:
                await imap.move(target_uids, trash)
            else:
                await imap.delete(target_uids)
            res.removed = len(target_uids)
            for uid, mm in targets:
                actions.record_action(self.db, mailbox, "trash" if use_trash else "delete", uid=uid,
                                      message_id=ids.get(uid), src=spam, dst=trash if use_trash else None,
                                      source="System", details={"foreign": mm is None})
                if mm is not None:
                    mm.deleted_at = now

        label = "Papierkorb" if use_trash else "gelöscht"
        msg = f"{len(target_uids)} Mails älter als {days} Tage" + (" (Dry-Run, nichts geändert)" if dry else "")
        actions.log(self.db, mailbox.owner_id, "dry_run" if dry else ("trash" if use_trash else "delete"),
                    mailbox=mailbox, source="System", sender=None, subject="Täglicher Aufräumlauf",
                    rule_label=self.retention_label(mailbox, days), message=f"{msg} – {label}", dry_run=dry)
        if not dry:
            bus.publish(MAIL_DELETED, owner_id=mailbox.owner_id, mailbox_id=mailbox.id, count=len(target_uids),
                        mode=res.mode)
        self.db.commit()
        log.info("Postfach %s: Aufräumen %s – %d Mails (%s)", mailbox.id, "simuliert" if dry else "fertig",
                 len(target_uids), res.mode)
        return res
