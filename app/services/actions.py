"""Aktionen, Protokoll und Trefferzähler festhalten – immer dem Besitzer zugeordnet."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import delete, update
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import LogEntry, MailAction, Mailbox, Rule, Subscription, UserSession
from app.rules.base import Hit

MAX_FIELD = 500


def _clip(value: str | None, n: int = MAX_FIELD) -> str | None:
    if value is None:
        return None
    value = " ".join(str(value).split())
    return value[:n] if value else None


def hit_label(hit: Hit | None) -> str | None:
    if hit is None:
        return None
    return _clip(hit.label)


def log(db: Session, owner_id: int | None, action: str, *, mailbox: Mailbox | None = None, source: str | None = None,
        sender: str | None = None, subject: str | None = None, rule_label: str | None = None,
        message: str | None = None, level: str = "info", dry_run: bool = False,
        action_id: int | None = None) -> LogEntry:
    entry = LogEntry(
        owner_id=owner_id,
        mailbox_id=mailbox.id if mailbox is not None and mailbox.id and mailbox.id > 0 else None,
        action=action,
        source=source,
        sender=_clip(sender),
        subject=_clip(subject),
        rule_label=_clip(rule_label),
        message=_clip(message, 2000),
        level=level,
        dry_run=dry_run,
        action_id=action_id,
    )
    db.add(entry)
    return entry


def record_action(db: Session, mailbox: Mailbox, action: str, *, uid: int | None = None,
                  message_id: str | None = None, src: str | None = None, dst: str | None = None,
                  sender: str | None = None, subject: str | None = None, hit: Hit | None = None,
                  source: str | None = None, dry_run: bool = False, details: dict | None = None) -> MailAction:
    a = MailAction(
        owner_id=mailbox.owner_id,
        mailbox_id=mailbox.id,
        action=action,
        uid=uid,
        message_id=_clip(message_id, 998),
        src_folder=src,
        dst_folder=dst,
        sender=_clip(sender),
        subject=_clip(subject),
        rule_id=hit.rule_id if hit else None,
        rule_label=hit_label(hit),
        source=source or (hit.source_label if hit else None),
        dry_run=dry_run,
        details={**(details or {}), **({"rule_ref": hit.ref} if hit else {})} or None,
    )
    db.add(a)
    db.flush()
    return a


def count_hits(db: Session, hits: list[Hit]) -> None:
    """Treffer- und Zeitstempel-Zähler der beteiligten Regeln und Abos fortschreiben."""
    now = utcnow()
    rule_ids = {h.rule_id for h in hits if h.rule_id}
    sub_ids = {int(h.ref.split(":")[1]) for h in hits if h.ref.startswith("sub:")}
    if rule_ids:
        db.execute(update(Rule).where(Rule.id.in_(rule_ids)).values(hits=Rule.hits + 1, last_hit_at=now))
    if sub_ids:
        db.execute(update(Subscription).where(Subscription.id.in_(sub_ids))
                   .values(hits=Subscription.hits + 1, last_hit_at=now))


def purge_old(db: Session, log_retention_days: int) -> dict[str, int]:
    """Protokoll und alte Aktionen nach LOG_RETENTION_DAYS entfernen, abgelaufene Sessions löschen."""
    cutoff = utcnow() - timedelta(days=log_retention_days)
    n_log = db.execute(delete(LogEntry).where(LogEntry.created_at < cutoff)).rowcount or 0
    n_act = db.execute(delete(MailAction).where(MailAction.created_at < cutoff)).rowcount or 0
    n_sess = db.execute(delete(UserSession).where(UserSession.expires_at < utcnow())).rowcount or 0
    return {"log": n_log, "actions": n_act, "sessions": n_sess}
