"""Protokoll lesen – filterbar nach Postfach, Aktion, Quelle und Zeitraum, immer nur eigene Einträge."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.models import LogEntry, Mailbox, User

PER_PAGE = 50


@dataclass
class LogFilter:
    mailbox_id: int | None = None
    action: str | None = None
    source: str | None = None
    date_from: date | None = None
    date_to: date | None = None
    search: str | None = None
    page: int = 1


def _utc(d: date, settings: Settings, end: bool = False) -> datetime:
    tz = ZoneInfo(settings.tz)
    dt = datetime.combine(d + timedelta(days=1) if end else d, time.min, tzinfo=tz)
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def query(db: Session, settings: Settings, user: User, f: LogFilter) -> tuple[list[LogEntry], int]:
    q = select(LogEntry).where(LogEntry.owner_id == user.id)
    if f.mailbox_id:
        # nur eigene Postfächer – fremde IDs ergeben schlicht keine Treffer
        q = q.where(LogEntry.mailbox_id == f.mailbox_id)
    if f.action:
        q = q.where(LogEntry.action == f.action)
    if f.source:
        q = q.where(LogEntry.source == f.source)
    if f.date_from:
        q = q.where(LogEntry.created_at >= _utc(f.date_from, settings))
    if f.date_to:
        q = q.where(LogEntry.created_at < _utc(f.date_to, settings, end=True))
    if f.search:
        like = f"%{f.search.strip().lower()}%"
        q = q.where(func.lower(func.coalesce(LogEntry.sender, "") + " " + func.coalesce(LogEntry.subject, "") + " "
                               + func.coalesce(LogEntry.rule_label, "")).like(like))
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    page = max(1, f.page)
    rows = db.scalars(q.order_by(LogEntry.created_at.desc(), LogEntry.id.desc())
                      .limit(PER_PAGE).offset((page - 1) * PER_PAGE))
    return list(rows), total


def facets(db: Session, user: User) -> dict[str, list]:
    return {
        "mailboxes": list(db.execute(select(Mailbox.id, Mailbox.email).where(Mailbox.owner_id == user.id)).all()),
        "actions": [a for (a,) in db.execute(select(LogEntry.action).where(LogEntry.owner_id == user.id).distinct())],
        "sources": [s for (s,) in db.execute(select(LogEntry.source).where(
            LogEntry.owner_id == user.id, LogEntry.source.is_not(None)).distinct())],
    }
