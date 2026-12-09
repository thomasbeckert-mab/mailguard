"""Kennzahlen für Dashboard und Admin (immer auf den Besitzer beschränkt)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.base import utcnow
from app.db.models import LogEntry, Mailbox, MovedMail, User
from app.i18n import _


def local_day_start_utc(settings: Settings, days_ago: int = 0) -> datetime:
    tz = ZoneInfo(settings.tz)
    now_local = datetime.now(timezone.utc).astimezone(tz)
    start = now_local.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days_ago)
    return start.astimezone(timezone.utc).replace(tzinfo=None)


@dataclass
class MailboxRow:
    mailbox: Mailbox
    hits_today: int  # wirklich verschoben – zählt wie die Kachel "Heute in Spam verschoben"
    retention: int
    dry_today: int = 0  # Treffer im Dry-Run (nichts verschoben), getrennt ausgewiesen


@dataclass
class Dashboard:
    today: int = 0
    yesterday: int = 0
    week: int = 0
    week_by_source: dict[str, int] = field(default_factory=dict)
    deletions_24h: int = 0
    deletion_mode: str = "trash"
    problems: list[str] = field(default_factory=list)
    mailboxes: list[MailboxRow] = field(default_factory=list)
    recent: list[LogEntry] = field(default_factory=list)
    last_run: datetime | None = None

    @property
    def today_delta(self) -> int:
        return self.today - self.yesterday

    @property
    def week_note(self) -> str:
        dnsbl = self.week_by_source.get("DNSBL", 0)
        heur = self.week_by_source.get("Heuristik", 0)
        parts = []
        if dnsbl:
            parts.append(_("%(n)s per DNSBL", n=dnsbl))
        if heur:
            parts.append(_("%(n)s per Heuristik", n=heur))
        return _("davon %(parts)s", parts=", ".join(parts)) if parts else _("aus Listen und Regeln")


def _moves(db: Session, owner_id: int, since: datetime, until: datetime | None = None):
    q = select(func.count(LogEntry.id)).where(LogEntry.owner_id == owner_id, LogEntry.action == "move_spam",
                                               LogEntry.dry_run.is_(False), LogEntry.created_at >= since)
    if until is not None:
        q = q.where(LogEntry.created_at < until)
    return db.scalar(q) or 0


def dashboard(db: Session, settings: Settings, user: User) -> Dashboard:
    d = Dashboard()
    today = local_day_start_utc(settings)
    yesterday = local_day_start_utc(settings, 1)
    week = local_day_start_utc(settings, 6)
    d.today = _moves(db, user.id, today)
    d.yesterday = _moves(db, user.id, yesterday, today)
    d.week = _moves(db, user.id, week)
    d.week_by_source = dict(db.execute(
        select(LogEntry.source, func.count(LogEntry.id)).where(
            LogEntry.owner_id == user.id, LogEntry.action == "move_spam", LogEntry.dry_run.is_(False),
            LogEntry.created_at >= week).group_by(LogEntry.source)).all())

    boxes = list(db.scalars(select(Mailbox).where(Mailbox.owner_id == user.id).order_by(Mailbox.created_at)))
    hits = dict(db.execute(
        select(LogEntry.mailbox_id, func.count(LogEntry.id)).where(
            LogEntry.owner_id == user.id, LogEntry.action == "move_spam", LogEntry.dry_run.is_(False),
            LogEntry.created_at >= today).group_by(LogEntry.mailbox_id)
    ).all())
    dry_hits = dict(db.execute(
        select(LogEntry.mailbox_id, func.count(LogEntry.id)).where(
            LogEntry.owner_id == user.id, LogEntry.action == "dry_run", LogEntry.created_at >= today,
            LogEntry.source != "System")  # nicht der Aufräumlauf im Dry-Run
        .group_by(LogEntry.mailbox_id)
    ).all())
    now = utcnow()
    for mb in boxes:
        days = settings.effective_retention(mb.retention_days)
        d.mailboxes.append(MailboxRow(mb, hits.get(mb.id, 0), days, dry_hits.get(mb.id, 0)))
        # Löschung in den nächsten 24 h: Frist läuft bis morgen ab (inkl. schon fälliger Mails)
        due_before = now - timedelta(days=days) + timedelta(hours=24)
        d.deletions_24h += db.scalar(select(func.count(MovedMail.id)).where(
            MovedMail.mailbox_id == mb.id, MovedMail.deleted_at.is_(None), MovedMail.rescued_at.is_(None),
            MovedMail.moved_at < due_before)) or 0
        if mb.status == "reauth":
            d.problems.append(_("%(email)s: neu anmelden erforderlich", email=mb.email))
        elif mb.status == "error":
            d.problems.append(f"{mb.email}: {mb.last_error or _('Fehler')}")
        if mb.last_run_at and (d.last_run is None or mb.last_run_at > d.last_run):
            d.last_run = mb.last_run_at
    d.deletion_mode = "trash" if settings.trash_before_delete else "delete"
    d.recent = list(db.scalars(select(LogEntry).where(LogEntry.owner_id == user.id)
                               .order_by(LogEntry.created_at.desc(), LogEntry.id.desc()).limit(8)))
    return d
