"""Admin-Protokoll: Änderungen an Benutzern und globalen Einstellungen automatisch festhalten.

Ein Flush-Hook der Datenbank-Session erkennt Anlegen, Ändern und Löschen der überwachten Objekte –
so wird keine Admin-Aktion vergessen, auch keine künftige. Wer handelt, steht in ``session.info`` der
Anfrage-Session (gesetzt beim Auflösen des angemeldeten Benutzers; eine Kontextvariable ginge in
FastAPIs Threadpool verloren). Hintergrundjobs (eigene Sessions ohne Benutzer) und
reine Zähler/Zeitstempel werden nicht protokolliert, geheime Werte nur als „geändert“.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import event, inspect, select
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import AuditEntry, Brand, Dnsbl, HeuristicConfig, Rule, Subscription, SystemSetting, User
from app.i18n import N_


@dataclass(frozen=True)
class Actor:
    id: int
    name: str
    is_admin: bool


ACTOR_KEY = "audit_actor"
SECRET = "geändert"
# Felder, die das System selbst fortschreibt (Zähler, Zeitstempel, Status) – keine Admin-Änderung
IGNORED = {
    "created_at", "hits", "last_hit_at", "last_login_at", "failed_logins", "totp_last_step", "totp_recovery",
    "digest_sent_at", "etag", "last_modified", "last_fetch_at", "last_success_at", "entry_count", "status",
    "status_reason", "consecutive_errors", "queries", "errors", "last_response_ms", "paused_reason", "locked_until",
}
SECRETS = {"password_hash", "totp_secret_enc", "apprise_url_enc", "key_enc", "oidc_sub", "auth_enc"}
TYPE_LABELS = {"User": N_("Benutzer"), "Rule": N_("Globale Regel"), "Brand": N_("Marke"), "HeuristicConfig": N_("Heuristik"),
               "Subscription": N_("Globales Abo"), "Dnsbl": N_("Globale DNSBL"), "SystemSetting": N_("Einstellung")}


def set_actor(db: Session, user: User | None) -> None:
    if user is None:
        db.info.pop(ACTOR_KEY, None)
    else:
        db.info[ACTOR_KEY] = Actor(user.id, user.username, user.is_admin)


def _watched(obj: Any, actor: Actor) -> bool:
    if isinstance(obj, User):
        # Eigene Profiländerungen (Passwort, 2FA, Benachrichtigungen) sind keine Verwaltung
        return actor.is_admin and obj.id != actor.id
    if isinstance(obj, (Rule, Brand, Subscription, Dnsbl)):
        return obj.owner_id is None  # nur globale Objekte
    return isinstance(obj, (HeuristicConfig, SystemSetting))


def _label(obj: Any) -> str:
    if isinstance(obj, User):
        return obj.username
    if isinstance(obj, Rule):
        head = f"{obj.header_name}: " if obj.header_name else ""
        return f"{'Blacklist' if obj.kind == 'black' else 'Whitelist'} · {obj.type} · {head}{obj.value}"
    if isinstance(obj, HeuristicConfig):
        return obj.key
    if isinstance(obj, SystemSetting):
        return obj.key
    return getattr(obj, "name", None) or str(getattr(obj, "id", ""))


def _plain(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat(timespec="seconds")
    try:
        json.dumps(value)
        return value
    except (TypeError, ValueError):
        return str(value)


def _changes(obj: Any, operation: str) -> dict[str, Any] | None:
    state = inspect(obj)
    out: dict[str, Any] = {}
    for attr in state.mapper.column_attrs:
        key = attr.key
        if key in IGNORED or key == "id":
            continue
        hist = state.attrs[key].history
        if operation == "update":
            if not hist.has_changes():
                continue
            old = hist.deleted[0] if hist.deleted else None
            new = hist.added[0] if hist.added else None
            if old == new:
                continue
            out[key] = SECRET if key in SECRETS else [_plain(old), _plain(new)]
        elif operation == "create":
            value = getattr(obj, key)
            if value in (None, "", [], {}):
                continue
            out[key] = SECRET if key in SECRETS else _plain(value)
    return out or None


def _object_id(obj: Any) -> str | None:
    ident = inspect(obj).identity
    if ident:
        return ",".join(str(i) for i in ident)
    pk = getattr(obj, "id", None) or getattr(obj, "key", None)
    return str(pk) if pk is not None else None


@event.listens_for(Session, "before_flush")
def _before_flush(session: Session, _ctx, _instances) -> None:
    actor = session.info.get(ACTOR_KEY)
    if actor is None:
        return
    pending = session.info.setdefault("audit_pending", [])
    for obj in session.new:
        if _watched(obj, actor):
            pending.append(("create", obj, None, None))
    for obj in session.dirty:
        if _watched(obj, actor) and session.is_modified(obj, include_collections=False):
            changes = _changes(obj, "update")
            if changes:
                pending.append(("update", obj, changes, None))
    for obj in session.deleted:
        if _watched(obj, actor):
            pending.append(("delete", obj, None, (_object_id(obj), _label(obj))))


@event.listens_for(Session, "after_flush")
def _after_flush(session: Session, _ctx) -> None:
    pending = session.info.pop("audit_pending", None)
    actor = session.info.get(ACTOR_KEY)
    if not pending or actor is None:
        return
    now = utcnow()
    rows = []
    for operation, obj, changes, gone in pending:
        if operation == "create":
            changes = _changes(obj, "create")
        obj_id, label = gone if gone else (_object_id(obj), _label(obj))
        rows.append({"created_at": now, "actor_id": actor.id, "actor_name": actor.name, "operation": operation,
                     "object_type": type(obj).__name__, "object_id": obj_id, "object_label": (label or "")[:500],
                     "changes": changes})
    # direkt über die Verbindung: keine neuen Objekte in der laufenden Flush-Runde
    session.connection().execute(AuditEntry.__table__.insert(), rows)


@event.listens_for(Session, "after_rollback")
def _after_rollback(session: Session) -> None:
    session.info.pop("audit_pending", None)


# ------------------------------------------------------------------ Lesen

PER_PAGE = 50


def query(db: Session, object_type: str | None = None, actor_id: int | None = None, page: int = 1
          ) -> tuple[list[AuditEntry], int]:
    from sqlalchemy import func

    q = select(AuditEntry)
    if object_type:
        q = q.where(AuditEntry.object_type == object_type)
    if actor_id:
        q = q.where(AuditEntry.actor_id == actor_id)
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = list(db.scalars(q.order_by(AuditEntry.created_at.desc(), AuditEntry.id.desc())
                           .offset((max(1, page) - 1) * PER_PAGE).limit(PER_PAGE)))
    return rows, total


def actors(db: Session) -> list[tuple[int, str]]:
    return [(i, n) for i, n in db.execute(select(AuditEntry.actor_id, AuditEntry.actor_name)
                                          .where(AuditEntry.actor_id.is_not(None)).distinct())]
