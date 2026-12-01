"""Mandantentrennung: jede Abfrage auf Benutzerdaten läuft hierüber.

- `owned()`   – nur eigene Datensätze (owner_id == user.id)
- `visible()` – eigene + globale (owner_id IS NULL), z. B. für Listen, Abos, DNSBLs
- `get_owned()` / `get_visible()` – Einzelzugriff; fremde IDs ergeben NotFound (nicht 403),
  damit sich nicht einmal die Existenz fremder Datensätze erraten lässt.

Admins bekommen hier KEINE Sonderrechte auf fremde Postfächer – Admin-Funktionen arbeiten
nur mit globalen Daten (owner_id IS NULL) und aggregierten Kennzahlen.
"""
from __future__ import annotations

from typing import Any, TypeVar

from sqlalchemy import Select, or_, select
from sqlalchemy.orm import Session

from app.db.models import User

T = TypeVar("T")


class NotFound(Exception):
    pass


class Forbidden(Exception):
    pass


def _owner_col(model: Any):
    col = getattr(model, "owner_id", None)
    if col is None:
        raise TypeError(f"{model.__name__} hat kein owner_id")
    return col


def owned(model: type[T], user: User) -> Select[tuple[T]]:
    return select(model).where(_owner_col(model) == user.id)


def visible(model: type[T], user: User) -> Select[tuple[T]]:
    col = _owner_col(model)
    return select(model).where(or_(col == user.id, col.is_(None)))


def global_only(model: type[T]) -> Select[tuple[T]]:
    return select(model).where(_owner_col(model).is_(None))


def get_owned(session: Session, model: type[T], obj_id: Any, user: User) -> T:
    try:
        obj_id = int(obj_id)
    except (TypeError, ValueError):
        raise NotFound() from None
    obj = session.scalar(owned(model, user).where(model.id == obj_id))  # type: ignore[attr-defined]
    if obj is None:
        raise NotFound()
    return obj


def get_visible(session: Session, model: type[T], obj_id: Any, user: User) -> T:
    try:
        obj_id = int(obj_id)
    except (TypeError, ValueError):
        raise NotFound() from None
    obj = session.scalar(visible(model, user).where(model.id == obj_id))  # type: ignore[attr-defined]
    if obj is None:
        raise NotFound()
    return obj


def get_editable(session: Session, model: type[T], obj_id: Any, user: User) -> T:
    """Eigene Datensätze; globale nur für Admins."""
    obj = get_visible(session, model, obj_id, user)
    if getattr(obj, "owner_id") is None and not user.is_admin:
        raise Forbidden()
    return obj
