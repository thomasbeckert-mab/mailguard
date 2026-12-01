"""Mitgelieferte Startdaten (idempotent): geschützte Marken, Heuristik-Einstellungen."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Brand, HeuristicConfig, SystemSetting
from app.rules.base import HEURISTICS, load_plugins
from app.rules.brands import DEFAULT_BRANDS


def _flag(db: Session, key: str) -> bool:
    row = db.get(SystemSetting, key)
    return bool(row and row.value)


def _set_flag(db: Session, key: str) -> None:
    row = db.get(SystemSetting, key)
    if row is None:
        db.add(SystemSetting(key=key, value=True))
    else:
        row.value = True


def seed_defaults(db: Session) -> None:
    load_plugins()
    # Marken nur beim allerersten Start anlegen – vom Admin gelöschte bleiben gelöscht
    if not _flag(db, "seed.brands"):
        existing = {b.name for b in db.scalars(select(Brand).where(Brand.owner_id.is_(None)))}
        for name, domains in DEFAULT_BRANDS.items():
            if name not in existing:
                db.add(Brand(owner_id=None, name=name, domains=domains))
        _set_flag(db, "seed.brands")
    # Heuristiken: neue Plugins bekommen ihre Standardwerte, bestehende Einstellungen bleiben
    for key, cls in HEURISTICS.items():
        if db.get(HeuristicConfig, key) is None:
            db.add(HeuristicConfig(key=key, enabled=cls.default_enabled, options=dict(cls.default_options)))
    db.flush()
