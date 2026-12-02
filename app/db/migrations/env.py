from __future__ import annotations

from alembic import context

from app.db import models  # noqa: F401  (Modelle registrieren)
from app.db.base import Base

config = context.config
target_metadata = Base.metadata


def _url() -> str:
    url = config.attributes.get("url") or config.get_main_option("sqlalchemy.url")
    if not url:
        from app.config import get_settings

        url = get_settings().database_url
    return url


def run_migrations_offline() -> None:
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()


def _run(conn) -> None:
    # SQLite: batch-Migrationen bauen Tabellen neu auf (neue Tabelle, Daten kopieren, alte löschen).
    # Mit foreign_keys=ON löscht das DROP der alten Tabelle per ON DELETE CASCADE alle abhängigen
    # Zeilen (z. B. users -> Postfächer, Listen, Verlauf). Darum während der Migration ausschalten.
    # Das PRAGMA wirkt nur außerhalb einer Transaktion.
    sqlite = conn.dialect.name == "sqlite"
    if sqlite:
        conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
        conn.commit()
    context.configure(connection=conn, target_metadata=target_metadata, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()
    if sqlite:
        conn.commit()
        bad = conn.exec_driver_sql("PRAGMA foreign_key_check").fetchall()
        if bad:
            raise RuntimeError(f"Migration hinterlässt ungültige Verweise: {bad[:5]}")
        conn.exec_driver_sql("PRAGMA foreign_keys=ON")


def run_migrations_online() -> None:
    connection = config.attributes.get("connection")
    if connection is not None:
        _run(connection)
        return

    from app.db.base import make_engine

    engine = make_engine(_url())
    with engine.connect() as conn:
        _run(conn)
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
