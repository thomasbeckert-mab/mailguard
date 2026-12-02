"""Zwei-Faktor-Anmeldung (TOTP) und tägliche Zusammenfassung

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-02
"""
from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Bewusst einfaches ADD COLUMN statt batch_alter_table: ein Neuaufbau der Tabelle users würde in
    # SQLite beim Löschen der alten Tabelle per ON DELETE CASCADE alle Postfächer, Listen und den
    # Verlauf mitlöschen (env.py schaltet foreign_keys zusätzlich ab).
    op.add_column("users", sa.Column("totp_last_step", sa.Integer(), nullable=True))
    op.add_column("users", sa.Column("totp_recovery", sa.JSON(), nullable=True))
    op.add_column("users", sa.Column("digest_enabled", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("users", sa.Column("digest_sent_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("users") as b:
        b.drop_column("digest_sent_at")
        b.drop_column("digest_enabled")
        b.drop_column("totp_recovery")
        b.drop_column("totp_last_step")
