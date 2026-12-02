"""CardDAV-Abos: Zugangsdaten (verschlüsselt) an Abonnements

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-02
"""
from alembic import op
import sqlalchemy as sa

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("subscriptions", sa.Column("auth_enc", sa.Text(), nullable=True))  # kein Tabellen-Neuaufbau


def downgrade() -> None:
    with op.batch_alter_table("subscriptions") as batch:
        batch.drop_column("auth_enc")
