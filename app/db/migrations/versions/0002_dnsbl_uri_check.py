"""DNSBL: RHSBL-Listen optional auch auf Link-Domains (uri_check)

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-01
"""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("dnsbls") as batch:
        batch.add_column(sa.Column("uri_check", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    with op.batch_alter_table("dnsbls") as batch:
        batch.drop_column("uri_check")
