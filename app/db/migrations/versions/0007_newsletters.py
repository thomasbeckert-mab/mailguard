"""Newsletter: Erkennung, eigener Ordner je Postfach, Abmelden per Klick

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-02
"""
from alembic import op
import sqlalchemy as sa

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Bewusst add_column statt batch_alter_table: kein Neuaufbau von mailboxes (siehe 0004)
    op.add_column("mailboxes", sa.Column("newsletter_folder", sa.String(255), nullable=True))
    op.create_table(
        "newsletters",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("mailbox_id", sa.Integer(), sa.ForeignKey("mailboxes.id", ondelete="SET NULL"), nullable=True),
        sa.Column("list_key", sa.String(500), nullable=False),
        sa.Column("list_id", sa.String(500), nullable=True),
        sa.Column("name", sa.String(300), nullable=True),
        sa.Column("sender", sa.String(320), nullable=True),
        sa.Column("unsubscribe_url", sa.String(2000), nullable=True),
        sa.Column("unsubscribe_mailto", sa.String(1000), nullable=True),
        sa.Column("one_click", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("auth_ok", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("keep_inbox", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("mails", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_subject", sa.String(998), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False, server_default="active"),
        sa.Column("unsubscribed_at", sa.DateTime(), nullable=True),
        sa.Column("unsubscribe_error", sa.String(500), nullable=True),
        sa.UniqueConstraint("owner_id", "list_key"),
    )
    op.create_index("ix_newsletters_owner_id", "newsletters", ["owner_id"])


def downgrade() -> None:
    op.drop_index("ix_newsletters_owner_id", table_name="newsletters")
    op.drop_table("newsletters")
    with op.batch_alter_table("mailboxes") as batch:
        batch.drop_column("newsletter_folder")
