"""Punktesystem: Schwellwert je Postfach, Gewichte für bestehende DNSBL aus Vorlagen

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-02
"""
import json

from alembic import op
import sqlalchemy as sa

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

# Stand der Vorlagen bei Einführung des Punktesystems (bewusst fest, nicht aus dem App-Code)
TEMPLATE_WEIGHTS = {"spamhaus_zen": 5.0, "spamhaus_dbl": 5.0, "spamhaus_zrd": 2.0, "spamcop": 3.0,
                    "mailspike": 3.0, "barracuda": 4.0, "surbl": 4.0, "uribl": 4.0}
CODE_WEIGHTS = {"spamhaus_zen": {"127.0.0.10": 2.0, "127.0.0.11": 2.0},
                "surbl": {"bit:8": 5.0, "bit:16": 5.0},
                "uribl": {"bit:2": 5.0}}


def upgrade() -> None:
    with op.batch_alter_table("mailboxes") as batch:
        batch.add_column(sa.Column("score_threshold", sa.Float(), nullable=False, server_default="5"))

    conn = op.get_bind()
    rows = conn.execute(sa.text("SELECT id, template_key, weight, return_codes FROM dnsbls")).fetchall()
    for row_id, key, weight, codes in rows:
        if key not in TEMPLATE_WEIGHTS:
            continue
        new_weight = weight if weight is not None else TEMPLATE_WEIGHTS[key]
        try:
            rc = json.loads(codes) if isinstance(codes, str) else (codes or [])
        except ValueError:
            rc = []
        for c in rc:
            w = CODE_WEIGHTS.get(key, {}).get(c.get("match"))
            if w is not None and "weight" not in c:
                c["weight"] = w
        conn.execute(sa.text("UPDATE dnsbls SET weight = :w, return_codes = :rc WHERE id = :id"),
                     {"w": new_weight, "rc": json.dumps(rc), "id": row_id})


def downgrade() -> None:
    with op.batch_alter_table("mailboxes") as batch:
        batch.drop_column("score_threshold")
