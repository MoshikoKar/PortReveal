"""Web Capture connects by device IP: flag pages captured through a host name.

Before this revision a capture connected to the device's inventory host name, so DNS decided
which server answered (another site's host, a public address). Those pages are kept and marked
``captured_by_name``; the capture worker re-captures their devices by IP. Nothing is deleted.
Idempotent: the data step only sets the flag, on rows whose host differs from their IP.

Revision ID: 0043
Revises: 0042
Create Date: 2026-12-03 10:00:00.000000
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0043"
down_revision = "0042"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("web_pages", schema=None) as batch_op:
        batch_op.add_column(sa.Column("name_elsewhere", sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column("captured_by_name", sa.Boolean(), nullable=False,
                                      server_default=sa.false()))
    # RDP/VNC always connected to the IP; HTTP(S) and RTSP went to the name when there was one.
    op.execute(sa.text(
        "UPDATE web_pages SET captured_by_name = :t "
        "WHERE host_used <> ip AND scheme IN ('http', 'https', 'rtsp', 'rtsps')"
    ).bindparams(t=True))


def downgrade() -> None:
    with op.batch_alter_table("web_pages", schema=None) as batch_op:
        batch_op.drop_column("captured_by_name")
        batch_op.drop_column("name_elsewhere")
