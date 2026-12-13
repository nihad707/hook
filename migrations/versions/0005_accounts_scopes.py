"""v7: e-mail verification flag, API key scope + heartbeat, per-project alert e-mail; safe to re-run

Revision ID: 0005
Revises: 0004
"""
from alembic import op
import sqlalchemy as sa

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

_COLUMNS = {
    "users": [("email_verified", sa.Integer(), "1")],
    "projects": [("alert_email", sa.String(254), None)],
    "project_keys": [("scope", sa.String(16), "ingest"), ("last_used_at", sa.DateTime(timezone=True), None), ("sdk", sa.String(64), None)],
}


def upgrade() -> None:
    insp = sa.inspect(op.get_bind())
    tables = set(insp.get_table_names())
    for table, cols in _COLUMNS.items():
        if table not in tables:
            continue
        have = {c["name"] for c in insp.get_columns(table)}
        for name, type_, default in cols:
            if name not in have:
                op.add_column(table, sa.Column(name, type_, nullable=True, server_default=default))
    op.execute("UPDATE users SET email_verified = 1 WHERE email_verified IS NULL")
    op.execute("UPDATE project_keys SET scope = 'ingest' WHERE scope IS NULL")


def downgrade() -> None:
    pass
