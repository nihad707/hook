"""add columns that databases from the old monolith lack (users/projects/project_keys); safe to re-run

Revision ID: 0003
Revises: 0002
"""
from alembic import op
import sqlalchemy as sa

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

# table -> [(column, type, server_default)]
_COLUMNS = {
    "users": [("created_at", sa.DateTime(timezone=True), None)],
    "projects": [("created_at", sa.DateTime(timezone=True), None)],
    "project_keys": [
        ("prefix", sa.String(16), ""),
        ("status", sa.String(16), "active"),
        ("created_at", sa.DateTime(timezone=True), None),
    ],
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
                op.add_column(table, sa.Column(name, type_, nullable=True,
                                               server_default=default if default is not None else None))


def downgrade() -> None:
    pass    # columns are additive and harmless; nothing to undo
