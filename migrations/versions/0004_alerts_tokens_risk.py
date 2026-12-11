"""v6: token revocation (users.token_version), per-project alerts + retention, session risk score; safe to re-run

Revision ID: 0004
Revises: 0003
"""
from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

# table -> [(column, type, server_default)]
_COLUMNS = {
    "users": [("token_version", sa.Integer(), "0")],
    "projects": [
        ("alert_url", sa.String(500), None),
        ("alert_secret", sa.String(64), None),
        ("alert_kind", sa.String(16), "generic"),
        ("alert_min_risk", sa.Integer(), "70"),
        ("retention_days", sa.Integer(), None),
    ],
    "sandbox_sessions": [
        ("risk", sa.Integer(), "0"),
        ("quarantined", sa.Integer(), "0"),
        ("reused_credential", sa.String(64), None),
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
                op.add_column(table, sa.Column(name, type_, nullable=True, server_default=default))
    # the app reads these as non-null integers: fill legacy rows
    op.execute("UPDATE users SET token_version = 0 WHERE token_version IS NULL")
    op.execute("UPDATE sandbox_sessions SET risk = 0 WHERE risk IS NULL")
    op.execute("UPDATE sandbox_sessions SET quarantined = 0 WHERE quarantined IS NULL")


def downgrade() -> None:
    pass    # additive columns; nothing to undo
