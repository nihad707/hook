"""add missing columns, drop duplicate sessions, one session per (project, attacker IP), query index

Several workers can write the same attacker at the same moment; the unique index makes that safe.

Revision ID: 0002
Revises: 0001
"""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

_COLUMNS = {
    "agent_signature": sa.Column("agent_signature", sa.String(255)),
    "current_stage": sa.Column("current_stage", sa.Integer),
    "ai_thought_log": sa.Column("ai_thought_log", sa.Text),
    "attack_type": sa.Column("attack_type", sa.String(32)),
    "tarpit_level": sa.Column("tarpit_level", sa.Integer),
    "created_at": sa.Column("created_at", sa.DateTime(timezone=True)),
    "last_seen": sa.Column("last_seen", sa.DateTime(timezone=True)),
}


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    have = {c["name"] for c in insp.get_columns("sandbox_sessions")}
    for name, col in _COLUMNS.items():
        if name not in have:
            op.add_column("sandbox_sessions", col)

    op.execute("DELETE FROM sandbox_sessions WHERE id NOT IN "
               "(SELECT MAX(id) FROM sandbox_sessions GROUP BY project_id, attacker_ip)")

    indexes = {i["name"] for i in insp.get_indexes("sandbox_sessions")}
    uniques = {u["name"] for u in insp.get_unique_constraints("sandbox_sessions")}
    if "uq_session_project_ip" not in indexes | uniques:
        op.create_index("uq_session_project_ip", "sandbox_sessions", ["project_id", "attacker_ip"], unique=True)
    if "ix_sessions_project_seen" not in indexes:
        op.create_index("ix_sessions_project_seen", "sandbox_sessions", ["project_id", "last_seen"])


def downgrade() -> None:
    op.drop_index("ix_sessions_project_seen", table_name="sandbox_sessions")
    op.drop_index("uq_session_project_ip", table_name="sandbox_sessions")
