"""initial schema (creates only the tables that do not exist yet, so it is safe on a database from the old monolith)

Revision ID: 0001
Revises:
"""
from alembic import op
import sqlalchemy as sa

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    existing = set(sa.inspect(op.get_bind()).get_table_names())

    if "users" not in existing:
        op.create_table(
            "users",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("email", sa.String(254), nullable=False),
            sa.Column("password_hash", sa.String(255), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True)),
        )
        op.create_index("ix_users_email", "users", ["email"], unique=True)

    if "projects" not in existing:
        op.create_table(
            "projects",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("name", sa.String(100), nullable=False),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True)),
        )
        op.create_index("ix_projects_user_id", "projects", ["user_id"])

    if "project_keys" not in existing:
        op.create_table(
            "project_keys",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("key_hash", sa.String(64), nullable=False),
            sa.Column("prefix", sa.String(16), nullable=False),
            sa.Column("status", sa.String(16), nullable=False, server_default="active"),
            sa.Column("created_at", sa.DateTime(timezone=True)),
        )
        op.create_index("ix_project_keys_project_id", "project_keys", ["project_id"])
        op.create_index("ix_project_keys_key_hash", "project_keys", ["key_hash"], unique=True)

    if "sandbox_sessions" not in existing:
        op.create_table(
            "sandbox_sessions",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("attacker_ip", sa.String(45), nullable=False),
            sa.Column("agent_signature", sa.String(255)),
            sa.Column("current_stage", sa.Integer),
            sa.Column("ai_thought_log", sa.Text),
            sa.Column("attack_type", sa.String(32)),
            sa.Column("tarpit_level", sa.Integer),
            sa.Column("created_at", sa.DateTime(timezone=True)),
            sa.Column("last_seen", sa.DateTime(timezone=True)),
        )


def downgrade() -> None:
    for t in ("sandbox_sessions", "project_keys", "projects", "users"):
        op.drop_table(t)
