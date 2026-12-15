"""v8: organizations + roles + invitations, audit log, per-request session events, IP intel cache, named keys, Telegram alerts

Revision ID: 0006
Revises: 0005
"""
import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

_COLS = {
    "users": [("display_name", sa.String(80))],
    "projects": [("alert_tg_token", sa.String(80)), ("alert_tg_chat", sa.String(40)), ("org_id", sa.Integer())],
    "project_keys": [("name", sa.String(80)), ("created_by", sa.Integer())],
}


def _dt():
    return sa.DateTime(timezone=True)


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    tables = set(insp.get_table_names())

    def create(name, *cols, **kw):
        if name not in tables:
            op.create_table(name, *cols, **kw)
            tables.add(name)

    create("organizations", sa.Column("id", sa.Integer, primary_key=True), sa.Column("name", sa.String(100), nullable=False),
           sa.Column("created_at", _dt()))
    create("memberships", sa.Column("id", sa.Integer, primary_key=True),
           sa.Column("org_id", sa.Integer, sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True),
           sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
           sa.Column("role", sa.String(16), nullable=False), sa.Column("created_at", _dt()),
           sa.UniqueConstraint("org_id", "user_id", name="uq_membership"))
    create("invitations", sa.Column("id", sa.Integer, primary_key=True),
           sa.Column("org_id", sa.Integer, sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True),
           sa.Column("email", sa.String(254), nullable=False, index=True), sa.Column("role", sa.String(16), nullable=False),
           sa.Column("invited_by", sa.Integer), sa.Column("created_at", _dt()), sa.Column("expires_at", _dt(), nullable=False),
           sa.Column("accepted_at", _dt()), sa.Column("revoked", sa.Integer, server_default="0"))
    create("audit_log", sa.Column("id", sa.Integer, primary_key=True), sa.Column("org_id", sa.Integer, index=True),
           sa.Column("project_id", sa.Integer), sa.Column("user_id", sa.Integer), sa.Column("actor", sa.String(254)),
           sa.Column("action", sa.String(48), nullable=False), sa.Column("detail", sa.String(500)), sa.Column("ip", sa.String(45)),
           sa.Column("ts", _dt(), index=True))
    create("session_events", sa.Column("id", sa.Integer, primary_key=True),
           sa.Column("project_id", sa.Integer, sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
           sa.Column("ip", sa.String(45), nullable=False), sa.Column("ts", _dt()), sa.Column("method", sa.String(10)),
           sa.Column("path", sa.String(200)), sa.Column("vector", sa.String(48)), sa.Column("atype", sa.String(32)),
           sa.Column("stage", sa.Integer), sa.Column("risk", sa.Integer), sa.Column("http_status", sa.Integer),
           sa.Column("quarantined", sa.Integer), sa.Column("reused", sa.String(64)), sa.Column("ua", sa.String(255)))
    op.create_index("ix_session_events_pi", "session_events", ["project_id", "ip", "ts"]) if "ix_session_events_pi" not in {
        i["name"] for i in sa.inspect(bind).get_indexes("session_events")} else None
    create("ip_intel", sa.Column("ip", sa.String(45), primary_key=True), sa.Column("data", sa.Text), sa.Column("fetched_at", _dt()))

    insp = sa.inspect(bind)
    for table, cols in _COLS.items():
        have = {c["name"] for c in insp.get_columns(table)}
        for name, type_ in cols:
            if name not in have:
                op.add_column(table, sa.Column(name, type_, nullable=True))

    # every existing user gets a personal organization in which he owns his existing projects
    users = bind.execute(sa.text("SELECT id, email FROM users")).fetchall()
    for uid, email in users:
        has = bind.execute(sa.text("SELECT 1 FROM memberships WHERE user_id = :u LIMIT 1"), {"u": uid}).first()
        if has:
            continue
        name = (email.split("@")[0] or "My")[:60] + "'s workspace"
        bind.execute(sa.text("INSERT INTO organizations (name, created_at) VALUES (:n, CURRENT_TIMESTAMP)"), {"n": name})
        org_id = bind.execute(sa.text("SELECT MAX(id) FROM organizations")).scalar()
        bind.execute(sa.text("INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (:o, :u, 'owner', CURRENT_TIMESTAMP)"),
                     {"o": org_id, "u": uid})
        bind.execute(sa.text("UPDATE projects SET org_id = :o WHERE user_id = :u AND org_id IS NULL"), {"o": org_id, "u": uid})
    bind.execute(sa.text("UPDATE project_keys SET name = 'Default' WHERE name IS NULL AND scope = 'ingest'"))
    bind.execute(sa.text("UPDATE project_keys SET name = 'Read-only' WHERE name IS NULL AND scope = 'read'"))


def downgrade() -> None:
    pass
