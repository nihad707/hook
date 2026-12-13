from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from core.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class UserDB(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    token_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")   # bump = every issued token dies
    email_verified: Mapped[int] = mapped_column(Integer, default=1, server_default="1")   # existing accounts are grandfathered

    projects: Mapped[list["ProjectDB"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class ProjectDB(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    alert_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    alert_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    alert_kind: Mapped[str] = mapped_column(String(16), default="generic", server_default="generic")
    alert_min_risk: Mapped[int] = mapped_column(Integer, default=70, server_default="70")
    retention_days: Mapped[int | None] = mapped_column(Integer, nullable=True)           # None = HOOK_SESSION_RETENTION_DAYS
    alert_email: Mapped[str | None] = mapped_column(String(254), nullable=True)

    user: Mapped[UserDB] = relationship(back_populates="projects")
    keys: Mapped[list["ProjectKeyDB"]] = relationship(back_populates="project", cascade="all, delete-orphan")
    sessions: Mapped[list["SandboxSessionDB"]] = relationship(back_populates="project", cascade="all, delete-orphan",
                                                              passive_deletes=True)


class ProjectKeyDB(Base):
    __tablename__ = "project_keys"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True, nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="active", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    scope: Mapped[str] = mapped_column(String(16), default="ingest", server_default="ingest")   # ingest (SDK) | read (API/blocklist)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sdk: Mapped[str | None] = mapped_column(String(64), nullable=True)                          # e.g. "python 1.4.0"

    project: Mapped[ProjectDB] = relationship(back_populates="keys")


class SandboxSessionDB(Base):
    __tablename__ = "sandbox_sessions"
    __table_args__ = (
        UniqueConstraint("project_id", "attacker_ip", name="uq_session_project_ip"),
        Index("ix_sessions_project_seen", "project_id", "last_seen"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    attacker_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    agent_signature: Mapped[str] = mapped_column(String(255), default="")
    current_stage: Mapped[int] = mapped_column(Integer, default=0)
    ai_thought_log: Mapped[str] = mapped_column(Text, default="")
    attack_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    tarpit_level: Mapped[int] = mapped_column(Integer, default=0)
    risk: Mapped[int] = mapped_column(Integer, default=0, server_default="0")             # 0..100, max over the session
    quarantined: Mapped[int] = mapped_column(Integer, default=0, server_default="0")      # requests answered in quarantine
    reused_credential: Mapped[str | None] = mapped_column(String(64), nullable=True)      # which planted secret was replayed
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=_now, nullable=True)

    project: Mapped[ProjectDB] = relationship(back_populates="sessions")
