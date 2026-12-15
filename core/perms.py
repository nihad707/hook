"""Organizations, roles and permissions. Everything an authenticated request may do is decided here, in one place.

Hierarchy (higher rank manages lower ranks):  owner > admin > developer = analyst > viewer
A member can only invite, change or remove people whose CURRENT role ranks below their own and can only hand out roles
below their own; the owner is the only one who can create owners. The last owner can never be removed or demoted."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy.orm import Session

ROLES = ("owner", "admin", "developer", "analyst", "viewer")
RANK = {"viewer": 1, "analyst": 2, "developer": 2, "admin": 3, "owner": 4}

PERMISSIONS = {
    "project.view": "See the organization's projects and their statistics",
    "data.view": "Read attacker sessions and logs",
    "data.export": "Export data (JSON/CSV/SIEM) and use blocklist tokens",
    "data.erase": "Erase attacker sessions",
    "project.create": "Create projects",
    "project.edit": "Change project settings and retention",
    "project.delete": "Delete projects with all their data",
    "keys.manage": "Create and revoke project API tokens",
    "alerts.manage": "Configure alert channels (Slack, Telegram, e-mail, webhook)",
    "members.view": "See the team",
    "members.manage": "Invite people and change their roles",
    "audit.view": "Read the audit log",
    "org.manage": "Rename the organization",
    "org.delete": "Delete the organization",
}

_ALL = set(PERMISSIONS)
ROLE_PERMS = {
    "owner": _ALL,
    "admin": _ALL - {"org.delete"},
    "developer": {"project.view", "data.view", "project.create", "project.edit", "keys.manage", "alerts.manage", "members.view"},
    "analyst": {"project.view", "data.view", "data.export", "members.view"},
    "viewer": {"project.view", "data.view", "members.view"},
}

ROLE_INFO = {
    "owner": "Full control, including deleting the organization and creating other owners.",
    "admin": "Everything except deleting the organization. Manages developers, analysts and viewers.",
    "developer": "Creates and configures projects, tokens and alerts. Cannot delete data or manage people.",
    "analyst": "Investigates: reads logs, exports data and SIEM feeds. Cannot change anything.",
    "viewer": "Read-only access to projects and logs.",
}


def can(role: str | None, perm: str) -> bool:
    return bool(role) and perm in ROLE_PERMS.get(role, ())


def role_of(db: Session, org_id: int | None, uid: int) -> str | None:
    from models import MembershipDB
    if org_id is None:
        return None
    row = db.query(MembershipDB.role).filter(MembershipDB.org_id == org_id, MembershipDB.user_id == uid).first()
    return row[0] if row else None


def project_access(db: Session, project_id: int, uid: int, perm: str):
    """-> (project, role). 404 for strangers (never reveals that a project exists), 403 when the role lacks `perm`."""
    from models import ProjectDB
    proj = db.get(ProjectDB, project_id)
    role = role_of(db, proj.org_id, uid) if proj is not None else None
    if proj is None or role is None:
        raise HTTPException(status_code=404, detail="Project not found")
    if not can(role, perm):
        raise HTTPException(status_code=403, detail=f"Your role ({role}) is not allowed to do this ({perm})")
    return proj, role


def org_access(db: Session, org_id: int, uid: int, perm: str) -> str:
    role = role_of(db, org_id, uid)
    if role is None:
        raise HTTPException(status_code=404, detail="Organization not found")
    if not can(role, perm):
        raise HTTPException(status_code=403, detail=f"Your role ({role}) is not allowed to do this ({perm})")
    return role


def may_assign(actor_role: str, new_role: str) -> bool:
    if new_role not in ROLES:
        return False
    return actor_role == "owner" or RANK[new_role] < RANK[actor_role]


def may_manage(actor_role: str, target_role: str) -> bool:
    return actor_role == "owner" or RANK[target_role] < RANK[actor_role]


def audit(db: Session, uid: int | None, org_id: int | None, action: str, detail: str = "", project_id: int | None = None,
          ip: str = "") -> None:
    from models import AuditDB, UserDB
    actor = ""
    if uid:
        row = db.query(UserDB.email).filter(UserDB.id == uid).first()
        actor = row[0] if row else ""
    db.add(AuditDB(org_id=org_id, project_id=project_id, user_id=uid, actor=actor, action=action[:48], detail=detail[:500],
                   ip=ip[:45], ts=datetime.now(timezone.utc)))
