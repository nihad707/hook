"""Organizations (companies): members, roles, invitations, audit log."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from core import mailer, perms
from core.config import settings
from core.database import get_db
from core.ratelimit import Limiter, login_failures
from core.security import binding_fp, hash_password, make_link_token, parse_link_token
from core.utils import client_ip
from models import (EMAIL_RE, AcceptInvite, AuditDB, InvitationDB, InviteCreate, MembershipDB, OrganizationDB, OrgCreate, ProjectDB,
                    RoleChange, SessionEventDB, UserDB)
from .deps import current_user_id

router = APIRouter(tags=["organizations"])
INVITE_TTL = 7 * 86400
invite_rate = Limiter("invite", 30, 3600)


def _aware(d):
    return d.replace(tzinfo=timezone.utc) if d is not None and d.tzinfo is None else d


def _iso(d):
    return d.isoformat() if d else None


def _owner_count(db: Session, org_id: int) -> int:
    return db.query(MembershipDB).filter(MembershipDB.org_id == org_id, MembershipDB.role == "owner").count()


@router.get("/v1/roles")
def roles_catalog():
    """For the Team page: what every role may do."""
    return {"roles": [{"role": r, "rank": perms.RANK[r], "description": perms.ROLE_INFO[r], "permissions": sorted(perms.ROLE_PERMS[r])}
                      for r in perms.ROLES], "permissions": perms.PERMISSIONS}


@router.get("/v1/orgs")
def list_orgs(uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    rows = (db.query(OrganizationDB, MembershipDB.role).join(MembershipDB, MembershipDB.org_id == OrganizationDB.id)
            .filter(MembershipDB.user_id == uid).order_by(OrganizationDB.id).all())
    out = []
    for org, role in rows:
        out.append({"id": org.id, "name": org.name, "role": role, "permissions": sorted(perms.ROLE_PERMS[role]),
                    "members": db.query(MembershipDB).filter(MembershipDB.org_id == org.id).count(),
                    "projects": db.query(ProjectDB).filter(ProjectDB.org_id == org.id).count()})
    return out


@router.post("/v1/orgs", status_code=201)
def create_org(data: OrgCreate, request: Request, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    if db.query(MembershipDB).filter(MembershipDB.user_id == uid, MembershipDB.role == "owner").count() >= 5:
        raise HTTPException(status_code=400, detail="Organization limit reached")
    org = OrganizationDB(name=data.name.strip())
    db.add(org)
    db.flush()
    db.add(MembershipDB(org_id=org.id, user_id=uid, role="owner"))
    perms.audit(db, uid, org.id, "org.create", org.name, None, client_ip(request))
    db.commit()
    return {"id": org.id, "name": org.name, "role": "owner"}


@router.patch("/v1/orgs/{org_id}")
def rename_org(org_id: int, data: OrgCreate, request: Request, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    perms.org_access(db, org_id, uid, "org.manage")
    org = db.get(OrganizationDB, org_id)
    old, org.name = org.name, data.name.strip()
    perms.audit(db, uid, org_id, "org.rename", f"{old} -> {org.name}", None, client_ip(request))
    db.commit()
    return {"id": org.id, "name": org.name}


@router.delete("/v1/orgs/{org_id}", status_code=204)
def delete_org(org_id: int, request: Request, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    perms.org_access(db, org_id, uid, "org.delete")
    from core.keys import invalidate
    from models import ProjectKeyDB
    for proj in db.query(ProjectDB).filter(ProjectDB.org_id == org_id).all():
        for k in db.query(ProjectKeyDB).filter(ProjectKeyDB.project_id == proj.id).all():
            invalidate(k.key_hash)
        db.query(SessionEventDB).filter(SessionEventDB.project_id == proj.id).delete(synchronize_session=False)
        db.delete(proj)
    db.query(InvitationDB).filter(InvitationDB.org_id == org_id).delete(synchronize_session=False)
    db.query(MembershipDB).filter(MembershipDB.org_id == org_id).delete(synchronize_session=False)
    db.delete(db.get(OrganizationDB, org_id))
    perms.audit(db, uid, None, "org.delete", f"org {org_id}", None, client_ip(request))
    db.commit()


@router.get("/v1/orgs/{org_id}/members")
def list_members(org_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    me = perms.org_access(db, org_id, uid, "members.view")
    rows = (db.query(MembershipDB, UserDB).join(UserDB, UserDB.id == MembershipDB.user_id)
            .filter(MembershipDB.org_id == org_id).order_by(MembershipDB.id).all())
    members = [{"user_id": u.id, "email": u.email, "name": u.display_name, "role": m.role, "joined": _iso(m.created_at),
                "you": u.id == uid, "can_edit": u.id != uid and perms.can(me, "members.manage") and perms.may_manage(me, m.role)}
               for m, u in rows]
    invites = []
    if perms.can(me, "members.manage"):
        now = datetime.now(timezone.utc)
        for i in db.query(InvitationDB).filter(InvitationDB.org_id == org_id, InvitationDB.accepted_at.is_(None),
                                               InvitationDB.revoked == 0).order_by(InvitationDB.id.desc()).all():
            invites.append({"id": i.id, "email": i.email, "role": i.role, "created_at": _iso(i.created_at),
                            "expires_at": _iso(i.expires_at), "expired": _aware(i.expires_at) < now})
    assignable = [r for r in perms.ROLES if perms.may_assign(me, r)] if perms.can(me, "members.manage") else []
    return {"you": me, "members": members, "invitations": invites, "assignable_roles": assignable}


def _invite_link(inv: InvitationDB) -> str:
    tok = make_link_token("invite", inv.id, f"{inv.email}|{inv.org_id}|{inv.role}", INVITE_TTL)
    return f"{settings.PUBLIC_URL}/admin#invite={tok}"


@router.post("/v1/orgs/{org_id}/invitations", status_code=201)
def invite(org_id: int, data: InviteCreate, request: Request, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    me = perms.org_access(db, org_id, uid, "members.manage")
    if invite_rate.incr(str(uid)) > invite_rate.limit:
        raise HTTPException(status_code=429, detail="Too many invitations. Try again later.")
    email = data.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=422, detail="Enter a valid e-mail address")
    if not perms.may_assign(me, data.role):
        raise HTTPException(status_code=403, detail=f"With the {me} role you cannot hand out the {data.role} role")
    existing = (db.query(MembershipDB).join(UserDB, UserDB.id == MembershipDB.user_id)
                .filter(MembershipDB.org_id == org_id, UserDB.email == email).first())
    if existing:
        raise HTTPException(status_code=400, detail="This person is already a member")
    for old in db.query(InvitationDB).filter(InvitationDB.org_id == org_id, InvitationDB.email == email,
                                             InvitationDB.accepted_at.is_(None), InvitationDB.revoked == 0).all():
        old.revoked = 1                                   # a new invitation replaces the previous one
    inv = InvitationDB(org_id=org_id, email=email, role=data.role, invited_by=uid,
                       expires_at=datetime.now(timezone.utc) + timedelta(seconds=INVITE_TTL))
    db.add(inv)
    db.flush()
    org = db.get(OrganizationDB, org_id)
    link = _invite_link(inv)
    perms.audit(db, uid, org_id, "member.invite", f"{email} as {data.role}", None, client_ip(request))
    db.commit()
    mailed = mailer.enabled() and mailer.send(
        email, f"You are invited to {org.name} on HOOK",
        f"You have been invited to join \"{org.name}\" on HOOK as {data.role}.\n\nOpen this link to accept (valid 7 days):\n\n{link}\n\n"
        "If you did not expect this, ignore this message.")
    out = {"id": inv.id, "email": email, "role": data.role, "emailed": bool(mailed)}
    if not mailer.enabled():
        out["link"] = link          # no mail configured: the inviter hands the link over personally
    return out


@router.delete("/v1/orgs/{org_id}/invitations/{inv_id}", status_code=204)
def revoke_invitation(org_id: int, inv_id: int, request: Request, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    me = perms.org_access(db, org_id, uid, "members.manage")
    inv = db.query(InvitationDB).filter(InvitationDB.id == inv_id, InvitationDB.org_id == org_id).first()
    if inv is None:
        raise HTTPException(status_code=404, detail="Invitation not found")
    if not perms.may_assign(me, inv.role):
        raise HTTPException(status_code=403, detail="You cannot revoke an invitation for a role above yours")
    inv.revoked = 1
    perms.audit(db, uid, org_id, "member.invite_revoke", inv.email, None, client_ip(request))
    db.commit()


@router.patch("/v1/orgs/{org_id}/members/{user_id}")
def change_role(org_id: int, user_id: int, data: RoleChange, request: Request, uid: int = Depends(current_user_id),
                db: Session = Depends(get_db)):
    me = perms.org_access(db, org_id, uid, "members.manage")
    target = db.query(MembershipDB).filter(MembershipDB.org_id == org_id, MembershipDB.user_id == user_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail="Member not found")
    if user_id == uid:
        raise HTTPException(status_code=400, detail="You cannot change your own role")
    if not perms.may_manage(me, target.role) or not perms.may_assign(me, data.role):
        raise HTTPException(status_code=403, detail="You can only manage people below your role and assign roles below it")
    if target.role == "owner" and data.role != "owner" and _owner_count(db, org_id) <= 1:
        raise HTTPException(status_code=400, detail="An organization needs at least one owner")
    old, target.role = target.role, data.role
    perms.audit(db, uid, org_id, "member.role", f"user {user_id}: {old} -> {data.role}", None, client_ip(request))
    db.commit()
    return {"user_id": user_id, "role": data.role}


@router.delete("/v1/orgs/{org_id}/members/{user_id}", status_code=204)
def remove_member(org_id: int, user_id: int, request: Request, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    me = perms.org_access(db, org_id, uid, "project.view")           # any member may leave
    target = db.query(MembershipDB).filter(MembershipDB.org_id == org_id, MembershipDB.user_id == user_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail="Member not found")
    if user_id != uid:
        perms.org_access(db, org_id, uid, "members.manage")
        if not perms.may_manage(me, target.role):
            raise HTTPException(status_code=403, detail="You can only remove people below your role")
    if target.role == "owner" and _owner_count(db, org_id) <= 1:
        raise HTTPException(status_code=400, detail="The last owner cannot leave. Make someone else an owner or delete the organization.")
    db.delete(target)
    # projects created by the leaver stay with the organization: hand the "creator" pointer to a remaining owner
    heir = db.query(MembershipDB).filter(MembershipDB.org_id == org_id, MembershipDB.user_id != user_id,
                                         MembershipDB.role == "owner").first()
    if heir:
        db.query(ProjectDB).filter(ProjectDB.org_id == org_id, ProjectDB.user_id == user_id).update({"user_id": heir.user_id})
    perms.audit(db, uid, org_id, "member.remove" if user_id != uid else "member.leave", f"user {user_id}", None, client_ip(request))
    db.commit()


@router.get("/v1/orgs/{org_id}/audit")
def audit_log(org_id: int, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0, le=100000),
              uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    perms.org_access(db, org_id, uid, "audit.view")
    rows = db.query(AuditDB).filter(AuditDB.org_id == org_id).order_by(AuditDB.id.desc()).offset(offset).limit(limit).all()
    return [{"id": a.id, "ts": _iso(a.ts), "actor": a.actor, "action": a.action, "detail": a.detail, "ip": a.ip,
             "project_id": a.project_id} for a in rows]


# ---- accepting an invitation (no login needed: the e-mailed link proves the mailbox) -----------------------------------
def _load_invite(db: Session, token: str):
    parsed = parse_link_token("invite", token)
    inv = db.get(InvitationDB, parsed[0]) if parsed else None
    if (inv is None or inv.revoked or inv.accepted_at is not None or _aware(inv.expires_at) < datetime.now(timezone.utc)
            or parsed[1] != binding_fp(f"{inv.email}|{inv.org_id}|{inv.role}")):
        raise HTTPException(status_code=400, detail="This invitation is invalid, expired or already used")
    return inv


@router.get("/v1/auth/invite-info")
def invite_info(token: str = Query(max_length=1024), request: Request = None, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if login_failures.blocked(f"invite|{ip}"):
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
    try:
        inv = _load_invite(db, token)
    except HTTPException:
        login_failures.hit(f"invite|{ip}")
        raise
    org = db.get(OrganizationDB, inv.org_id)
    return {"email": inv.email, "org": org.name, "role": inv.role, "has_account": db.query(UserDB.id).filter(UserDB.email == inv.email).first() is not None}


@router.post("/v1/auth/accept-invite")
def accept_invite(data: AcceptInvite, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if login_failures.blocked(f"invite|{ip}"):
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
    try:
        inv = _load_invite(db, data.token)
    except HTTPException:
        login_failures.hit(f"invite|{ip}")
        raise
    user = db.query(UserDB).filter(UserDB.email == inv.email).first()
    if user is None:
        if not data.password:
            raise HTTPException(status_code=422, detail="Choose a password to create your account")
        user = UserDB(email=inv.email, password_hash=hash_password(data.password), email_verified=1)   # the link proved the mailbox
        db.add(user)
        db.flush()
    if not db.query(MembershipDB).filter(MembershipDB.org_id == inv.org_id, MembershipDB.user_id == user.id).first():
        db.add(MembershipDB(org_id=inv.org_id, user_id=user.id, role=inv.role))
    inv.accepted_at = datetime.now(timezone.utc)
    perms.audit(db, user.id, inv.org_id, "member.join", f"{inv.email} as {inv.role}", None, ip)
    db.commit()
    return {"status": "ok", "email": inv.email}
