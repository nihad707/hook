"""The signed-in person: profile and account deletion."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from core import perms
from core.database import get_db
from core.keys import invalidate
from core.ratelimit import login_failures
from core.security import verify_password
from core.utils import client_ip
from models import (DeleteAccount, InvitationDB, MembershipDB, OrganizationDB, ProfileUpdate, ProjectDB, ProjectKeyDB, SessionEventDB,
                    UserDB)
from .deps import current_user_id

router = APIRouter(tags=["account"])


@router.get("/v1/account")
def get_account(uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    u = db.get(UserDB, uid)
    orgs = (db.query(OrganizationDB, MembershipDB.role).join(MembershipDB, MembershipDB.org_id == OrganizationDB.id)
            .filter(MembershipDB.user_id == uid).order_by(OrganizationDB.id).all())
    return {"id": u.id, "email": u.email, "display_name": u.display_name, "email_verified": bool(u.email_verified),
            "created_at": u.created_at.isoformat() if u.created_at else None,
            "organizations": [{"id": o.id, "name": o.name, "role": r} for o, r in orgs]}


@router.patch("/v1/account")
def update_account(data: ProfileUpdate, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    u = db.get(UserDB, uid)
    if "display_name" in data.model_fields_set:
        u.display_name = (data.display_name or "").strip()[:80] or None
    db.commit()
    return {"display_name": u.display_name}


@router.delete("/v1/account", status_code=204)
def delete_account(data: DeleteAccount, request: Request, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    """Deletes the login. Organizations where you are the only member are deleted with their projects; in shared
    organizations you must first hand ownership to somebody else (the last owner cannot just disappear)."""
    ip = client_ip(request)
    if login_failures.blocked(f"delacct|{uid}"):
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
    u = db.get(UserDB, uid)
    if not verify_password(data.password, u.password_hash)[0]:
        login_failures.hit(f"delacct|{uid}")
        raise HTTPException(status_code=403, detail="Wrong password")
    mine = db.query(MembershipDB).filter(MembershipDB.user_id == uid).all()
    for m in mine:
        others = db.query(MembershipDB).filter(MembershipDB.org_id == m.org_id, MembershipDB.user_id != uid).count()
        owners = db.query(MembershipDB).filter(MembershipDB.org_id == m.org_id, MembershipDB.role == "owner", MembershipDB.user_id != uid).count()
        if others and m.role == "owner" and not owners:
            name = db.get(OrganizationDB, m.org_id).name
            raise HTTPException(status_code=400, detail=f"You are the only owner of \"{name}\". Make someone else an owner first, or remove the other members.")
    for m in mine:
        others = db.query(MembershipDB).filter(MembershipDB.org_id == m.org_id, MembershipDB.user_id != uid).count()
        if not others:                                   # a one-person organization goes with its owner
            for proj in db.query(ProjectDB).filter(ProjectDB.org_id == m.org_id).all():
                for k in db.query(ProjectKeyDB).filter(ProjectKeyDB.project_id == proj.id).all():
                    invalidate(k.key_hash)
                db.query(SessionEventDB).filter(SessionEventDB.project_id == proj.id).delete(synchronize_session=False)
                db.delete(proj)
            db.query(InvitationDB).filter(InvitationDB.org_id == m.org_id).delete(synchronize_session=False)
            db.query(MembershipDB).filter(MembershipDB.org_id == m.org_id).delete(synchronize_session=False)
            db.delete(db.get(OrganizationDB, m.org_id))
        else:                                            # shared organization: its projects stay, creator pointer moves
            heir = db.query(MembershipDB).filter(MembershipDB.org_id == m.org_id, MembershipDB.user_id != uid,
                                                 MembershipDB.role == "owner").first()
            db.query(ProjectDB).filter(ProjectDB.org_id == m.org_id, ProjectDB.user_id == uid).update({"user_id": heir.user_id})
            perms.audit(db, uid, m.org_id, "member.leave", "account deleted", None, ip)
            db.delete(m)
    db.flush()
    db.delete(db.get(UserDB, uid))
    db.commit()
