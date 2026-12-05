"""Projects, API keys and the attacker profiler feed."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from core.config import settings
from core.database import get_db
from core.keys import invalidate, new_api_key
from models import ProjectCreate, ProjectDB, ProjectKeyDB, SandboxSessionDB
from .deps import current_user_id

router = APIRouter(tags=["projects"])


def _owned_project(db: Session, project_id: int, uid: int) -> ProjectDB:
    proj = db.query(ProjectDB).filter(ProjectDB.id == project_id, ProjectDB.user_id == uid).first()
    if proj is None:
        raise HTTPException(status_code=404, detail="Project not found")
    return proj


def _list_projects(db: Session, uid: int):
    projects = db.query(ProjectDB).filter(ProjectDB.user_id == uid).order_by(ProjectDB.id).all()
    prefixes: dict[int, str] = {}
    if projects:
        rows = (db.query(ProjectKeyDB.project_id, ProjectKeyDB.prefix)
                .filter(ProjectKeyDB.project_id.in_([p.id for p in projects]), ProjectKeyDB.status == "active")
                .order_by(ProjectKeyDB.id).all())
        for pid, prefix in rows:
            prefixes.setdefault(pid, prefix)
    return [{"id": p.id, "name": p.name, "prefix": prefixes.get(p.id, "none")} for p in projects]


def _create_project(db: Session, uid: int, data: ProjectCreate):
    name = data.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Project name is required")
    if db.query(ProjectDB).filter(ProjectDB.user_id == uid).count() >= settings.MAX_PROJECTS_PER_USER:
        raise HTTPException(status_code=400, detail=f"Project limit reached ({settings.MAX_PROJECTS_PER_USER})")
    proj = ProjectDB(name=name, user_id=uid)
    db.add(proj)
    db.flush()
    raw_key, key_hash = new_api_key()
    db.add(ProjectKeyDB(project_id=proj.id, key_hash=key_hash, prefix=raw_key[:8]))
    db.commit()
    return {"project_id": proj.id, "api_key": raw_key}   # the only time the full key is ever visible


# ---- current API (user comes from the token) ------------------------------------------------------------------------
@router.get("/v1/projects")
def list_projects(uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    return _list_projects(db, uid)


@router.post("/v1/projects")
def create_project(data: ProjectCreate, user_id: int | None = None, uid: int = Depends(current_user_id),
                   db: Session = Depends(get_db)):
    if user_id is not None and user_id != uid:       # legacy clients passed ?user_id=
        raise HTTPException(status_code=403, detail="Forbidden")
    return _create_project(db, uid, data)


# ---- legacy path kept for older Control Center builds ---------------------------------------------------------------
@router.get("/v1/users/{user_id}/projects", include_in_schema=False)
def get_projects_legacy(user_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    if user_id != uid:
        raise HTTPException(status_code=403, detail="Forbidden")
    return _list_projects(db, uid)


@router.post("/v1/projects/{project_id}/rotate-key")
def rotate_key(project_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    """Revokes every active key of the project and issues a new one. Takes effect on all replicas at once."""
    proj = _owned_project(db, project_id, uid)
    old = db.query(ProjectKeyDB).filter(ProjectKeyDB.project_id == proj.id, ProjectKeyDB.status == "active").all()
    old_hashes = [k.key_hash for k in old]
    for k in old:
        k.status = "revoked"
    raw_key, key_hash = new_api_key()
    db.add(ProjectKeyDB(project_id=proj.id, key_hash=key_hash, prefix=raw_key[:8]))
    db.commit()
    for h in old_hashes:
        invalidate(h)
    return {"project_id": proj.id, "api_key": raw_key}


@router.delete("/v1/projects/{project_id}", status_code=204)
def delete_project(project_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    proj = _owned_project(db, project_id, uid)
    hashes = [k.key_hash for k in proj.keys]
    db.delete(proj)                      # keys and sandbox sessions are removed by the cascade
    db.commit()
    for h in hashes:
        invalidate(h)


@router.get("/v1/projects/{project_id}/stats")
def get_stats(project_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    _owned_project(db, project_id, uid)
    S = SandboxSessionDB
    sessions, loops, deepest, types = db.query(
        func.count(S.id), func.coalesce(func.sum(S.current_stage), 0), func.coalesce(func.max(S.current_stage), 0),
        func.count(func.distinct(S.attack_type))).filter(S.project_id == project_id).one()
    return {"sessions": int(sessions), "loops": int(loops), "deepest": int(deepest), "types": int(types)}


@router.get("/v1/projects/{project_id}/sandbox-sessions")
def get_sandbox_sessions(project_id: int, limit: int = Query(200, ge=1, le=500), offset: int = Query(0, ge=0, le=100000),
                         q: str | None = Query(None, max_length=100), uid: int = Depends(current_user_id),
                         db: Session = Depends(get_db)):
    _owned_project(db, project_id, uid)
    S = SandboxSessionDB
    query = db.query(S).filter(S.project_id == project_id)
    if q:
        like = f"%{q.strip().lower()}%"
        query = query.filter(func.lower(S.attacker_ip).like(like) | func.lower(S.agent_signature).like(like) |
                             func.lower(func.coalesce(S.attack_type, "")).like(like))
    sessions = query.order_by(func.coalesce(S.last_seen, S.created_at).desc(), S.id.desc()).offset(offset).limit(limit).all()
    return [{
        "id": s.id,
        "ip": s.attacker_ip,
        "agent": s.agent_signature,
        "stage": s.current_stage,
        "log": s.ai_thought_log,
        "time": (s.last_seen or s.created_at).strftime("%H:%M:%S"),
        "last_seen": (s.last_seen or s.created_at).isoformat(),
        "type": s.attack_type or "unknown",
        "tarpit": s.tarpit_level or 0,
    } for s in sessions]
