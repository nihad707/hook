"""Projects, API keys and the attacker profiler feed."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import func
from sqlalchemy.orm import Session

from core.config import settings
from core.database import get_db
from core.keys import invalidate, new_api_key
from engine import alerts
from models import AlertSettings, ProjectCreate, ProjectDB, ProjectKeyDB, ProjectSettings, SandboxSessionDB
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
                .filter(ProjectKeyDB.project_id.in_([p.id for p in projects]), ProjectKeyDB.status == "active",
                        ProjectKeyDB.scope == "ingest").order_by(ProjectKeyDB.id).all())
        for pid, prefix in rows:
            prefixes.setdefault(pid, prefix)
    return [{"id": p.id, "name": p.name, "prefix": prefixes.get(p.id, "none"), "alerts": bool(p.alert_url),
             "retention_days": p.retention_days or settings.SESSION_RETENTION_DAYS} for p in projects]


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
    old = db.query(ProjectKeyDB).filter(ProjectKeyDB.project_id == proj.id, ProjectKeyDB.status == "active",
                                        ProjectKeyDB.scope == "ingest").all()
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
    high = db.query(func.count(S.id)).filter(S.project_id == project_id, S.risk >= 70).scalar() or 0
    quar = db.query(func.count(S.id)).filter(S.project_id == project_id, S.quarantined > 0).scalar() or 0
    reused = db.query(func.count(S.id)).filter(S.project_id == project_id, S.reused_credential.isnot(None)).scalar() or 0
    return {"sessions": int(sessions), "loops": int(loops), "deepest": int(deepest), "types": int(types),
            "high_risk": int(high), "quarantined": int(quar), "cred_reuse": int(reused)}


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
        "risk": s.risk or 0,
        "quarantined": s.quarantined or 0,
        "reused": s.reused_credential,
    } for s in sessions]


# ---- privacy: export and erasure -----------------------------------------------------------------------------------
def _csv_safe(v) -> str:
    """Attacker-controlled text must not turn into a spreadsheet formula."""
    t = "" if v is None else str(v)
    return "'" + t if t[:1] in ("=", "+", "-", "@", "\t", "\r") else t


@router.get("/v1/projects/{project_id}/export")
def export_sessions(project_id: int, format: str = Query("json", pattern="^(json|csv)$"), uid: int = Depends(current_user_id),
                    db: Session = Depends(get_db)):
    proj = _owned_project(db, project_id, uid)
    rows = db.query(SandboxSessionDB).filter(SandboxSessionDB.project_id == proj.id).order_by(SandboxSessionDB.id).limit(100000).all()
    cols = ["id", "ip", "type", "risk", "stage", "tarpit", "quarantined_requests", "reused_credential", "agent", "created_at", "last_seen", "log"]

    def rec(s):
        return [s.id, s.attacker_ip, s.attack_type or "unknown", s.risk or 0, s.current_stage, s.tarpit_level or 0, s.quarantined or 0,
                s.reused_credential, s.agent_signature, s.created_at.isoformat() if s.created_at else None,
                s.last_seen.isoformat() if s.last_seen else None, s.ai_thought_log]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(cols)
        for s in rows:
            w.writerow([_csv_safe(x) for x in rec(s)])
        return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="hook-{proj.id}-{stamp}.csv"'})
    return Response(json.dumps([dict(zip(cols, rec(s))) for s in rows]), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="hook-{proj.id}-{stamp}.json"'})


@router.delete("/v1/projects/{project_id}/sessions")
def erase_sessions(project_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    """Right to erasure: removes every recorded session of the project (IPs, agents, logs)."""
    proj = _owned_project(db, project_id, uid)
    n = db.query(SandboxSessionDB).filter(SandboxSessionDB.project_id == proj.id).delete(synchronize_session=False)
    db.commit()
    return {"deleted": int(n)}


@router.delete("/v1/projects/{project_id}/sessions/{session_id}", status_code=204)
def erase_session(project_id: int, session_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    proj = _owned_project(db, project_id, uid)
    n = db.query(SandboxSessionDB).filter(SandboxSessionDB.project_id == proj.id, SandboxSessionDB.id == session_id).delete(synchronize_session=False)
    db.commit()
    if not n:
        raise HTTPException(status_code=404, detail="Session not found")


@router.patch("/v1/projects/{project_id}/settings")
def update_settings(project_id: int, data: ProjectSettings, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    proj = _owned_project(db, project_id, uid)
    if "retention_days" in data.model_fields_set:
        proj.retention_days = data.retention_days
    if "alert_email" in data.model_fields_set:
        from .integrations import validate_alert_email
        proj.alert_email = validate_alert_email(data.alert_email)
    db.commit()
    alerts.invalidate(proj.id)
    return {"retention_days": proj.retention_days or settings.SESSION_RETENTION_DAYS, "alert_email": proj.alert_email}


# ---- alerts ---------------------------------------------------------------------------------------------------------
def _alert_view(p: ProjectDB, secret: str | None = None):
    out = {"url": p.alert_url, "kind": p.alert_kind or "generic", "min_risk": p.alert_min_risk or 70, "enabled": bool(p.alert_url)}
    if secret:
        out["secret"] = secret          # shown once: used to verify X-Hook-Signature
    return out


@router.get("/v1/projects/{project_id}/alerts")
def get_alerts(project_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    return _alert_view(_owned_project(db, project_id, uid))


@router.put("/v1/projects/{project_id}/alerts")
def set_alerts(project_id: int, data: AlertSettings, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    proj = _owned_project(db, project_id, uid)
    url = (data.url or "").strip()
    secret = None
    if not url:
        proj.alert_url, proj.alert_secret = None, None
    else:
        try:
            url = alerts.validate_webhook_url(url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        if url != proj.alert_url or data.rotate_secret or not proj.alert_secret:
            secret = alerts.new_secret()
            proj.alert_secret = secret
        proj.alert_url = url
    proj.alert_kind, proj.alert_min_risk = (alerts.detect_kind(url, data.kind) if url else data.kind), data.min_risk
    db.commit()
    alerts.invalidate(proj.id)
    return _alert_view(proj, secret)


@router.post("/v1/projects/{project_id}/alerts/test")
def test_alerts(project_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    proj = _owned_project(db, project_id, uid)
    if not proj.alert_url:
        raise HTTPException(status_code=400, detail="No webhook configured")
    try:
        status = alerts.send_test({"url": proj.alert_url, "secret": proj.alert_secret or "", "kind": proj.alert_kind or "generic", "name": proj.name})
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Delivery failed: {str(exc)[:200]}")
    ok = 200 <= status < 400
    return {"delivered": ok, "status": status, "response": "" if ok else alerts.last_response()}
