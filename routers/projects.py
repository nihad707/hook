"""Projects, API keys and the attacker profiler feed."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import func
from sqlalchemy.orm import Session

from core import perms
from core.config import settings
from core.database import get_db
from core.keys import invalidate, new_api_key
from core.utils import client_ip
from engine import alerts
from models import (AlertSettings, AlertTest, KeyCreate, MembershipDB, OrganizationDB, ProjectCreate, SessionEventDB, ProjectDB, ProjectKeyDB, ProjectSettings,
                    SandboxSessionDB)
from .deps import current_user_id

router = APIRouter(tags=["projects"])


def _owned_project(db: Session, project_id: int, uid: int, perm: str = "project.view") -> ProjectDB:
    """Kept under its old name: returns the project if the user's role in its organization allows `perm`."""
    return perms.project_access(db, project_id, uid, perm)[0]


def _ip(request: Request | None) -> str:
    return client_ip(request) if request is not None else ""


def _list_projects(db: Session, uid: int):
    members = db.query(MembershipDB.org_id, MembershipDB.role, OrganizationDB.name).join(
        OrganizationDB, OrganizationDB.id == MembershipDB.org_id).filter(MembershipDB.user_id == uid).all()
    roles = {m[0]: (m[1], m[2]) for m in members}
    projects = (db.query(ProjectDB).filter(ProjectDB.org_id.in_(list(roles))).order_by(ProjectDB.id).all()) if roles else []
    prefixes: dict[int, str] = {}
    counts: dict[int, int] = {}
    if projects:
        rows = (db.query(ProjectKeyDB.project_id, ProjectKeyDB.prefix, ProjectKeyDB.scope)
                .filter(ProjectKeyDB.project_id.in_([p.id for p in projects]), ProjectKeyDB.status == "active").order_by(ProjectKeyDB.id).all())
        for pid, prefix, scope in rows:
            counts[pid] = counts.get(pid, 0) + 1
            if scope == "ingest":
                prefixes.setdefault(pid, prefix)
    out = []
    for p in projects:
        role, org_name = roles[p.org_id]
        out.append({"id": p.id, "name": p.name, "prefix": prefixes.get(p.id, "none"),
                    "alerts": bool(p.alert_url or p.alert_email or p.alert_tg_token), "tokens": counts.get(p.id, 0),
                    "retention_days": p.retention_days or settings.SESSION_RETENTION_DAYS,
                    "org_id": p.org_id, "org": org_name, "role": role, "permissions": sorted(perms.ROLE_PERMS[role])})
    return out


def _create_project(db: Session, uid: int, data: ProjectCreate, request: Request | None = None):
    name = data.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Project name is required")
    org_id = data.org_id
    if org_id is None:       # default: an organization where the user may create projects (his own workspace first)
        mine = db.query(MembershipDB).filter(MembershipDB.user_id == uid).order_by(MembershipDB.id).all()
        mine = [m for m in mine if perms.can(m.role, "project.create")]
        if not mine:
            raise HTTPException(status_code=403, detail="Your role does not allow creating projects")
        org_id = mine[0].org_id
    perms.org_access(db, org_id, uid, "project.create")
    if db.query(ProjectDB).filter(ProjectDB.org_id == org_id).count() >= settings.MAX_PROJECTS_PER_USER:
        raise HTTPException(status_code=400, detail=f"Project limit reached ({settings.MAX_PROJECTS_PER_USER})")
    proj = ProjectDB(name=name, user_id=uid, org_id=org_id)
    db.add(proj)
    db.flush()
    raw_key, key_hash = new_api_key()
    db.add(ProjectKeyDB(project_id=proj.id, key_hash=key_hash, prefix=raw_key[:8], name="Default", created_by=uid))
    perms.audit(db, uid, org_id, "project.create", name, proj.id, _ip(request))
    db.commit()
    return {"project_id": proj.id, "api_key": raw_key}   # the only time the full key is ever visible


# ---- current API (user comes from the token) ------------------------------------------------------------------------
@router.get("/v1/projects")
def list_projects(uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    return _list_projects(db, uid)


@router.post("/v1/projects")
def create_project(data: ProjectCreate, request: Request, user_id: int | None = None, uid: int = Depends(current_user_id),
                   db: Session = Depends(get_db)):
    if user_id is not None and user_id != uid:       # legacy clients passed ?user_id=
        raise HTTPException(status_code=403, detail="Forbidden")
    return _create_project(db, uid, data, request)


# ---- legacy path kept for older Control Center builds ---------------------------------------------------------------
@router.get("/v1/users/{user_id}/projects", include_in_schema=False)
def get_projects_legacy(user_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    if user_id != uid:
        raise HTTPException(status_code=403, detail="Forbidden")
    return _list_projects(db, uid)


@router.post("/v1/projects/{project_id}/rotate-key")
def rotate_key(project_id: int, request: Request, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    """Revokes every active SDK key of the project and issues a new one. Takes effect on all replicas at once."""
    proj = _owned_project(db, project_id, uid, "keys.manage")
    old = db.query(ProjectKeyDB).filter(ProjectKeyDB.project_id == proj.id, ProjectKeyDB.status == "active",
                                        ProjectKeyDB.scope == "ingest").all()
    old_hashes = [k.key_hash for k in old]
    for k in old:
        k.status = "revoked"
    raw_key, key_hash = new_api_key()
    db.add(ProjectKeyDB(project_id=proj.id, key_hash=key_hash, prefix=raw_key[:8], name="Default", created_by=uid))
    perms.audit(db, uid, proj.org_id, "key.rotate", proj.name, proj.id, _ip(request))
    db.commit()
    for h in old_hashes:
        invalidate(h)
    return {"project_id": proj.id, "api_key": raw_key}


@router.delete("/v1/projects/{project_id}", status_code=204)
def delete_project(project_id: int, request: Request, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    proj = _owned_project(db, project_id, uid, "project.delete")
    hashes = [k.key_hash for k in proj.keys]
    perms.audit(db, uid, proj.org_id, "project.delete", proj.name, None, _ip(request))
    db.query(SessionEventDB).filter(SessionEventDB.project_id == proj.id).delete(synchronize_session=False)
    db.delete(proj)                      # keys and sandbox sessions are removed by the cascade
    db.commit()
    for h in hashes:
        invalidate(h)


@router.get("/v1/projects/{project_id}/stats")
def get_stats(project_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    _owned_project(db, project_id, uid, "project.view")
    S = SandboxSessionDB
    sessions, loops, deepest, types = db.query(
        func.count(S.id), func.coalesce(func.sum(S.current_stage), 0), func.coalesce(func.max(S.current_stage), 0),
        func.count(func.distinct(S.attack_type))).filter(S.project_id == project_id).one()
    high = db.query(func.count(S.id)).filter(S.project_id == project_id, S.risk >= 70).scalar() or 0
    quar = db.query(func.count(S.id)).filter(S.project_id == project_id, S.quarantined > 0).scalar() or 0
    reused = db.query(func.count(S.id)).filter(S.project_id == project_id, S.reused_credential.isnot(None)).scalar() or 0
    return {"sessions": int(sessions), "loops": int(loops), "deepest": int(deepest), "types": int(types),
            "high_risk": int(high), "quarantined": int(quar), "cred_reuse": int(reused)}


def _intel_map(db: Session, ips: list[str]) -> dict:
    """Cached IP intelligence only (never a network call): used to decorate lists."""
    import json as _json
    from models import IpIntelDB
    out: dict = {}
    if ips:
        for rec in db.query(IpIntelDB).filter(IpIntelDB.ip.in_(list(set(ips)))).all():
            try:
                out[rec.ip] = _json.loads(rec.data or "{}")
            except ValueError:
                pass
    return out


def _utc(d):
    from datetime import timezone as _tz
    return d if d.tzinfo else d.replace(tzinfo=_tz.utc)


@router.get("/v1/projects/{project_id}/sessions/{session_id}")
def get_session_detail(project_id: int, session_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    """Everything about one attacker: the plain-language story, the request timeline and what is known about the IP."""
    from engine import ipintel, story
    from models import SessionEventDB
    _owned_project(db, project_id, uid, "data.view")
    s = db.get(SandboxSessionDB, session_id)
    if s is None or s.project_id != project_id:
        raise HTTPException(status_code=404, detail="Session not found")
    first, last = _utc(s.created_at), _utc(s.last_seen or s.created_at)
    rows = (db.query(SessionEventDB).filter(SessionEventDB.project_id == project_id, SessionEventDB.ip == s.attacker_ip)
            .order_by(SessionEventDB.ts, SessionEventDB.id).limit(300).all())
    events = [{"ts": _utc(r.ts).isoformat(), "method": r.method, "path": r.path, "vector": r.vector, "atype": r.atype, "risk": r.risk,
               "status": r.http_status, "quarantined": r.quarantined, "reused": r.reused} for r in rows]
    intel = ipintel.lookup(s.attacker_ip, db=db, allow_network=False)
    sess = {"id": s.id, "ip": s.attacker_ip, "agent": s.agent_signature, "type": s.attack_type or "probe", "risk": s.risk or 0,
            "stage": s.current_stage, "quarantined": s.quarantined or 0, "reused": s.reused_credential,
            "first_seen": first.isoformat(), "last_seen": last.isoformat(), "tarpit": s.tarpit_level or 0}
    return {"session": sess, "ip_info": intel, "events": events, "story": story.build_story(sess, events, intel),
            "legacy_log": s.ai_thought_log if not events else None}


@router.post("/v1/projects/{project_id}/ip/{ip}")
def lookup_ip(project_id: int, ip: str, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    """Look an address up now (only addresses that hit this project, so the endpoint cannot be used as a free lookup service)."""
    from engine import ipintel
    _owned_project(db, project_id, uid, "data.view")
    if not db.query(SandboxSessionDB.id).filter(SandboxSessionDB.project_id == project_id, SandboxSessionDB.attacker_ip == ip).first():
        raise HTTPException(status_code=404, detail="Unknown address for this project")
    return ipintel.lookup(ip, db=db)


@router.get("/v1/projects/{project_id}/sandbox-sessions")
def get_sandbox_sessions(project_id: int, limit: int = Query(200, ge=1, le=500), offset: int = Query(0, ge=0, le=100000),
                         q: str | None = Query(None, max_length=100), uid: int = Depends(current_user_id),
                         db: Session = Depends(get_db)):
    _owned_project(db, project_id, uid, "data.view")
    S = SandboxSessionDB
    query = db.query(S).filter(S.project_id == project_id)
    if q:
        like = f"%{q.strip().lower()}%"
        query = query.filter(func.lower(S.attacker_ip).like(like) | func.lower(S.agent_signature).like(like) |
                             func.lower(func.coalesce(S.attack_type, "")).like(like))
    sessions = query.order_by(func.coalesce(S.last_seen, S.created_at).desc(), S.id.desc()).offset(offset).limit(limit).all()
    intel = _intel_map(db, [s.attacker_ip for s in sessions])
    return [{
        "id": s.id,
        "country": intel.get(s.attacker_ip, {}).get("country"),
        "country_code": intel.get(s.attacker_ip, {}).get("country_code"),
        "flag": intel.get(s.attacker_ip, {}).get("flag"),
        "city": intel.get(s.attacker_ip, {}).get("city"),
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
    proj = _owned_project(db, project_id, uid, "data.export")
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
    proj = _owned_project(db, project_id, uid, "data.erase")
    n = db.query(SandboxSessionDB).filter(SandboxSessionDB.project_id == proj.id).delete(synchronize_session=False)
    db.query(SessionEventDB).filter(SessionEventDB.project_id == proj.id).delete(synchronize_session=False)
    perms.audit(db, uid, proj.org_id, "data.erase_all", f"{n} sessions", proj.id)
    db.commit()
    return {"deleted": int(n)}


@router.delete("/v1/projects/{project_id}/sessions/{session_id}", status_code=204)
def erase_session(project_id: int, session_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    proj = _owned_project(db, project_id, uid, "data.erase")
    row = db.query(SandboxSessionDB).filter(SandboxSessionDB.project_id == proj.id, SandboxSessionDB.id == session_id).first()
    n = 0
    if row is not None:
        db.query(SessionEventDB).filter(SessionEventDB.project_id == proj.id, SessionEventDB.ip == row.attacker_ip).delete(synchronize_session=False)
        db.delete(row)
        n = 1
        perms.audit(db, uid, proj.org_id, "data.erase_one", row.attacker_ip, proj.id)
    db.commit()
    if not n:
        raise HTTPException(status_code=404, detail="Session not found")


@router.patch("/v1/projects/{project_id}/settings")
def update_settings(project_id: int, data: ProjectSettings, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    proj = _owned_project(db, project_id, uid, "project.edit")
    if "retention_days" in data.model_fields_set:
        proj.retention_days = data.retention_days
    if "alert_email" in data.model_fields_set:
        from .integrations import validate_alert_email
        proj.alert_email = validate_alert_email(data.alert_email)
    db.commit()
    alerts.invalidate(proj.id)
    return {"retention_days": proj.retention_days or settings.SESSION_RETENTION_DAYS, "alert_email": proj.alert_email}


# ---- alerts: every channel on one page --------------------------------------------------------------------------------
def _alert_view(p: ProjectDB, secret: str | None = None):
    from core import mailer
    out = {
        "min_risk": p.alert_min_risk or 70,
        "webhook": {"url": p.alert_url, "kind": p.alert_kind or "generic", "enabled": bool(p.alert_url)},
        "telegram": {"enabled": bool(p.alert_tg_token and p.alert_tg_chat), "chat": p.alert_tg_chat,
                     "token_hint": ("…" + p.alert_tg_token[-4:]) if p.alert_tg_token else None},
        "email": {"address": p.alert_email, "enabled": bool(p.alert_email), "mail_ready": mailer.enabled()},
        # flat fields kept for older Control Center builds
        "url": p.alert_url, "kind": p.alert_kind or "generic", "enabled": bool(p.alert_url),
    }
    if secret:
        out["secret"] = secret          # shown once: used to verify X-Hook-Signature
    return out


@router.get("/v1/projects/{project_id}/alerts")
def get_alerts(project_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    return _alert_view(_owned_project(db, project_id, uid, "alerts.manage"))


@router.put("/v1/projects/{project_id}/alerts")
def set_alerts(project_id: int, data: AlertSettings, request: Request, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    proj = _owned_project(db, project_id, uid, "alerts.manage")
    sent = data.model_fields_set
    secret = None
    url = (data.url or "").strip()
    if "url" in sent or "kind" in sent:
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
        proj.alert_kind = alerts.detect_kind(url, data.kind) if url else data.kind
    if "min_risk" in sent:
        proj.alert_min_risk = data.min_risk
    if "telegram_token" in sent or "telegram_chat" in sent:
        tok = (data.telegram_token or "").strip()
        chat = (data.telegram_chat or "").strip()
        if "telegram_token" in sent and not tok:
            proj.alert_tg_token, proj.alert_tg_chat = None, None          # switched off
        else:
            if tok:
                if not alerts.TG_TOKEN_RE.match(tok):
                    raise HTTPException(status_code=422, detail="That does not look like a Telegram bot token (123456789:AA...). Get it from @BotFather.")
                proj.alert_tg_token = tok
            if chat:
                if not alerts.TG_CHAT_RE.match(chat):
                    raise HTTPException(status_code=422, detail="Chat id must be a number (e.g. 123456789 or -1001234567890) or @channelname")
                proj.alert_tg_chat = chat
            if proj.alert_tg_token and not proj.alert_tg_chat:
                raise HTTPException(status_code=422, detail="Add the chat id too (send a message to your bot, then open api.telegram.org/bot<token>/getUpdates)")
    if "email" in sent:
        from .integrations import validate_alert_email
        proj.alert_email = validate_alert_email(data.email)
    perms.audit(db, uid, proj.org_id, "alerts.update", proj.name, proj.id, _ip(request))
    db.commit()
    alerts.invalidate(proj.id)
    return _alert_view(proj, secret)


@router.post("/v1/projects/{project_id}/alerts/test")
def test_alerts(project_id: int, data: AlertTest | None = None, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    proj = _owned_project(db, project_id, uid, "alerts.manage")
    cfg = {"url": proj.alert_url, "secret": proj.alert_secret or "", "kind": proj.alert_kind or "generic", "name": proj.name,
           "email": proj.alert_email, "tg_token": proj.alert_tg_token, "tg_chat": proj.alert_tg_chat}
    channel = (data.channel if data else "all")
    wanted = ["webhook", "telegram", "email"] if channel == "all" else [channel]
    results = []
    for ch in wanted:
        configured = {"webhook": cfg["url"], "telegram": cfg["tg_token"], "email": cfg["email"]}[ch]
        if channel == "all" and not configured:
            continue                        # "test all" only tests what is switched on
        results.append(alerts.test_channel(cfg, ch))
    if not results:
        raise HTTPException(status_code=400, detail="No alert channel is configured yet")
    first = results[0]
    return {"results": results, "delivered": all(r["ok"] for r in results),
            "status": first.get("status", 200 if first["ok"] else 502),
            "response": "" if first["ok"] else first.get("raw", first["detail"])}
