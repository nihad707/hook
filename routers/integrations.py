"""Integrations: SDK heartbeat, read-only API tokens, blocklist feed, alert e-mail."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, Response
from sqlalchemy.orm import Session

from core.config import settings
from core.database import get_db
from core.keys import hash_key, resolve_project
from core.ratelimit import Limiter, bad_key_attempts
from core.security import parse_token
from core.utils import client_ip
from models import EMAIL_RE, ProjectDB, ProjectKeyDB, SandboxSessionDB, UserDB
from .deps import current_user_id

router = APIRouter(tags=["integrations"])
READ_PREFIX = "hookr_"
ping_write = Limiter("ping_write", 1, 600)       # at most one DB write per key per 10 minutes
ping_calls = Limiter("ping_calls", 30, 60)
_CLIENT_RE = re.compile(r"^[a-z0-9._+\- ]{1,64}$", re.I)


# ---- SDK heartbeat -------------------------------------------------------------------------------------------------
@router.post("/v1/hook/ping")
def sdk_ping(request: Request, authorization: str | None = Header(default=None, max_length=256),
             x_hook_client: str | None = Header(default=None, max_length=64), db: Session = Depends(get_db)):
    """Sent by the SDKs in the background (first request, then about every 30 minutes). Lets the Control Center show
    'SDK connected' instead of leaving a new user guessing. Carries no visitor data at all."""
    caller = client_ip(request)
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing API key")
    if bad_key_attempts.blocked(caller) or ping_calls.incr(caller) > ping_calls.limit:
        raise HTTPException(status_code=429, detail="Too many requests")
    raw = authorization[7:].strip()
    pid = resolve_project(db, raw)
    if pid is None:
        bad_key_attempts.hit(caller)
        raise HTTPException(status_code=403, detail="Invalid HOOK API key")
    if ping_write.incr(hash_key(raw)) == 1:
        client = (x_hook_client or "").strip()
        row = db.query(ProjectKeyDB).filter(ProjectKeyDB.key_hash == hash_key(raw)).first()
        if row is not None:
            row.last_used_at = datetime.now(timezone.utc)
            row.sdk = client if _CLIENT_RE.match(client) else None
            db.commit()
    return {"status": "ok"}


def _owned(db: Session, project_id: int, uid: int) -> ProjectDB:
    p = db.query(ProjectDB).filter(ProjectDB.id == project_id, ProjectDB.user_id == uid).first()
    if p is None:
        raise HTTPException(status_code=404, detail="Project not found")
    return p


@router.get("/v1/projects/{project_id}/integration")
def integration_status(project_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    proj = _owned(db, project_id, uid)
    key = (db.query(ProjectKeyDB).filter(ProjectKeyDB.project_id == proj.id, ProjectKeyDB.status == "active",
                                         ProjectKeyDB.scope == "ingest").order_by(ProjectKeyDB.id.desc()).first())
    seen = key.last_used_at if key else None
    if seen is not None and seen.tzinfo is None:
        seen = seen.replace(tzinfo=timezone.utc)
    fresh = bool(seen and datetime.now(timezone.utc) - seen < timedelta(hours=2))
    has_read = db.query(ProjectKeyDB.id).filter(ProjectKeyDB.project_id == proj.id, ProjectKeyDB.status == "active",
                                                ProjectKeyDB.scope == "read").first() is not None
    return {"sdk_connected": fresh, "sdk": key.sdk if key else None, "last_seen": seen.isoformat() if seen else None,
            "has_read_token": has_read, "alert_email": proj.alert_email}


# ---- read-only token -----------------------------------------------------------------------------------------------
@router.post("/v1/projects/{project_id}/read-token")
def create_read_token(project_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    """One read token per project (the new one replaces the old). It can only fetch the blocklist: it cannot send
    traps, read sessions or change settings."""
    proj = _owned(db, project_id, uid)
    for k in db.query(ProjectKeyDB).filter(ProjectKeyDB.project_id == proj.id, ProjectKeyDB.scope == "read",
                                           ProjectKeyDB.status == "active").all():
        k.status = "revoked"
    raw = READ_PREFIX + secrets.token_urlsafe(32)
    db.add(ProjectKeyDB(project_id=proj.id, key_hash=hash_key(raw), prefix=raw[:9], scope="read"))
    db.commit()
    return {"project_id": proj.id, "read_token": raw}


@router.delete("/v1/projects/{project_id}/read-token", status_code=204)
def revoke_read_token(project_id: int, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    proj = _owned(db, project_id, uid)
    for k in db.query(ProjectKeyDB).filter(ProjectKeyDB.project_id == proj.id, ProjectKeyDB.scope == "read",
                                           ProjectKeyDB.status == "active").all():
        k.status = "revoked"
    db.commit()


def _blocklist_auth(project_id: int, request: Request, authorization: str | None, db: Session) -> None:
    """Read token of this project, or the owner's normal session token."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    raw = authorization[7:].strip()
    caller = client_ip(request)
    if bad_key_attempts.blocked(caller):
        raise HTTPException(status_code=429, detail="Too many invalid tokens")
    if raw.startswith(READ_PREFIX):
        row = db.query(ProjectKeyDB).filter(ProjectKeyDB.key_hash == hash_key(raw), ProjectKeyDB.scope == "read",
                                            ProjectKeyDB.status == "active").first()
        if row is None or row.project_id != project_id:
            bad_key_attempts.hit(caller)
            raise HTTPException(status_code=403, detail="Invalid read token")
        return
    parsed = parse_token(raw)
    if parsed is None:
        raise HTTPException(status_code=401, detail="Session expired, please log in again")
    user = db.get(UserDB, parsed[0])
    if user is None or int(user.token_version or 0) != parsed[1]:
        raise HTTPException(status_code=401, detail="Session expired, please log in again")
    _owned(db, project_id, user.id)


def _public_ip(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(ip) if ip.is_global else None          # never publish private, loopback, link-local or reserved addresses


_FORMATS = {"txt", "json", "nginx", "iptables", "cloudflare"}


@router.get("/v1/projects/{project_id}/blocklist")
def blocklist(project_id: int, request: Request, min_risk: int = Query(85, ge=1, le=100), days: int = Query(7, ge=1, le=90),
              format: str = Query("txt", max_length=12), authorization: str | None = Header(default=None, max_length=256),
              db: Session = Depends(get_db)):
    """Addresses of attackers that crossed `min_risk` in the last `days` days. A feed for firewalls, WAFs and fail2ban.
    Shared addresses (NAT, VPN, mobile carriers) can hide innocent users: review before enforcing permanently."""
    if format not in _FORMATS:
        raise HTTPException(status_code=422, detail="format must be one of " + ", ".join(sorted(_FORMATS)))
    _blocklist_auth(project_id, request, authorization, db)
    since = datetime.now(timezone.utc) - timedelta(days=days)
    S = SandboxSessionDB
    rows = (db.query(S.attacker_ip, S.risk, S.attack_type, S.last_seen)
            .filter(S.project_id == project_id, S.risk >= min_risk, S.last_seen >= since)
            .order_by(S.risk.desc(), S.last_seen.desc()).limit(settings.BLOCKLIST_MAX * 2).all())
    items = []
    for ip_raw, risk, atype, seen in rows:
        ip = _public_ip(ip_raw or "")
        if ip:
            items.append({"ip": ip, "risk": int(risk or 0), "type": atype or "probe"})
        if len(items) >= settings.BLOCKLIST_MAX:
            break
    headers = {"Cache-Control": "no-store"}
    if format == "json":
        return Response(json.dumps({"generated": datetime.now(timezone.utc).isoformat(), "min_risk": min_risk, "days": days,
                                    "items": items}), media_type="application/json", headers=headers)
    if format == "cloudflare":
        return Response(json.dumps([{"ip": i["ip"], "comment": f"hook {i['type']} risk {i['risk']}"} for i in items]),
                        media_type="application/json", headers=headers)
    head = f"# HOOK blocklist: risk>={min_risk}, last {days} days, {len(items)} addresses\n"
    if format == "nginx":
        body = head.replace("#", "#", 1) + "".join(f"deny {i['ip']};\n" for i in items)
    elif format == "iptables":
        body = head + "".join(f"-A INPUT -s {i['ip']} -j DROP\n" if ":" not in i["ip"] else f"# ipv6 {i['ip']}\n" for i in items)
    else:
        body = head + "".join(i["ip"] + "\n" for i in items)
    return PlainTextResponse(body, headers=headers)


# ---- alert e-mail --------------------------------------------------------------------------------------------------
def validate_alert_email(value: str | None) -> str | None:
    v = (value or "").strip().lower()
    if not v:
        return None
    if not EMAIL_RE.match(v) or "\n" in v or "\r" in v:
        raise HTTPException(status_code=422, detail="Enter a valid e-mail address")
    return v
