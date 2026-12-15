"""POST /v1/hook/trap - called by the HOOK SDK for every suspicious request of a protected app.

Design rules:
  * the answer is built in memory and returned immediately; all database writes go to BackgroundTasks;
  * NEVER 403/429 for attacker traffic: floods get slower (delay hint) and deeper (loops), not blocked;
  * attacker-controlled fields are truncated, never rejected, so they can never make the trap fail;
  * a failing Redis / engine degrades to a generic fake answer, never to an error page.
  Status codes returned to the SDK itself (our own client, not an attacker): 401 no/garbled Authorization header,
  403 invalid API key, 429 abusive request rate for this project / invalid-key flood from one address.
"""
from __future__ import annotations

import json
import time
import logging

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session

from core import metrics
from core.database import get_db
from core.keys import resolve_project
from core.ratelimit import bad_key_attempts, trap_rate
from core.utils import clean, client_ip, normalize_ip
from engine.credentials import find_reuse
from engine.quarantine import clean_host, quarantine_seconds
from engine import classify, compute_delay, deceive, persona_label, state_store
from engine.alerts import notify as alert_notify
from engine.events import EVENTS, flush_events
from engine.risk import risk_score
from models import SandboxHookPayload, SandboxSessionDB

log = logging.getLogger("hook.trap")
router = APIRouter(tags=["trap"])


def _hydrate_from_db(st, db: Session) -> None:
    """First time this process/Redis sees the attacker: continue the loop depth recorded in the database."""
    try:
        row = db.query(SandboxSessionDB.current_stage, SandboxSessionDB.attack_type).filter(
            SandboxSessionDB.project_id == st.project_id, SandboxSessionDB.attacker_ip == st.ip).first()
        if row and (row[0] or row[1]):
            state_store.hydrate(st, row[0] or 0, row[1])
    except Exception:
        log.exception("state hydrate failed")


@router.post("/v1/hook/trap")
def hook_sandbox_engine(payload: SandboxHookPayload, request: Request, background: BackgroundTasks,
                        db: Session = Depends(get_db),
                        authorization: str | None = Header(default=None, max_length=256),
                        x_hook_sdk: str | None = Header(default=None, max_length=8)):
    caller = client_ip(request)
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing API key")
    if bad_key_attempts.blocked(caller):
        raise HTTPException(status_code=429, detail="Too many invalid API keys")
    project_id = resolve_project(db, authorization[7:].strip())
    db.close()                                               # give the connection back now: the hot path needs none (key cache)
    if project_id is None:
        bad_key_attempts.hit(caller)
        raise HTTPException(status_code=403, detail="Invalid HOOK API key")
    if trap_rate.incr(str(project_id)) > trap_rate.limit:
        raise HTTPException(status_code=429, detail="Project rate limit exceeded")

    ip = normalize_ip(clean(payload.attacker_ip, 64)) or "unknown"
    ua = clean(payload.user_agent, 512).lower()
    path = clean(payload.request_path, 1024).split("?")[0] or "/"
    query = clean(payload.payload_data, 2048)
    method = (clean(payload.method, 10) or "GET").upper()

    try:
        st = state_store.touch(project_id, ip)               # one atomic step: stage++, flood window, tarpit level
        if st.is_new:
            _hydrate_from_db(st, db)
            db.close()
        kind = classify(ua, path.lower(), method, st, payload.signals)
        if st.atype != "cred_reuse" and (st.atype in (None, "", "probe") or kind in ("ai_agent", "scanner")
                                         or (kind == "automation" and st.atype == "scraper")):
            st.atype = kind
        reused = None
        try:
            reused = find_reuse(st.seed, path, query, payload.cred_hashes)
        except Exception:
            log.exception("credential check failed")
        if reused:
            st.atype = "cred_reuse"                          # sticky: the attacker is using what we planted
        delay_ms = compute_delay(st.tarpit)
        host = clean_host(payload.host)
        was_quarantined = bool(payload.quarantined)
        vector, http_status, ctype, body = deceive(st, path, query, method, host=host, quarantined=was_quarantined)
        q_seconds = quarantine_seconds(vector, st.atype or "", st.stage, was_quarantined)
        state_store.save(st)                                 # atype + login-lure counters -> Redis

        risk = risk_score(st.atype, vector, st.stage, reused)
        metrics.inc("hook_trap_requests_total", type=st.atype or "probe", vector=vector)
        if q_seconds:
            metrics.inc("hook_quarantine_orders_total")
        EVENTS.append({"ts": time.time(), "status": http_status, "risk": risk, "pid": project_id, "ip": ip, "ua": clean(ua, 255), "path": clean(path, 120), "method": method,
                       "stage": st.stage, "atype": st.atype, "vector": vector, "tarpit": st.tarpit,
                       "delay": delay_ms, "persona": persona_label(st.seed), "reused": reused, "quarantined": was_quarantined})
        background.add_task(flush_events)
        background.add_task(alert_notify, project_id, {
            "ip": ip, "type": st.atype or "probe", "risk": risk, "stage": st.stage, "method": method, "path": clean(path, 200),
            "vector": vector, "agent": clean(ua, 200), "quarantined": was_quarantined, "reused": reused,
            "persona": persona_label(st.seed)})
    except Exception:
        log.exception("trap engine failure - serving generic decoy")
        metrics.inc("hook_trap_engine_errors_total")
        vector, http_status, ctype, delay_ms, q_seconds = "fallback", 200, "application/json", 120, 0
        body = {"data": [], "page": 1, "has_more": True, "next": "?page=2"}

    if (x_hook_sdk or "").strip() == "2":   # SDK v2: raw content type + status + tarpit hint
        raw = body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))
        return Response(content=raw, media_type=ctype.split(";")[0],
                        headers={"X-Hook-Status": str(http_status), "X-Hook-Delay-Ms": str(delay_ms), "X-Hook-Vector": vector,
                                 "X-Hook-Quarantine": str(q_seconds)})
    # legacy SDKs (hooksec <= 1.x / hook_sdk v1) expect a JSON object with HTTP 200
    return JSONResponse(status_code=200, content=body if isinstance(body, (dict, list)) else {"content": body, "content_type": ctype})
