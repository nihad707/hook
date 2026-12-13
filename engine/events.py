"""Write-behind: the trap answers first, sessions are written to the database afterwards in batches."""
from __future__ import annotations

import logging
import threading
from collections import deque
from datetime import datetime, timedelta, timezone

from sqlalchemy.exc import IntegrityError

from core import metrics
from core.config import settings
from core.database import SessionLocal
from models import SandboxSessionDB

log = logging.getLogger("hook.events")

EVENTS: deque = deque(maxlen=50000)          # bounded: a DB outage can never exhaust memory
_flush_lock = threading.Lock()


def _trim(log_text: str) -> str:
    lines = log_text.split("\n")[-settings.LOG_MAX_LINES:]
    return "\n".join(lines)[-settings.LOG_MAX_CHARS:]


def _line(e: dict) -> str:
    line = f"[Loop Stage {e['stage']}] {e['atype']} · {e['method']} {e['path']} → {e['vector']}"
    if e.get("quarantined"):
        line += "  [quarantine]"
    if e.get("reused"):
        line += f"  ⚠ USED LEAKED CREDENTIAL: {e['reused']}"
    return line


def _write(batch: list) -> None:
    groups: dict[tuple, list] = {}
    for e in batch:
        groups.setdefault((e["pid"], e["ip"]), []).append(e)
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        for (pid, ip), evs in groups.items():
            last = evs[-1]
            new_lines = "\n".join(_line(e) for e in evs)
            for attempt in (1, 2):
                try:
                    row = db.query(SandboxSessionDB).filter(SandboxSessionDB.project_id == pid,
                                                            SandboxSessionDB.attacker_ip == ip).first()
                    if row is None:
                        row = SandboxSessionDB(project_id=pid, attacker_ip=ip, created_at=now,
                                               ai_thought_log=f"persona: {last['persona']}\n" + new_lines)
                        db.add(row)
                    else:
                        row.ai_thought_log = _trim((row.ai_thought_log or "") + "\n" + new_lines)
                    row.agent_signature = last["ua"] or row.agent_signature or ""
                    row.current_stage = max(row.current_stage or 0, last["stage"])
                    row.attack_type = last["atype"]
                    row.risk = max(row.risk or 0, *(e.get("risk", 0) for e in evs))
                    row.quarantined = (row.quarantined or 0) + sum(1 for e in evs if e.get("quarantined"))
                    reused = [e["reused"] for e in evs if e.get("reused")]
                    if reused:
                        row.reused_credential = str(reused[-1])[:64]
                    row.tarpit_level = last["tarpit"]
                    row.last_seen = now
                    db.commit()
                    break
                except IntegrityError:           # another worker inserted the same attacker at the same time
                    db.rollback()
                except Exception:
                    db.rollback()
                    metrics.inc("hook_event_write_failures_total")
                    log.exception("session write failed (project=%s ip=%s)", pid, ip)
                    break


def flush_events(drain: bool = False) -> None:
    """Writes queued events. Safe to call from many requests: only one flush runs at a time."""
    if not EVENTS:
        return
    if not _flush_lock.acquire(blocking=drain):
        return
    try:
        while EVENTS:
            batch = []
            while EVENTS and len(batch) < 2000:
                try:
                    batch.append(EVENTS.popleft())
                except IndexError:
                    break
            if batch:
                _write(batch)
            if not drain:
                break
    finally:
        _flush_lock.release()


def purge_old_sessions(days: int | None = None) -> int:
    """Retention: per-project retention_days when set, HOOK_SESSION_RETENTION_DAYS for everybody else."""
    from models import ProjectDB
    days = settings.SESSION_RETENTION_DAYS if days is None else days
    now = datetime.now(timezone.utc)
    total = 0
    with SessionLocal() as db:
        custom = db.query(ProjectDB.id, ProjectDB.retention_days).filter(ProjectDB.retention_days.isnot(None)).all()
        for pid, rd in custom:
            total += db.query(SandboxSessionDB).filter(
                SandboxSessionDB.project_id == pid, SandboxSessionDB.last_seen < now - timedelta(days=int(rd))
            ).delete(synchronize_session=False)
        if days > 0:
            q = db.query(SandboxSessionDB).filter(SandboxSessionDB.last_seen < now - timedelta(days=days))
            if custom:
                q = q.filter(SandboxSessionDB.project_id.notin_([c[0] for c in custom]))
            total += q.delete(synchronize_session=False)
        db.commit()
    return total
