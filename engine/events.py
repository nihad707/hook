"""Write-behind: the trap answers first, sessions are written to the database afterwards in batches."""
from __future__ import annotations

import logging
import threading
from collections import deque
from datetime import datetime, timedelta, timezone

from sqlalchemy.exc import IntegrityError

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
                    row.tarpit_level = last["tarpit"]
                    row.last_seen = now
                    db.commit()
                    break
                except IntegrityError:           # another worker inserted the same attacker at the same time
                    db.rollback()
                except Exception:
                    db.rollback()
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
    days = settings.SESSION_RETENTION_DAYS if days is None else days
    if days <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    with SessionLocal() as db:
        n = db.query(SandboxSessionDB).filter(SandboxSessionDB.last_seen < cutoff).delete(synchronize_session=False)
        db.commit()
        return n
