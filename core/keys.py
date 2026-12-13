"""API keys: generation, hashing and a cache shared by all replicas (Redis) with a process-local fallback."""
from __future__ import annotations

import hashlib
import secrets
import threading
import time

from sqlalchemy.orm import Session

from core import redis_client
from core.config import settings

KEY_PREFIX = "hook_"
_MAX_KEY_LEN = 100
_mem: dict[str, tuple[int, float]] = {}      # key_hash -> (project_id or 0, expires_at)
_lock = threading.Lock()
_NEG_TTL = 30


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def new_api_key() -> tuple[str, str]:
    raw = KEY_PREFIX + secrets.token_urlsafe(32)
    return raw, hash_key(raw)


def _cache_get(h: str) -> int | None:
    r = redis_client.get()
    if r is not None:
        try:
            v = r.get(f"hook:key:{h}")
            if v is not None:
                return int(v)
        except Exception as exc:
            redis_client.trip(exc)
    with _lock:
        v = _mem.get(h)
        if v and v[1] > time.monotonic():
            return v[0]
    return None


def _cache_set(h: str, pid: int) -> None:
    ttl = settings.KEY_CACHE_TTL if pid else _NEG_TTL
    r = redis_client.get()
    if r is not None:
        try:
            r.set(f"hook:key:{h}", pid, ex=ttl)
        except Exception as exc:
            redis_client.trip(exc)
    with _lock:
        if len(_mem) > 20000:
            now = time.monotonic()
            for k in [k for k, v in _mem.items() if v[1] <= now]:
                _mem.pop(k, None)
        _mem[h] = (pid, time.monotonic() + ttl)


def invalidate(h: str) -> None:
    """Call after rotating/deleting a key: effective on every replica immediately."""
    r = redis_client.get()
    if r is not None:
        try:
            r.delete(f"hook:key:{h}")
        except Exception as exc:
            redis_client.trip(exc)
    with _lock:
        _mem.pop(h, None)


def resolve_project(db: Session, raw: str) -> int | None:
    """Returns the project id for an active API key or None."""
    from models import ProjectKeyDB
    if not raw or len(raw) > _MAX_KEY_LEN or not raw.startswith(KEY_PREFIX):
        return None
    h = hash_key(raw)
    cached = _cache_get(h)
    if cached is not None:
        return cached or None
    row = db.query(ProjectKeyDB.project_id).filter(ProjectKeyDB.key_hash == h, ProjectKeyDB.status == "active",
                                                                   ProjectKeyDB.scope == "ingest").first()
    pid = int(row[0]) if row else 0
    _cache_set(h, pid)
    return pid or None
