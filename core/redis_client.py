"""Lazy Redis client with a circuit breaker: a dead Redis never slows the trap (250 ms timeout, then 10 s pause)."""
from __future__ import annotations

import logging
import threading
import time

from core.config import settings

log = logging.getLogger("hook.redis")

_client = None
_down_until = 0.0
_lock = threading.Lock()
_verified = False


def get():
    """Returns a redis client or None (not configured / temporarily down)."""
    global _client, _verified
    if not settings.REDIS_URL:
        return None
    if time.monotonic() < _down_until:
        return None
    if _client is None:
        with _lock:
            if _client is None:
                try:
                    import redis
                    _client = redis.Redis.from_url(settings.REDIS_URL, decode_responses=True, socket_timeout=0.25,
                                                   socket_connect_timeout=0.25, health_check_interval=30)
                except Exception as exc:  # bad URL / missing package
                    trip(exc)
                    return None
    return _client


def trip(exc: BaseException | None = None) -> None:
    """Mark Redis as down for 10 seconds."""
    global _down_until
    _down_until = time.monotonic() + 10
    if exc is not None:
        log.warning("redis unavailable, falling back to memory for 10s: %s", exc)


def mode() -> str:
    """'redis' when a Redis answers PING, otherwise 'memory'."""
    global _verified
    c = get()
    if c is None:
        return "memory"
    try:
        c.ping()
        return "redis"
    except Exception as exc:
        trip(exc)
        return "memory"
