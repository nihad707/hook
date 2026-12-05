"""Fixed-window counters: Redis when available, process memory otherwise.

Used for login brute-force protection, registration limits and trap-endpoint abuse limits.
429 is returned only on OUR endpoints (never to attacker traffic served by the trap engine).
"""
from __future__ import annotations

import threading
import time

from core import redis_client
from core.config import settings


class Limiter:
    def __init__(self, name: str, limit: int, window: int) -> None:
        self.name, self.limit, self.window = name, limit, window
        self._mem: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def _rkey(self, key: str) -> str:
        return f"hook:rl:{self.name}:{key}"

    def incr(self, key: str) -> int:
        """Counts one event and returns the count inside the current window."""
        r = redis_client.get()
        if r is not None:
            try:
                k = self._rkey(key)
                pipe = r.pipeline()
                pipe.incr(k)
                pipe.expire(k, self.window, nx=True)
                return int(pipe.execute()[0])
            except Exception as exc:
                redis_client.trip(exc)
        now = time.monotonic()
        with self._lock:
            if len(self._mem) > 20000:
                self._mem = {k: v for k, v in self._mem.items() if v[1] > now}
            cnt, exp = self._mem.get(key, (0, 0.0))
            if exp <= now:
                cnt, exp = 0, now + self.window
            cnt += 1
            self._mem[key] = (cnt, exp)
            return cnt

    def count(self, key: str) -> int:
        r = redis_client.get()
        if r is not None:
            try:
                return int(r.get(self._rkey(key)) or 0)
            except Exception as exc:
                redis_client.trip(exc)
        now = time.monotonic()
        with self._lock:
            cnt, exp = self._mem.get(key, (0, 0.0))
            return cnt if exp > now else 0

    def hit(self, key: str) -> None:
        self.incr(key)

    def blocked(self, key: str) -> bool:
        return self.count(key) >= self.limit

    def reset(self, key: str) -> None:
        r = redis_client.get()
        if r is not None:
            try:
                r.delete(self._rkey(key))
            except Exception as exc:
                redis_client.trip(exc)
        with self._lock:
            self._mem.pop(key, None)


login_failures = Limiter("login", settings.LOGIN_MAX_FAILURES, settings.LOGIN_LOCK_SECONDS)             # per ip|email
login_failures_email = Limiter("login_email", settings.LOGIN_MAX_FAILURES * 5, settings.LOGIN_LOCK_SECONDS)  # per email
register_attempts = Limiter("register", settings.REGISTER_MAX_PER_HOUR, 3600)
trap_rate = Limiter("trap", settings.TRAP_RATE_PER_MIN, 60)
bad_key_attempts = Limiter("badkey", settings.BADKEY_PER_MIN, 60)
