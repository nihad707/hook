"""Attacker state shared by all workers/replicas.

Redis (atomic Lua, time taken from Redis TIME) when REDIS_URL works, process memory otherwise.
touch() = one atomic step per request: stage++, flood window update, tarpit level.
"""
from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Optional

from core import redis_client
from core.config import settings


def make_seed(project_id: int, ip: str) -> str:
    """Same attacker -> same fake world on every worker (needs the same HOOK_SECRET_KEY everywhere)."""
    return hashlib.sha256(f"{settings.SECRET_KEY}|{project_id}|{ip}".encode()).hexdigest()


@dataclass
class AttackState:
    project_id: int
    ip: str
    seed: str
    stage: int = 0
    tarpit: int = 0
    atype: Optional[str] = None
    login_fails: int = 0
    is_new: bool = False


def _level(hits: int) -> int:
    return min(settings.FLOOD_MAX_LEVEL, hits // settings.FLOOD_STEP)


class MemoryStateStore:
    def __init__(self) -> None:
        self._data: "OrderedDict[tuple[int, str], dict]" = OrderedDict()
        self._hits: dict[tuple[int, str], deque] = {}
        self._lock = threading.RLock()

    def _evict(self, now: float) -> None:
        ttl = settings.STATE_TTL_S
        while self._data:
            key, rec = next(iter(self._data.items()))
            if len(self._data) > settings.MEMORY_STATE_MAX or rec["seen"] < now - ttl:
                self._data.popitem(last=False)
                self._hits.pop(key, None)
            else:
                break

    def touch(self, project_id: int, ip: str) -> AttackState:
        key, now = (project_id, ip), time.monotonic()
        with self._lock:
            rec = self._data.get(key)
            is_new = rec is None
            if rec is None:
                rec = {"stage": 0, "atype": None, "lf": 0, "seen": now}
                self._data[key] = rec
            rec["stage"] += 1
            rec["seen"] = now
            self._data.move_to_end(key)
            hits = self._hits.setdefault(key, deque())
            hits.append(now)
            while hits and hits[0] < now - settings.FLOOD_WINDOW_S:
                hits.popleft()
            while len(hits) > 5000:
                hits.popleft()
            self._evict(now)
            return AttackState(project_id, ip, make_seed(project_id, ip), rec["stage"], _level(len(hits)),
                               rec["atype"], rec["lf"], is_new)

    def save(self, st: AttackState) -> None:
        with self._lock:
            rec = self._data.get((st.project_id, st.ip))
            if rec is not None:
                rec["atype"], rec["lf"] = st.atype, st.login_fails

    def hydrate(self, st: AttackState, stage: int, atype: Optional[str]) -> None:
        with self._lock:
            rec = self._data.get((st.project_id, st.ip))
            new_stage = max(st.stage, stage + 1)
            if rec is not None:
                rec["stage"] = new_stage
                if atype and not rec["atype"]:
                    rec["atype"] = atype
            st.stage = new_stage
            st.atype = st.atype or atype


_LUA_TOUCH = """
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local win = tonumber(ARGV[1]) * 1000
local step = tonumber(ARGV[2])
local maxl = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local stage = redis.call('HINCRBY', KEYS[1], 'stage', 1)
redis.call('ZREMRANGEBYSCORE', KEYS[2], 0, now - win)
redis.call('ZADD', KEYS[2], now, now .. '-' .. stage)
redis.call('ZREMRANGEBYRANK', KEYS[2], 0, -5001)
local n = redis.call('ZCARD', KEYS[2])
redis.call('EXPIRE', KEYS[1], ttl)
redis.call('EXPIRE', KEYS[2], math.max(win / 1000 * 2, 60))
local level = math.floor(n / step)
if level > maxl then level = maxl end
local atype = redis.call('HGET', KEYS[1], 'atype')
if not atype then atype = '' end
local lf = tonumber(redis.call('HGET', KEYS[1], 'lf')) or 0
return {stage, level, atype, lf}
"""


class RedisStateStore:
    def __init__(self) -> None:
        self._script = None
        self._script_client = None

    @staticmethod
    def _k(project_id: int, ip: str) -> tuple[str, str]:
        return f"hook:st:{project_id}:{ip}", f"hook:fl:{project_id}:{ip}"

    def touch(self, r, project_id: int, ip: str) -> AttackState:
        if self._script is None or self._script_client is not r:
            self._script, self._script_client = r.register_script(_LUA_TOUCH), r
        k1, k2 = self._k(project_id, ip)
        stage, level, atype, lf = self._script(keys=[k1, k2], args=[
            settings.FLOOD_WINDOW_S, settings.FLOOD_STEP, settings.FLOOD_MAX_LEVEL, settings.STATE_TTL_S])
        stage = int(stage)
        return AttackState(project_id, ip, make_seed(project_id, ip), stage, int(level), atype or None, int(lf),
                           stage == 1)

    def save(self, r, st: AttackState) -> None:
        k1, _ = self._k(st.project_id, st.ip)
        r.hset(k1, mapping={"atype": st.atype or "", "lf": st.login_fails})

    def hydrate(self, r, st: AttackState, stage: int, atype: Optional[str]) -> None:
        k1, _ = self._k(st.project_id, st.ip)
        new_stage = max(st.stage, stage + 1)
        mapping = {"stage": new_stage}
        if atype and not st.atype:
            mapping["atype"] = atype
        r.hset(k1, mapping=mapping)
        st.stage = new_stage
        st.atype = st.atype or atype


class StateStore:
    """Facade: Redis first, memory when Redis is missing or fails (circuit breaker lives in redis_client)."""

    def __init__(self) -> None:
        self.memory = MemoryStateStore()
        self.redis = RedisStateStore()

    def touch(self, project_id: int, ip: str) -> AttackState:
        r = redis_client.get()
        if r is not None:
            try:
                return self.redis.touch(r, project_id, ip)
            except Exception as exc:
                redis_client.trip(exc)
        return self.memory.touch(project_id, ip)

    def save(self, st: AttackState) -> None:
        r = redis_client.get()
        if r is not None:
            try:
                return self.redis.save(r, st)
            except Exception as exc:
                redis_client.trip(exc)
        self.memory.save(st)

    def hydrate(self, st: AttackState, stage: int, atype: Optional[str]) -> None:
        r = redis_client.get()
        if r is not None:
            try:
                return self.redis.hydrate(r, st, stage, atype)
            except Exception as exc:
                redis_client.trip(exc)
        self.memory.hydrate(st, stage, atype)


state_store = StateStore()
