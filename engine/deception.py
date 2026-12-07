"""deceive(): the answer for one request. Deterministic for (attacker, path, stage). Never 403/429."""
from __future__ import annotations

import json
import random

from core.config import settings
from engine.routing import pick_fallback, route, world_fallback
from engine.vectors import VECTORS, Ctx

FORBIDDEN_STATUSES = frozenset({403, 429})          # status codes that would reveal a trap / block
_NO_DEEPEN = {"login"}


def compute_delay(tarpit_level: int) -> int:
    """Artificial delay hint in ms: small jitter normally, grows with the flood level, capped by HOOK_TARPIT_MAX_MS."""
    base = random.uniform(15, 90)
    extra = max(0, tarpit_level) * 350 * random.uniform(0.8, 1.2)
    return int(min(base + extra, settings.TARPIT_MAX_MS))


ALLOWED_TYPES = frozenset({"text/plain", "text/html", "application/json", "application/xml", "text/xml", "application/sql", "text/css", "text/csv"})


def deceive(st, path: str, query: str, method: str, host: str = "", quarantined: bool = False):
    """Returns (vector_name, http_status, content_type, body)."""
    p = (path or "/").lower().split("?")[0] or "/"
    method = (method or "GET").upper()
    rng = random.Random(f"{st.seed}|{p}|{st.stage}|{method}")      # changes with every step of the loop
    srng = random.Random(f"{st.seed}|{p}|{method}")                # same document on every fetch
    name = route(p)
    unknown = name is None
    if unknown:
        name = world_fallback(p) if quarantined else pick_fallback(st.atype, srng)
    # flood -> deeper loops, but only on paths that are not a known document: /.env must stay /.env under any load
    if unknown and not quarantined and st.tarpit >= 4 and name not in _NO_DEEPEN and rng.random() < min(0.15 * st.tarpit, 0.8):
        name = rng.choice(["paged_items", "job_poll"])
    code, ctype, body = VECTORS[name](Ctx(st=st, path=p, query=query or "", method=method, rng=rng, srng=srng, host=host, quarantined=quarantined))
    if code in FORBIDDEN_STATUSES:
        code = 200
    if ctype.split(";")[0].strip().lower() not in ALLOWED_TYPES:      # an SDK would drop it and let the request through
        ctype = "text/plain; charset=utf-8"
        body = body if isinstance(body, str) else json.dumps(body)
    return name, code, ctype, body
