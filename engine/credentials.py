"""Detects an attacker using the fake secrets we handed to *them*. Only that attacker's own persona is checked, so a
match is certain evidence (nobody else was ever shown these values): "cred_reuse".

Two evidence channels:
  * plain text in the request line/query string (e.g. ?token=..., ?password=...)
  * sha256 hashes of credential headers forwarded by the SDK (the SDK never sends the header values themselves).
"""
from __future__ import annotations

import base64
import hashlib
from functools import lru_cache

from engine.persona import Persona


def _h(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "ignore")).hexdigest()


def _secrets(p: Persona, seed: str) -> dict:
    """name -> secret value. Includes the per-user API tokens the fake DB shows (same derivation as vectors.user_row)."""
    out = {"db_password": p.db_pass, "jwt_secret": p.jwt_secret, "internal_api_token": p.api_token, "github_token": p.token,
           "aws_secret": p.aws_secret, "aws_key": p.aws_key, "admin_password": p.admin_pass}
    return out


@lru_cache(maxsize=2048)
def _index(seed: str) -> tuple:
    """(plain secrets {value: name}, hashed {sha256: name}) for one persona."""
    from engine.persona import build_persona
    from engine.vectors import Ctx, user_row

    class _St:  # minimal stand-in: user_row only needs .seed
        pass
    st = _St()
    st.seed = seed
    p = build_persona(seed)
    ctx = Ctx(st=st, path="/", query="", method="GET", rng=None)
    plain = {v: k for k, v in _secrets(p, seed).items()}
    for i in range(60):
        u = user_row(ctx, i)
        plain[u["api_token"]] = f"user_token:{u['email']}"
    hashed = {}
    for v, name in plain.items():
        hashed[_h(v)] = name
        hashed[_h("Bearer " + v)] = name
    for user, pw in ((p.admin_user, p.admin_pass), (p.db_user, p.db_pass)):
        hashed[_h("Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode())] = f"basic:{user}"
    return plain, hashed


def find_reuse(seed: str, request_path: str, query: str, cred_hashes) -> str | None:
    """Name of the leaked secret that the attacker just used, or None."""
    plain, hashed = _index(seed)
    for hv in cred_hashes or ():
        name = hashed.get(str(hv).lower())
        if name:
            return name
    blob = f"{request_path}?{query}"
    if len(blob) > 3:
        for v, name in plain.items():
            if len(v) >= 12 and v in blob:
                return name
    return None
