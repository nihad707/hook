from __future__ import annotations

import ipaddress
import re

from fastapi import Request

from core.config import settings

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean(value: object, limit: int) -> str:
    """Attacker-controlled text -> safe, truncated string (NUL bytes would crash PostgreSQL)."""
    s = value if isinstance(value, str) else ("" if value is None else str(value))
    return _CTRL.sub("", s)[:limit]


def normalize_ip(value: str | None) -> str | None:
    if not value:
        return None
    v = value.strip().split("%")[0]
    if v.startswith("[") and v.endswith("]"):
        v = v[1:-1]
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return None
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return str(ip)


def client_ip(request: Request) -> str:
    """The real client address.

    HOOK_TRUSTED_PROXY_HOPS = number of reverse proxies in front of the app. With 1 proxy we read the LAST
    X-Forwarded-For entry (the one our own proxy appended), so a client cannot spoof its address by sending the header.
    """
    peer = request.client.host if request.client else None
    hops = settings.TRUSTED_PROXY_HOPS
    if hops > 0:
        parts = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
        if len(parts) >= hops:
            ip = normalize_ip(parts[-hops])
            if ip:
                return ip
    return normalize_ip(peer) or peer or "unknown"
