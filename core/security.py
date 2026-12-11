"""Password hashing (scrypt) and signed session tokens for the Control Center."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import time

from core.config import settings

_N, _R, _P = 2 ** 14, 8, 1
_MAXMEM = 64 * 1024 * 1024


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, maxmem=_MAXMEM, dklen=32)
    return f"scrypt${_N}${_R}${_P}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str) -> tuple[bool, bool]:
    """Returns (ok, needs_rehash)."""
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False, False
        n, r, p = int(n), int(r), int(p)
        dk = hashlib.scrypt(password.encode(), salt=_unb64(salt), n=n, r=r, p=p, maxmem=_MAXMEM, dklen=32)
        ok = hmac.compare_digest(dk, _unb64(digest))
        return ok, ok and (n, r, p) != (_N, _R, _P)
    except Exception:
        return False, False


DUMMY_HASH = hash_password("hook-dummy-password-for-timing-equalisation")

_TOKEN_KEY = hashlib.sha256(b"hook-token|" + settings.SECRET_KEY.encode()).digest()


def _sign(msg: str) -> str:
    return _b64(hmac.new(_TOKEN_KEY, msg.encode(), hashlib.sha256).digest())


def make_token(user_id: int, version: int = 0) -> str:
    """v2 token: uid:expiry:token_version. Bumping users.token_version (logout, password change) kills every issued token."""
    body = f"{int(user_id)}:{int(time.time()) + settings.TOKEN_TTL}:{int(version)}"
    return f"v2.{_b64(body.encode())}.{_sign(body)}"


def parse_token(token: str) -> tuple[int, int] | None:
    """-> (user_id, token_version) for a correctly signed, unexpired token."""
    try:
        ver, body_b64, sig = token.split(".")
        if ver not in ("v1", "v2"):
            return None
        body = _unb64(body_b64).decode()
        if not hmac.compare_digest(sig, _sign(body)):
            return None
        parts = body.split(":")
        uid, exp = parts[0], parts[1]
        if int(exp) < time.time():
            return None
        return int(uid), (int(parts[2]) if ver == "v2" and len(parts) > 2 else 0)
    except Exception:
        return None
