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

def _derive(secret: str, label: bytes = b"hook-token|") -> bytes:
    return hashlib.sha256(label + secret.encode()).digest()


_TOKEN_KEY = _derive(settings.SECRET_KEY)
_PREVIOUS_KEYS = [_derive(k) for k in settings.SECRET_KEYS_PREVIOUS]


def _mac(key: bytes, msg: str) -> str:
    return _b64(hmac.new(key, msg.encode(), hashlib.sha256).digest())


def _sign(msg: str) -> str:
    return _mac(_TOKEN_KEY, msg)


def _valid_sig(msg: str, sig: str) -> bool:
    """Current key first, then the previous keys (rotation window)."""
    ok = hmac.compare_digest(sig, _mac(_TOKEN_KEY, msg))
    for k in _PREVIOUS_KEYS:
        ok |= hmac.compare_digest(sig, _mac(k, msg))
    return ok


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
        if not _valid_sig(body, sig):
            return None
        parts = body.split(":")
        uid, exp = parts[0], parts[1]
        if int(exp) < time.time():
            return None
        return int(uid), (int(parts[2]) if ver == "v2" and len(parts) > 2 else 0)
    except Exception:
        return None


# ---- single-purpose links (e-mail verification, password reset) ------------------------------------------------------
def _purpose_key(purpose: str) -> bytes:
    return _derive(settings.SECRET_KEY, b"hook-" + purpose.encode() + b"|")


def make_link_token(purpose: str, user_id: int, binding: str, ttl: int) -> str:
    """Stateless and bound to `binding` (reset: a fingerprint of the current password hash, so the link dies the moment
    the password changes = single use; verify: the e-mail address)."""
    body = f"{int(user_id)}:{int(time.time()) + int(ttl)}:{hashlib.sha256(binding.encode()).hexdigest()[:24]}"
    return f"{_b64(body.encode())}.{_mac(_purpose_key(purpose), body)}"


def parse_link_token(purpose: str, token: str) -> tuple[int, str] | None:
    """-> (user_id, binding_fingerprint); the caller compares the fingerprint with the user's current binding."""
    try:
        body_b64, sig = token.split(".")
        body = _unb64(body_b64).decode()
        if not hmac.compare_digest(sig, _mac(_purpose_key(purpose), body)):
            return None
        uid, exp, fp = body.split(":")
        if int(exp) < time.time():
            return None
        return int(uid), fp
    except Exception:
        return None


def binding_fp(binding: str) -> str:
    return hashlib.sha256(binding.encode()).hexdigest()[:24]
