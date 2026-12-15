"""Control Center authentication. 429 is allowed HERE (it protects our own login), never on the trap."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from core import mailer
from core.config import settings
from core.database import get_db
from core.ratelimit import Limiter, login_failures, login_failures_email, register_attempts
from core.security import (DUMMY_HASH, binding_fp, hash_password, make_link_token, make_token, parse_link_token,
                           verify_password)
from core.utils import client_ip
from models import (EMAIL_RE, ChangePassword, EmailPayload, LoginPayload, RegisterPayload, ResetPayload, TokenPayload,
                    MembershipDB, OrganizationDB, UserDB)
from .deps import current_user_id

router = APIRouter(prefix="/v1/auth", tags=["auth"])
mail_per_ip = Limiter("authmail_ip", 10, 3600)
mail_per_email = Limiter("authmail_email", 3, 3600)


def _verification_enforced() -> bool:
    return settings.REQUIRE_EMAIL_VERIFICATION and mailer.enabled()


def _link(path: str, token: str) -> str:
    base = settings.PUBLIC_URL or ""
    return f"{base}/admin#{path}={token}"          # fragment: never reaches server logs or Referer headers


def _send_verification(user: UserDB) -> None:
    tok = make_link_token("verify", user.id, user.email, settings.VERIFY_TTL)
    mailer.send(user.email, "Confirm your HOOK account",
                f"Open this link to confirm your e-mail address:\n\n{_link('verify', tok)}\n\nIf you did not sign up, ignore this message.")


def _check_captcha(token: str | None, ip: str) -> bool:
    """Cloudflare Turnstile. Off when no secret is configured; fails CLOSED when on and unreachable."""
    if not settings.TURNSTILE_SECRET:
        return True
    if not token:
        return False
    import json
    import urllib.parse
    import urllib.request
    try:
        body = urllib.parse.urlencode({"secret": settings.TURNSTILE_SECRET, "response": token, "remoteip": ip}).encode()
        req = urllib.request.Request("https://challenges.cloudflare.com/turnstile/v0/siteverify", data=body)
        with urllib.request.urlopen(req, timeout=5) as r:      # noqa: S310 (fixed https URL)
            return bool(json.loads(r.read(4096)).get("success"))
    except Exception:
        return False


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(data: RegisterPayload, request: Request, db: Session = Depends(get_db)):
    if not settings.REGISTRATION_OPEN:
        raise HTTPException(status_code=403, detail="Registration is closed")
    ip = client_ip(request)
    if register_attempts.blocked(ip):
        raise HTTPException(status_code=429, detail="Too many registrations from this address. Try again later.")
    register_attempts.hit(ip)
    if not _check_captcha(data.captcha, ip):
        raise HTTPException(status_code=400, detail="Bot check failed. Reload the page and try again.")
    email = data.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=422, detail="Enter a valid email address")
    if db.query(UserDB).filter(UserDB.email == email).first():
        raise HTTPException(status_code=400, detail="Email already registered")
    user = UserDB(email=email, password_hash=hash_password(data.password), email_verified=0 if _verification_enforced() else 1)
    db.add(user)
    try:
        db.flush()
        org = OrganizationDB(name=(email.split("@")[0] or "My")[:60] + "'s workspace")
        db.add(org)
        db.flush()
        db.add(MembershipDB(org_id=org.id, user_id=user.id, role="owner"))
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=400, detail="Email already registered")
    if _verification_enforced():
        _send_verification(user)
    return {"status": "ok", "verify_email": bool(_verification_enforced())}


@router.post("/login")
def login(data: LoginPayload, request: Request, db: Session = Depends(get_db)):
    email = data.email.strip().lower()
    throttle_key = f"{client_ip(request)}|{email}"
    if login_failures.blocked(throttle_key) or login_failures_email.blocked(email):
        raise HTTPException(status_code=429,
                            detail=f"Too many failed attempts. Try again in {max(1, settings.LOGIN_LOCK_SECONDS // 60)} minutes.")
    user = db.query(UserDB).filter(UserDB.email == email).first()
    if user is None:
        verify_password(data.password, DUMMY_HASH)  # equalise timing: unknown e-mail costs the same as a wrong password
        ok = False
    else:
        ok, rehash = verify_password(data.password, user.password_hash)
        if ok and rehash:
            user.password_hash = hash_password(data.password)
            db.commit()
    if not ok:
        login_failures.hit(throttle_key)
        login_failures_email.hit(email)
        raise HTTPException(status_code=400, detail="Invalid credentials")
    if _verification_enforced() and not user.email_verified:
        raise HTTPException(status_code=403, detail="Confirm your e-mail address first (see the message we sent you)")
    login_failures.reset(throttle_key)
    return {"user_id": user.id, "email": user.email, "token": make_token(user.id, user.token_version or 0), "expires_in": settings.TOKEN_TTL}


@router.post("/logout")
def logout(uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    """Server-side logout: every token issued so far (on every device) stops working."""
    user = db.get(UserDB, uid)
    user.token_version = (user.token_version or 0) + 1
    db.commit()
    return {"status": "ok"}


@router.post("/change-password")
def change_password(data: ChangePassword, request: Request, uid: int = Depends(current_user_id), db: Session = Depends(get_db)):
    user = db.get(UserDB, uid)
    key = f"{client_ip(request)}|{user.email}"
    if login_failures.blocked(key) or login_failures_email.blocked(user.email):
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again later.")
    ok, _ = verify_password(data.current_password, user.password_hash)
    if not ok:
        login_failures.hit(key)
        login_failures_email.hit(user.email)
        raise HTTPException(status_code=400, detail="Current password is wrong")
    user.password_hash = hash_password(data.new_password)
    user.token_version = (user.token_version or 0) + 1       # all other sessions die, this one gets a fresh token
    db.commit()
    return {"token": make_token(user.id, user.token_version), "expires_in": settings.TOKEN_TTL}


@router.get("/config")
def public_config():
    """What the login page needs to know (nothing secret)."""
    return {"turnstile_sitekey": settings.TURNSTILE_SITEKEY or None, "email_enabled": mailer.enabled(),
            "registration_open": settings.REGISTRATION_OPEN}


def _mail_throttled(request: Request, email: str) -> bool:
    ip_n = mail_per_ip.incr(client_ip(request))
    em_n = mail_per_email.incr(email)
    return ip_n > mail_per_ip.limit or em_n > mail_per_email.limit


@router.post("/forgot")
def forgot_password(data: EmailPayload, request: Request, db: Session = Depends(get_db)):
    """Always the same answer: the endpoint never reveals whether an address has an account."""
    email = data.email.strip().lower()
    if _mail_throttled(request, email):
        raise HTTPException(status_code=429, detail="Too many requests. Try again later.")
    user = db.query(UserDB).filter(UserDB.email == email).first() if EMAIL_RE.match(email) else None
    if user is not None:
        tok = make_link_token("reset", user.id, user.password_hash, settings.RESET_TTL)
        mailer.send(user.email, "Reset your HOOK password",
                    f"Open this link to choose a new password (valid {settings.RESET_TTL // 60} minutes, works once):\n\n"
                    f"{_link('reset', tok)}\n\nIf you did not ask for this, ignore this message: your password is unchanged.")
    return {"status": "ok"}


@router.post("/reset")
def reset_password(data: ResetPayload, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if login_failures.blocked(f"reset|{ip}"):
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
    parsed = parse_link_token("reset", data.token)
    user = db.get(UserDB, parsed[0]) if parsed else None
    # bound to the CURRENT password hash: once the password changes (this very reset, or any other), the link is dead
    if user is None or parsed[1] != binding_fp(user.password_hash):
        login_failures.hit(f"reset|{ip}")
        raise HTTPException(status_code=400, detail="This reset link is invalid or has expired")
    user.password_hash = hash_password(data.new_password)
    user.token_version = (user.token_version or 0) + 1       # every session dies
    user.email_verified = 1                                  # the link proved control of the mailbox
    db.commit()
    return {"status": "ok"}


@router.post("/verify")
def verify_email(data: TokenPayload, db: Session = Depends(get_db)):
    parsed = parse_link_token("verify", data.token)
    user = db.get(UserDB, parsed[0]) if parsed else None
    if user is None or parsed[1] != binding_fp(user.email):
        raise HTTPException(status_code=400, detail="This confirmation link is invalid or has expired")
    if not user.email_verified:
        user.email_verified = 1
        db.commit()
    return {"status": "ok"}


@router.post("/resend-verification")
def resend_verification(data: EmailPayload, request: Request, db: Session = Depends(get_db)):
    email = data.email.strip().lower()
    if _mail_throttled(request, email):
        raise HTTPException(status_code=429, detail="Too many requests. Try again later.")
    user = db.query(UserDB).filter(UserDB.email == email).first() if EMAIL_RE.match(email) else None
    if user is not None and not user.email_verified:
        _send_verification(user)
    return {"status": "ok"}
