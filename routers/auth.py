"""Control Center authentication. 429 is allowed HERE (it protects our own login), never on the trap."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from core.config import settings
from core.database import get_db
from core.ratelimit import login_failures, login_failures_email, register_attempts
from core.security import DUMMY_HASH, hash_password, make_token, verify_password
from core.utils import client_ip
from models import EMAIL_RE, ChangePassword, LoginPayload, RegisterPayload, UserDB
from .deps import current_user_id

router = APIRouter(prefix="/v1/auth", tags=["auth"])


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(data: RegisterPayload, request: Request, db: Session = Depends(get_db)):
    if not settings.REGISTRATION_OPEN:
        raise HTTPException(status_code=403, detail="Registration is closed")
    ip = client_ip(request)
    if register_attempts.blocked(ip):
        raise HTTPException(status_code=429, detail="Too many registrations from this address. Try again later.")
    register_attempts.hit(ip)
    email = data.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=422, detail="Enter a valid email address")
    if db.query(UserDB).filter(UserDB.email == email).first():
        raise HTTPException(status_code=400, detail="Email already registered")
    db.add(UserDB(email=email, password_hash=hash_password(data.password)))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=400, detail="Email already registered")
    return {"status": "ok"}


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
