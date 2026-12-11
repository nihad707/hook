from __future__ import annotations

from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session

from core.database import get_db
from core.security import parse_token
from models import UserDB


def current_user_id(authorization: str | None = Header(default=None, max_length=512), db: Session = Depends(get_db)) -> int:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    parsed = parse_token(authorization[7:].strip())
    if parsed is None:
        raise HTTPException(status_code=401, detail="Session expired, please log in again")
    uid, version = parsed
    row = db.query(UserDB.token_version).filter(UserDB.id == uid).first()
    if row is None or int(row[0] or 0) != version:       # user deleted, logged out or changed password
        raise HTTPException(status_code=401, detail="Session expired, please log in again")
    return uid
