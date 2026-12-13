from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,}$")


class RegisterPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")
    email: str = Field(max_length=254)
    password: str = Field(min_length=8, max_length=128)
    captcha: str | None = Field(default=None, max_length=2048)      # Cloudflare Turnstile response, when enabled


class EmailPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")
    email: str = Field(max_length=254)


class TokenPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")
    token: str = Field(max_length=1024)


class ResetPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")
    token: str = Field(max_length=1024)
    new_password: str = Field(min_length=8, max_length=128)


class LoginPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)


class ChangePassword(BaseModel):
    model_config = ConfigDict(extra="ignore")
    current_password: str = Field(max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class AlertSettings(BaseModel):
    """url = null/"" switches alerts off. kind: generic (signed JSON), slack, discord."""
    model_config = ConfigDict(extra="ignore")
    url: str | None = Field(default=None, max_length=500)
    kind: str = Field(default="generic", pattern="^(generic|slack|discord)$")
    min_risk: int = Field(default=70, ge=1, le=100)
    rotate_secret: bool = False


class ProjectSettings(BaseModel):
    model_config = ConfigDict(extra="ignore")
    alert_email: str | None = Field(default=None, max_length=254)     # "" = off
    retention_days: int | None = Field(default=None, ge=1, le=365)


class ProjectCreate(BaseModel):
    model_config = ConfigDict(extra="ignore")
    name: str = Field(max_length=100)


class SandboxHookPayload(BaseModel):
    """What the SDK sends. No max_length on purpose: oversized/garbage fields are truncated by the trap, never rejected
    (a 422 on the trap would be a tell). The request body size itself is capped by the hardening middleware."""
    model_config = ConfigDict(extra="ignore")
    attacker_ip: str = ""
    user_agent: str = ""
    request_path: str = "/"
    payload_data: str = ""
    method: str = "GET"
    cred_hashes: list = []
    host: str = ""
    quarantined: bool = False
    signals: dict = {}

    @field_validator("signals", mode="before")
    @classmethod
    def _signals(cls, v):
        """Presence flags of a few browser headers (al/sf/ac) + header count n. Anything else is dropped."""
        if not isinstance(v, dict):
            return {}
        out = {k: bool(v[k]) for k in ("al", "sf", "ac") if k in v}
        try:
            out["n"] = max(0, min(int(v.get("n", 0)), 99))
        except (TypeError, ValueError):
            out["n"] = 0
        return out

    @field_validator("cred_hashes", mode="before")
    @classmethod
    def _hashes(cls, v):
        if not isinstance(v, (list, tuple)):
            return []
        return [str(x)[:64] for x in v[:8]]

    @field_validator("quarantined", mode="before")
    @classmethod
    def _bool(cls, v):
        return v is True or str(v).strip().lower() in ("1", "true", "yes")

    @field_validator("attacker_ip", "user_agent", "request_path", "payload_data", "method", "host", mode="before")
    @classmethod
    def _to_str(cls, v):
        if v is None:
            return ""
        return v if isinstance(v, str) else str(v)
