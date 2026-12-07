from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,}$")


class RegisterPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")
    email: str = Field(max_length=254)
    password: str = Field(min_length=8, max_length=128)


class LoginPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)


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
