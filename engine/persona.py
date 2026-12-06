"""A consistent fake company per attacker. Everything is derived from the seed, nothing is stored."""
from __future__ import annotations

import random
import string
from dataclasses import dataclass
from functools import lru_cache

_COMPANIES = [("Acme", "acme"), ("Northwind", "northwind"), ("Globex", "globex"), ("Initech", "initech"),
              ("Umbrella", "umbrella"), ("Stark Systems", "stark"), ("Wayne Logistics", "wayne"), ("Hooli", "hooli"),
              ("Vandelay", "vandelay"), ("Soylent", "soylent"), ("Cyberdyne", "cyberdyne"), ("Tyrell", "tyrell"),
              ("Aperture", "aperture"), ("Massive Dynamic", "massive"), ("Oscorp", "oscorp"), ("Pied Piper", "piper")]
_TLDS = ["com", "io", "net", "co"]
_ENVS = ["prod", "production"]
_TABLES = ["users", "accounts", "orders", "payments", "sessions", "api_tokens", "invoices", "audit_log", "customers"]
_FIRST = ["alex", "maria", "john", "olga", "peter", "nina", "david", "sara", "mike", "anna", "omar", "lena"]
_LAST = ["smith", "ivanov", "garcia", "khan", "miller", "novak", "silva", "weber", "rossi", "kim"]


@dataclass(frozen=True)
class Persona:
    company: str
    slug: str
    domain: str
    hostname: str
    env: str
    app_version: str
    db_host: str
    db_port: int
    db_name: str
    db_user: str
    db_pass: str
    redis_host: str
    k8s_host: str
    internal_ips: tuple
    aws_key: str
    aws_secret: str
    jwt_secret: str
    token: str
    admin_user: str
    admin_pass: str
    tables: tuple
    users: tuple
    api_token: str


def _rs(rng: random.Random, n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


@lru_cache(maxsize=4096)
def build_persona(seed: str) -> Persona:
    rng = random.Random(seed)
    name, slug = rng.choice(_COMPANIES)
    net = rng.choice([10, 172, 192])
    base = {10: f"10.{rng.randint(1, 250)}.{rng.randint(1, 250)}", 172: f"172.{rng.randint(16, 31)}.{rng.randint(1, 250)}",
            192: f"192.168.{rng.randint(1, 250)}"}[net]
    ips = tuple(f"{base}.{rng.randint(2, 250)}" for _ in range(5))
    users = tuple(f"{rng.choice(_FIRST)}.{rng.choice(_LAST)}@{slug}.{rng.choice(_TLDS)}" for _ in range(8))
    return Persona(
        company=name, slug=slug, domain=f"{slug}.{rng.choice(_TLDS)}", hostname=f"{slug}-api-{rng.randint(1, 9):02d}",
        env=rng.choice(_ENVS), app_version=f"{rng.randint(1, 4)}.{rng.randint(0, 12)}.{rng.randint(0, 20)}",
        db_host=ips[0], db_port=rng.choice([5432, 5432, 3306, 27017]), db_name=f"{slug}_prod",
        db_user=rng.choice(["app", "svc_api", "admin", "backend"]), db_pass=_rs(rng, 18),
        redis_host=ips[1], k8s_host=ips[2], internal_ips=ips,
        aws_key="AKIA" + _rs(rng, 16, string.ascii_uppercase + string.digits), aws_secret=_rs(rng, 40),
        jwt_secret=_rs(rng, 48), token="ghp_" + _rs(rng, 36),
        admin_user=rng.choice(["admin", "root", "sysadmin"]), admin_pass=_rs(rng, 14),
        tables=tuple(rng.sample(_TABLES, 6)), users=users, api_token="hk_int_" + _rs(random.Random(seed + "|api"), 32))


def persona_label(seed: str) -> str:
    p = build_persona(seed)
    return f"{p.company} · {p.hostname}"
