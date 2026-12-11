"""Risk score 0..100 per session (max over its requests). 100 is reserved for proof: the attacker replayed a secret we planted."""
from __future__ import annotations

from engine.quarantine import SOFT

BASE = {"probe": 15, "scraper": 25, "automation": 55, "bruteforce": 55, "scanner": 60, "ai_agent": 70, "cred_reuse": 100}


def risk_score(atype: str | None, vector: str, stage: int, reused: str | None) -> int:
    if reused:
        return 100
    r = BASE.get(atype or "probe", 15)
    if vector not in SOFT:        # a high-value document (.env, keys, dumps, consoles) was opened
        r += 15
    if stage >= 5:
        r += 5
    if stage >= 20:
        r += 5
    return min(r, 99)


def risk_label(risk: int) -> str:
    return "critical" if risk >= 90 else "high" if risk >= 70 else "medium" if risk >= 40 else "low"
