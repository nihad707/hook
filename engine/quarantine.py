"""When does the cloud ask an SDK to quarantine an address?

Quarantine = the SDK sends EVERY request of that address to the cloud for a while (also requests for the customer's real
pages), so a confirmed attacker only ever talks to the fake world and can never reach the customer's real application.

An address is asked into quarantine when it did something no honest visitor does: it opened a high-value trap document
(.env, git, SQL dump, shell, keys, admin consoles ...), it is a known attack tool/AI agent, or it hit two or more traps.
A single curious hit on a soft trap (robots, status page, directory listing, a lone login form view) is not enough.
"""
from __future__ import annotations

import re

from core.config import settings

HOSTILE = frozenset({"ai_agent", "scanner", "bruteforce", "cred_reuse", "automation"})
SOFT = frozenset({"pma", "robots_txt", "sitemap_xml", "backup_listing", "server_status", "login", "world_home", "world_page", "api_generic",
                  "static_stub", "job_poll", "paged_items", "fallback"})
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:\d{1,5})?$")


def clean_host(raw: str) -> str:
    """Host header of the protected site as reported by the SDK; anything odd is dropped (links then stay relative)."""
    h = (raw or "").strip().lower()[:255]
    return h if _HOST_RE.match(h) else ""


def quarantine_seconds(vector: str, atype: str, stage: int, already: bool) -> int:
    ttl = settings.QUARANTINE_SECONDS
    if ttl <= 0:
        return 0
    if already or atype in HOSTILE or stage >= 2 or vector not in SOFT:
        return ttl
    return 0
