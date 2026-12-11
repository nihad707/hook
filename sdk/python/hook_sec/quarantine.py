"""Address quarantine: after the cloud has confirmed a client as hostile (X-Hook-Quarantine), ALL of its requests -
including requests for your real pages - are answered by HOOK Cloud for a while.

A quarantine of the wrong client would be an outage, so the rails are strict:
  * the entry is bound to (IP, User-Agent): a real visitor behind the same NAT / proxy edge has another User-Agent and is
    never affected by an attacker's quarantine;
  * private / loopback / link-local / CGNAT addresses are never quarantined;
  * addresses in never_quarantine (office, monitoring, pentesters) are never quarantined;
  * time-limited (60 s .. 24 h), memory-bounded, in-process only (a restart releases everybody);
  * storm breaker: if an unusual number of NEW quarantines appear in a short window (shared IP, misconfigured proxy,
    a scanner hitting from a huge pool) every entry is released and new ones are refused for a while.
"""
from __future__ import annotations

import hashlib
import ipaddress
import time
from collections import deque
from typing import Deque, Dict, Iterable, List, Optional

_PRIVATE = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "::/128", "::1/128", "fc00::/7", "fe80::/10")]
MIN_SECONDS, MAX_SECONDS = 60, 24 * 3600


def _parse(ip: str):
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0].strip())
    except ValueError:
        return None
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a


def ua_fingerprint(ua: str) -> str:
    return hashlib.sha1((ua or "").strip().lower().encode("utf-8", "ignore")).hexdigest()[:12]


class Quarantine:
    def __init__(self, enabled: bool = True, allow_private: bool = False, never: Iterable[str] = (), max_entries: int = 10_000,
                 storm_limit: int = 50, storm_window: float = 60.0, storm_pause: float = 600.0) -> None:
        self.enabled = bool(enabled)
        self.allow_private = bool(allow_private)
        self.max_entries = max(100, int(max_entries))
        self.storm_limit, self.storm_window, self.storm_pause = max(1, int(storm_limit)), float(storm_window), float(storm_pause)
        self._never: List = []
        for item in never or ():
            self._never.append(ipaddress.ip_network(str(item).strip(), strict=False))   # ValueError on garbage: fail at start-up
        self._until: Dict[str, float] = {}
        self._adds: Deque[float] = deque()
        self._paused_until = 0.0

    @staticmethod
    def _key(ip: str, ua: str) -> str:
        a = _parse(ip)
        return f"{a if a is not None else ip}|{ua_fingerprint(ua)}"

    def eligible(self, ip: str) -> bool:
        a = _parse(ip)
        if not self.enabled or a is None:
            return False
        if not self.allow_private and any(a in n for n in _PRIVATE if n.version == a.version):
            return False
        return not any(a in n for n in self._never if n.version == a.version)

    @property
    def paused(self) -> bool:
        return time.monotonic() < self._paused_until

    def active(self, ip: str, ua: str = "") -> bool:
        if not self.enabled or not self._until:
            return False
        k = self._key(ip, ua)
        until = self._until.get(k)
        if until is None:
            return False
        if until <= time.monotonic():
            self._until.pop(k, None)
            return False
        return True

    def add(self, ip: str, ua: str, seconds: int) -> bool:
        """Returns True when the client is now quarantined."""
        if not self.eligible(ip) or self.paused:
            return False
        now = time.monotonic()
        k = self._key(ip, ua)
        seconds = max(MIN_SECONDS, min(int(seconds), MAX_SECONDS))
        if k not in self._until:
            self._adds.append(now)
            while self._adds and self._adds[0] < now - self.storm_window:
                self._adds.popleft()
            if len(self._adds) > self.storm_limit:          # storm: something is wrong, release everybody
                self._until.clear()
                self._adds.clear()
                self._paused_until = now + self.storm_pause
                return False
            if len(self._until) >= self.max_entries:
                for kk in [kk for kk, v in self._until.items() if v <= now]:
                    self._until.pop(kk, None)
                if len(self._until) >= self.max_entries:        # still full: drop the entry that expires first
                    self._until.pop(min(self._until, key=self._until.get), None)
        self._until[k] = now + seconds
        return True

    def release(self, ip: str, ua: Optional[str] = None) -> None:
        if ua is not None:
            self._until.pop(self._key(ip, ua), None)
            return
        prefix = f"{_parse(ip) or ip}|"
        for k in [k for k in self._until if k.startswith(prefix)]:
            self._until.pop(k, None)

    def __len__(self) -> int:
        return len(self._until)
