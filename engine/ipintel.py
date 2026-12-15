"""Where does an attacker address come from? Country, city, network owner (ASN), reverse DNS and whether it is a data-centre.

Sources: ipwho.is over https (no key; the ONLY thing sent is the public address) or local MaxMind .mmdb files
(HOOK_GEOIP=mmdb + HOOK_GEOIP_DB/HOOK_GEOIP_ASN_DB), or HOOK_GEOIP=off. Private and reserved addresses are never looked up.
Results are cached in the database (30 days; failures 1 day) and filled in the background after the first hit."""
from __future__ import annotations

import ipaddress
import json
import logging
import queue
import re
import socket
import threading
import urllib.request
from datetime import datetime, timedelta, timezone

from core.config import settings
from core.database import SessionLocal

log = logging.getLogger("hook.ipintel")

_HOSTING = re.compile(r"(amazon|aws|google|gcp|microsoft|azure|digitalocean|linode|akamai|vultr|ovh|hetzner|contabo|oracle|alibaba|tencent|"
                      r"scaleway|leaseweb|choopa|m247|cloudflare|datacamp|hosting|server|cloud|vps|colo|datacenter|data center|"
                      r"serverius|psychz|quadranet|frantech|buyvm|upcloud|rackspace|ionos|kamatera|packet|equinix|zenlayer|"
                      r"stark industries|selectel|timeweb|reg\.ru|aeza|ddos-guard|bulletproof)", re.I)


def _fetch_json(url: str, timeout: float = 4.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "HOOK-IPIntel/1", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:                 # noqa: S310 (fixed https host, see _ipwho)
        return json.loads(r.read(20000).decode("utf-8", "replace"))


fetch_json = _fetch_json          # replaced in tests
rdns_lookup = lambda ip: socket.gethostbyaddr(ip)[0]      # noqa: E731


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _rdns(ip: str, timeout: float = 2.0) -> str | None:
    out: list = []
    t = threading.Thread(target=lambda: _safe(out, ip), daemon=True)
    t.start()
    t.join(timeout)
    return out[0] if out else None


def _safe(out: list, ip: str) -> None:
    try:
        out.append(rdns_lookup(ip)[:253])
    except Exception:
        pass


def _flag(cc: str | None) -> str:
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper()) if cc and len(cc) == 2 and cc.isalpha() else ""


def classify_network(org: str | None, isp: str | None, domain: str | None, rdns: str | None) -> dict:
    text = " ".join(x for x in (org, isp, domain, rdns) if x)
    hosting = bool(_HOSTING.search(text))
    return {"hosting": hosting, "kind": "Data centre / cloud / VPS" if hosting else ("ISP / likely a residential or office line" if text else "Unknown network type")}


def _ipwho(ip: str) -> dict:
    d = fetch_json(f"https://ipwho.is/{ip}")
    if not d.get("success", False):
        raise RuntimeError(str(d.get("message", "lookup failed"))[:100])
    c = d.get("connection") or {}
    return {"country": d.get("country"), "country_code": d.get("country_code"), "region": d.get("region"), "city": d.get("city"),
            "lat": d.get("latitude"), "lon": d.get("longitude"), "timezone": (d.get("timezone") or {}).get("id"),
            "asn": c.get("asn"), "org": c.get("org"), "isp": c.get("isp"), "domain": c.get("domain"), "source": "ipwho.is"}


def _mmdb(ip: str) -> dict:
    import maxminddb                                                                 # optional dependency
    out: dict = {"source": "maxmind"}
    if settings.GEOIP_DB:
        with maxminddb.open_database(settings.GEOIP_DB) as r:
            d = r.get(ip) or {}
        out.update({"country": (d.get("country") or {}).get("names", {}).get("en"), "country_code": (d.get("country") or {}).get("iso_code"),
                    "city": (d.get("city") or {}).get("names", {}).get("en"),
                    "region": ((d.get("subdivisions") or [{}])[0].get("names") or {}).get("en"),
                    "lat": (d.get("location") or {}).get("latitude"), "lon": (d.get("location") or {}).get("longitude"),
                    "timezone": (d.get("location") or {}).get("time_zone")})
    if settings.GEOIP_ASN_DB:
        with maxminddb.open_database(settings.GEOIP_ASN_DB) as r:
            a = r.get(ip) or {}
        out.update({"asn": a.get("autonomous_system_number"), "org": a.get("autonomous_system_organization")})
    return out


def enabled() -> bool:
    return settings.GEOIP in ("ipwho", "mmdb")


def _compute(ip: str, with_rdns: bool) -> dict:
    base = (_mmdb if settings.GEOIP == "mmdb" else _ipwho)(ip)
    base["rdns"] = _rdns(ip) if with_rdns else None
    base.update(classify_network(base.get("org"), base.get("isp"), base.get("domain"), base.get("rdns")))
    base["flag"] = _flag(base.get("country_code"))
    return base


def lookup(ip: str, *, db=None, allow_network: bool = True, with_rdns: bool = True) -> dict:
    """-> intel dict (always has "ip"; "private": True for non-public addresses; "error" when nothing could be found)."""
    from models import IpIntelDB
    if not is_public(ip):
        return {"ip": ip, "private": True, "note": "Private, loopback or reserved address: no location exists for it."}
    if not enabled():
        return {"ip": ip, "disabled": True, "note": "IP lookups are switched off on this installation (HOOK_GEOIP=off)."}
    own = db is None
    db = db or SessionLocal()
    try:
        row = db.get(IpIntelDB, ip)
        now = datetime.now(timezone.utc)
        if row is not None:
            age = now - (row.fetched_at if row.fetched_at.tzinfo else row.fetched_at.replace(tzinfo=timezone.utc))
            data = json.loads(row.data or "{}")
            ttl = timedelta(days=1) if data.get("error") else timedelta(days=30)
            if age < ttl or not allow_network:
                return {"ip": ip, **data}
        if not allow_network:
            return {"ip": ip, "pending": True}
        try:
            data = _compute(ip, with_rdns)
        except Exception as exc:
            log.info("ip lookup failed for %s: %s", ip, type(exc).__name__)
            data = {"error": f"Lookup failed ({type(exc).__name__}). Will retry later."}
        data["fetched_at"] = now.isoformat()
        if row is None:
            db.add(IpIntelDB(ip=ip, data=json.dumps(data), fetched_at=now))
        else:
            row.data, row.fetched_at = json.dumps(data), now
        try:
            db.commit()
        except Exception:
            db.rollback()
        return {"ip": ip, **data}
    finally:
        if own:
            db.close()


# ---- background enrichment: first sight of an address fills the cache without slowing any request -----------------------
_q: queue.Queue = queue.Queue(maxsize=300)
_seen: set = set()
_worker: threading.Thread | None = None
_lock = threading.Lock()


def _run() -> None:
    while True:
        ip = _q.get()
        try:
            lookup(ip, with_rdns=False)
        except Exception:
            log.exception("background ip lookup failed")
        finally:
            with _lock:
                _seen.discard(ip)
            _q.task_done()


def schedule(ip: str) -> None:
    global _worker
    if not enabled() or not is_public(ip):
        return
    with _lock:
        if ip in _seen:
            return
        _seen.add(ip)
        if _worker is None or not _worker.is_alive():
            _worker = threading.Thread(target=_run, daemon=True, name="ipintel")
            _worker.start()
    try:
        _q.put_nowait(ip)
    except queue.Full:
        with _lock:
            _seen.discard(ip)
