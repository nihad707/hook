"""Alerts: signed webhooks (generic JSON, Slack, Discord) when a session becomes dangerous.

Triggers: risk >= project threshold (once per attacker per 15 min) and, always, a replayed planted credential.
Safety: https only, destination re-resolved on EVERY send and the connection pinned to the validated address (no DNS
rebinding), private / loopback / link-local / metadata addresses refused (SSRF), no redirects, 4 s timeout,
per-project hourly cap, attacker-controlled text is truncated and escaped.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import secrets
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from core import mailer, metrics
from core.config import settings
from core.database import SessionLocal
from core.ratelimit import Limiter
from core.utils import clean
from engine.risk import risk_label
from models import ProjectDB

log = logging.getLogger("hook.alerts")

alert_dedupe = Limiter("alert_dedupe", 1, settings.ALERT_DEDUPE_S)
alert_project = Limiter("alert_proj", settings.ALERT_MAX_PER_HOUR, 3600)

_cache: dict[int, tuple[float, dict | None]] = {}
_cache_lock = threading.Lock()
_CACHE_TTL = 30


def new_secret() -> str:
    return "whsec_" + secrets.token_urlsafe(32)


# ------------------------------------------------------------------ destination validation (SSRF)
def resolve_public(host: str, port: int) -> list[str]:
    """All addresses of host; raises ValueError unless every one of them is a public address."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise ValueError("Webhook host does not resolve")
    ips = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        if not ip.is_global and not settings.ALERT_ALLOW_PRIVATE:
            raise ValueError("Webhook must point to a public address")
        ips.append(str(ip))
    if not ips:
        raise ValueError("Webhook host does not resolve")
    return ips


def parse_url(url: str):
    u = urlsplit((url or "").strip())
    if u.scheme != "https" and not (settings.ALERT_ALLOW_HTTP and u.scheme == "http"):
        raise ValueError("Webhook URL must use https")
    if not u.hostname or u.username or u.password:
        raise ValueError("Invalid webhook URL")
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    return u.scheme, u.hostname, port, path


def validate_webhook_url(url: str) -> str:
    scheme, host, port, _ = parse_url(url)
    resolve_public(host, port)
    return url.strip()


# ------------------------------------------------------------------ transport (replaceable in tests)
class _Pinned(http.client.HTTPSConnection):
    """TLS connection to a pre-validated IP; the certificate is still verified against the hostname."""

    def __init__(self, host, ip, port, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _default_transport(scheme, host, ip, port, path, body: bytes, headers: dict, timeout: float) -> int:
    conn = _Pinned(host, ip, port, timeout) if scheme == "https" else http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        conn.request("POST", path, body=body, headers={**headers, "Host": host if port in (80, 443) else f"{host}:{port}"})
        resp = conn.getresponse()
        _tls.body = clean(resp.read(300).decode("utf-8", "replace"), 200)
        return resp.status               # redirects are NOT followed
    finally:
        conn.close()


transport = _default_transport
_tls = threading.local()


def last_response() -> str:
    """First bytes of the webhook's last answer in this thread (e.g. Slack's 'no_service'), for the 'Send test' diagnostics."""
    return getattr(_tls, "body", "")


# ------------------------------------------------------------------ message building
def _slack_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_payload(kind: str, project_name: str, reason: str, s: dict) -> dict:
    label = risk_label(s["risk"])
    head = "Planted credential replayed" if reason == "cred_reuse" else f"{label.title()}-risk visitor caught"
    lines = [f"{head} - project {clean(project_name, 100)}",
             f"IP {s['ip']} | type {s['type']} | risk {s['risk']}/100 | loop #{s['stage']}",
             f"{s['method']} {s['path']} -> {s['vector']}" + (" | quarantined" if s.get("quarantined") else ""),
             f"agent: {s['agent'] or '-'}"]
    if s.get("reused"):
        lines.append(f"leaked secret used: {s['reused']}")
    if kind == "slack":
        return {"text": _slack_escape("\n".join(lines))}
    if kind == "discord":
        return {"content": "\n".join(lines)[:1900], "allowed_mentions": {"parse": []}}
    return {"event": "hook.session.alert", "reason": reason, "risk_label": label, "project": project_name, "session": s,
            "sent_at": datetime.now(timezone.utc).isoformat()}


def detect_kind(url: str, kind: str) -> str:
    """A Slack / Discord address with the 'generic' format is the most common setup mistake: those services reject our generic JSON."""
    host = (urlsplit(url).hostname or "").lower()
    if kind == "generic" and (host == "hooks.slack.com" or host.endswith(".slack.com")):
        return "slack"
    if kind == "generic" and host in ("discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com") and "/api/webhooks/" in url:
        return "discord"
    return kind


def _send(cfg: dict, payload: dict) -> int:
    _tls.body = ""
    scheme, host, port, path = parse_url(cfg["url"])
    ip = resolve_public(host, port)[0]
    body = json.dumps(payload, separators=(",", ":")).encode()
    ts = str(int(time.time()))
    sig = hmac.new((cfg.get("secret") or "").encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    headers = {"Content-Type": "application/json", "User-Agent": "HOOK-Alerts/1", "X-Hook-Event": "session.alert",
               "X-Hook-Timestamp": ts, "X-Hook-Signature": "sha256=" + sig}
    return transport(scheme, host, ip, port, path, body, headers, settings.ALERT_TIMEOUT)


# ------------------------------------------------------------------ config cache
def invalidate(project_id: int) -> None:
    with _cache_lock:
        _cache.pop(project_id, None)


import re as _re

TG_TOKEN_RE = _re.compile(r"^\d{6,12}:[A-Za-z0-9_-]{30,50}$")
TG_CHAT_RE = _re.compile(r"^(-?\d{1,20}|@[A-Za-z0-9_]{5,32})$")


def _tg_default_transport(token: str, payload: dict) -> tuple[int, str]:
    """Fixed host api.telegram.org (no user-controlled destination, so no SSRF surface); redirects not followed."""
    conn = http.client.HTTPSConnection("api.telegram.org", 443, timeout=8)
    try:
        conn.request("POST", f"/bot{token}/sendMessage", body=json.dumps(payload).encode(),
                     headers={"Content-Type": "application/json", "User-Agent": "HOOK-Alerts/1"})
        resp = conn.getresponse()
        return resp.status, resp.read(400).decode("utf-8", "replace")
    finally:
        conn.close()


tg_transport = _tg_default_transport


def _esc_html(v) -> str:
    return str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def telegram_text(project_name: str, reason: str, s: dict) -> str:
    head = "🚨 Planted credential replayed" if reason == "cred_reuse" else f"⚠️ {risk_label(s['risk']).title()}-risk visitor caught"
    lines = [f"<b>{head}</b>", f"Project: <b>{_esc_html(clean(project_name, 100))}</b>",
             f"IP: <code>{_esc_html(s['ip'])}</code> · type: {_esc_html(s['type'])} · risk <b>{s['risk']}/100</b> · loop #{s['stage']}",
             f"<code>{_esc_html(s['method'])} {_esc_html(s['path'])}</code> → {_esc_html(s['vector'])}" + (" · quarantined" if s.get("quarantined") else ""),
             f"Agent: {_esc_html(s.get('agent') or '-')}"]
    if s.get("reused"):
        lines.append(f"Leaked secret used: <code>{_esc_html(s['reused'])}</code>")
    return "\n".join(lines)[:3900]


def _send_telegram(cfg: dict, text: str) -> tuple[int, str]:
    status, body = tg_transport(cfg["tg_token"], {"chat_id": cfg["tg_chat"], "text": text, "parse_mode": "HTML",
                                                  "disable_web_page_preview": True})
    metrics.inc("hook_alerts_total", result="telegram_sent" if status == 200 else "failed")
    # never echo the token: Telegram answers only with a description, but be careful with whatever comes back
    return status, clean(body.replace(cfg["tg_token"], "***"), 200)


def _config(project_id: int) -> dict | None:
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(project_id)
        if hit and hit[0] > now:
            return hit[1]
    cfg = None
    try:
        with SessionLocal() as db:
            p = db.get(ProjectDB, project_id)
            if p is not None and (p.alert_url or p.alert_email or p.alert_tg_token):
                cfg = {"url": p.alert_url, "secret": p.alert_secret or "", "kind": p.alert_kind or "generic",
                       "min_risk": int(p.alert_min_risk or 70), "name": p.name, "email": p.alert_email,
                       "tg_token": p.alert_tg_token, "tg_chat": p.alert_tg_chat}
    except Exception:
        log.exception("alert config lookup failed")
        return None
    with _cache_lock:
        if len(_cache) > 5000:
            _cache.clear()
        _cache[project_id] = (now + _CACHE_TTL, cfg)
    return cfg


def _send_email(cfg: dict, reason: str, s: dict) -> bool:
    what = "an attacker used a planted credential" if reason == "cred_reuse" else "a hostile client hit your trap"
    body = (f"HOOK alert for project {clean(cfg['name'], 80)}\n\n{what}.\n\n"
            f"Address:  {clean(s['ip'], 64)}\nType:     {clean(s['type'], 24)}\nRisk:     {s['risk']}/100\n"
            f"Request:  {clean(s['method'], 10)} {clean(s['path'], 200)}\nAgent:    {clean(s.get('agent') or '', 120)}\n\n"
            "Nothing real was exposed: the client was served a fake world.\n")
    ok = mailer.send(cfg["email"], f"[HOOK] risk {s['risk']}: {clean(s['ip'], 64)} on {clean(cfg['name'], 40)}", body)
    metrics.inc("hook_alerts_total", result="email_sent" if ok else "failed")
    return ok


# ------------------------------------------------------------------ public API
def notify(project_id: int, s: dict) -> bool:
    """Called in a background task after a trap hit. Never raises."""
    try:
        cfg = _config(project_id)
        if not cfg:
            return False
        if s.get("reused"):
            reason = "cred_reuse"
        elif s["risk"] >= cfg["min_risk"]:
            reason = "hostile"
        else:
            return False
        if alert_dedupe.incr(f"{project_id}|{s['ip']}|{reason}") != 1:
            return False
        if alert_project.incr(str(project_id)) > alert_project.limit:
            return False
        delivered = False
        if cfg.get("email") and mailer.enabled():
            delivered = _send_email(cfg, reason, s) or delivered
        if cfg.get("tg_token") and cfg.get("tg_chat"):
            try:
                st, body = _send_telegram(cfg, telegram_text(cfg["name"], reason, s))
                if st != 200:
                    log.warning("telegram alert of project %s answered HTTP %s: %s", project_id, st, body)
                delivered = (st == 200) or delivered
            except Exception as exc:
                metrics.inc("hook_alerts_total", result="failed")
                log.warning("telegram alert failed for project %s: %s", project_id, type(exc).__name__)
        if cfg.get("url"):
            status = _send(cfg, build_payload(cfg["kind"], cfg["name"], reason, s))
            metrics.inc("hook_alerts_total", result="sent" if 200 <= status < 400 else "failed")
            if status >= 400:
                log.warning("alert webhook of project %s answered HTTP %s", project_id, status)
            delivered = (200 <= status < 400) or delivered
        return delivered
    except Exception as exc:
        metrics.inc("hook_alerts_total", result="failed")
        log.warning("alert delivery failed for project %s: %s", project_id, exc)
        return False


def send_test(cfg: dict) -> int:
    sample = {"ip": "203.0.113.10", "type": "ai_agent", "risk": 85, "stage": 3, "method": "GET", "path": "/.env",
              "vector": "env_file", "agent": "langchain/0.2 (test)", "quarantined": False, "reused": None}
    return _send(cfg, build_payload(cfg["kind"], cfg["name"], "hostile", sample))


_SAMPLE = {"ip": "203.0.113.10", "type": "ai_agent", "risk": 85, "stage": 3, "method": "GET", "path": "/.env",
           "vector": "env_file", "agent": "langchain/0.2 (test)", "quarantined": False, "reused": None}


def test_channel(cfg: dict, channel: str) -> dict:
    """One test message on one channel -> {"channel","ok","detail"}. Never raises."""
    try:
        if channel == "webhook":
            if not cfg.get("url"):
                return {"channel": channel, "ok": False, "detail": "No webhook configured"}
            status = _send(cfg, build_payload(cfg["kind"], cfg["name"], "hostile", _SAMPLE))
            ok = 200 <= status < 400
            return {"channel": channel, "ok": ok, "detail": f"HTTP {status}" + ("" if ok else f": {last_response()}"),
                    "status": status, "raw": "" if ok else last_response()}
        if channel == "telegram":
            if not (cfg.get("tg_token") and cfg.get("tg_chat")):
                return {"channel": channel, "ok": False, "detail": "Telegram is not configured"}
            st, body = _send_telegram(cfg, telegram_text(cfg["name"], "hostile", _SAMPLE))
            return {"channel": channel, "ok": st == 200, "detail": "Delivered" if st == 200 else f"HTTP {st}: {body}"}
        if channel == "email":
            if not cfg.get("email"):
                return {"channel": channel, "ok": False, "detail": "No e-mail address configured"}
            if not mailer.enabled():
                return {"channel": channel, "ok": False, "detail": "This installation has no mail configured (see HOOK_MAIL_API / HOOK_SMTP_*)"}
            ok = mailer.send(cfg["email"], "[HOOK] test alert", "This is a test alert from HOOK. Nothing was attacked.\n", background=False)
            return {"channel": channel, "ok": bool(ok), "detail": "Sent" if ok else "Mail provider refused the message (check the server log)"}
    except Exception as exc:
        return {"channel": channel, "ok": False, "detail": f"{type(exc).__name__}: {str(exc)[:160]}"}
    return {"channel": channel, "ok": False, "detail": "Unknown channel"}
