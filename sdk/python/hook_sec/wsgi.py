"""HookWSGIMiddleware - the same protection for synchronous WSGI apps (Flask, Django, Pyramid, Bottle, ...).

Same guarantees as the ASGI middleware: only trap paths / attack-tool signatures are sent to HOOK Cloud, fail-open,
circuit breaker, untrusted cloud answers, redacted query string, quarantine bound to (IP, User-Agent) with proxy detection.
One difference: a tarpit delay blocks a worker thread, so delays are capped lower (1 s) and limited to a few at a time.

    app.wsgi_app = HookWSGIMiddleware(app.wsgi_app, api_key="hook_...", trust_proxy_headers=True)      # Flask
    application = HookWSGIMiddleware(application, api_key="hook_...")                                  # Django wsgi.py
"""
from __future__ import annotations

import hashlib
import http
import logging
import os
import threading
import time
from typing import Iterable, Optional, Tuple
from urllib.parse import urlsplit

import httpx

from .middleware import DEFAULT_ENDPOINT, _ALLOWED_TYPES, _Breaker, _LOCAL_HOSTS, _MAX_BODY
from .quarantine import Quarantine
from .rules import compile_extra_paths, has_signature, header_signals, is_trap_path, matches_extra, redact_query

log = logging.getLogger("hook_sec")
_PROXY_ENV = ("HTTP_X_FORWARDED_FOR", "HTTP_CF_CONNECTING_IP", "HTTP_X_REAL_IP", "HTTP_FORWARDED", "HTTP_TRUE_CLIENT_IP", "HTTP_X_CLIENT_IP")


class HookWSGIMiddleware:
    def __init__(self, app, api_key: Optional[str] = None, hook_cloud_endpoint: Optional[str] = None, timeout: float = 0.8,
                 extra_trap_paths: Iterable[str] = (), extra_signatures: Iterable[str] = (), trust_proxy_headers: bool = False,
                 trusted_proxy_hops: int = 1, max_delay_ms: int = 1000, max_concurrent_delays: int = 20,
                 allow_insecure_endpoint: bool = False, http_client: Optional[httpx.Client] = None, ignore_paths: Iterable[str] = (),
                 quarantine: bool = True, quarantine_private_ips: bool = False, never_quarantine: Iterable[str] = (),
                 quarantine_fail_closed: bool = True, quarantine_mode: str = "enforce", send_query: bool = True,
                 redact_query_values: bool = True) -> None:
        self.app = app
        self.api_key = (api_key or os.getenv("HOOK_API_KEY") or "").strip()
        if not self.api_key:
            raise ValueError("HookWSGIMiddleware: api_key is required (or set HOOK_API_KEY)")
        self.endpoint = (hook_cloud_endpoint or os.getenv("HOOK_ENDPOINT") or DEFAULT_ENDPOINT).strip()
        parts = urlsplit(self.endpoint)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("HookWSGIMiddleware: invalid hook_cloud_endpoint")
        if parts.scheme == "http" and parts.hostname not in _LOCAL_HOSTS and not allow_insecure_endpoint:
            raise ValueError("HookWSGIMiddleware: the endpoint must use https (api key would travel in clear text)")
        if quarantine_mode not in ("enforce", "observe"):
            raise ValueError("HookWSGIMiddleware: quarantine_mode must be 'enforce' or 'observe'")
        self.timeout = float(timeout)
        self._extra_exact, self._extra_prefixes = compile_extra_paths(extra_trap_paths)
        self._extra_sigs: Tuple[str, ...] = tuple(str(s).lower() for s in extra_signatures if s)
        self._ign_exact, self._ign_prefixes = compile_extra_paths(ignore_paths)
        self.trust_proxy_headers, self.trusted_proxy_hops = trust_proxy_headers, max(1, int(trusted_proxy_hops))
        self.max_delay = max(0, int(max_delay_ms)) / 1000.0
        self._delay_slots, self._delays_active, self._lock = max(0, int(max_concurrent_delays)), 0, threading.Lock()
        self._breaker = _Breaker()
        self._quar = Quarantine(quarantine, quarantine_private_ips, never_quarantine)
        self._quar_observe, self._quar_fail_closed = quarantine_mode == "observe", bool(quarantine_fail_closed)
        self._send_query, self._redact, self._warned_proxy = bool(send_query), bool(redact_query_values), False
        self._client = http_client or httpx.Client(timeout=httpx.Timeout(self.timeout, connect=min(self.timeout, 0.5)),
                                                    limits=httpx.Limits(max_connections=50, max_keepalive_connections=20), follow_redirects=False)

    # ------------------------------------------------------------------ helpers
    def _client_ip(self, environ) -> str:
        if self.trust_proxy_headers:
            parts = [p.strip() for p in environ.get("HTTP_X_FORWARDED_FOR", "").split(",") if p.strip()]
            if len(parts) >= self.trusted_proxy_hops:
                return parts[-self.trusted_proxy_hops]
        return environ.get("REMOTE_ADDR") or "unknown"

    @staticmethod
    def _headers(environ):
        return [(k[5:].replace("_", "-").lower(), v) for k, v in environ.items() if k.startswith("HTTP_")]

    @staticmethod
    def _cred_hashes(environ) -> list:
        vals = []
        auth = environ.get("HTTP_AUTHORIZATION", "")[:512]
        if auth:
            vals += [auth, auth.split(" ", 1)[-1]]
        for h in ("HTTP_X_API_KEY", "HTTP_X_AUTH_TOKEN"):
            v = environ.get(h, "")[:512]
            if v:
                vals.append(v)
        return [hashlib.sha256(v.encode("utf-8", "ignore")).hexdigest() for v in vals[:8]]

    def _is_suspicious(self, path: str, ua: str) -> bool:
        if has_signature(ua, self._extra_sigs):
            return True
        if (self._ign_exact or self._ign_prefixes) and matches_extra(path, self._ign_exact, self._ign_prefixes):
            return False
        return is_trap_path(path, self._extra_exact, self._extra_prefixes)

    def _ask_cloud(self, payload: dict):
        if not self._breaker.allow():
            return None
        try:
            resp = self._client.post(self.endpoint, json=payload, headers={
                "Authorization": f"Bearer {self.api_key}", "X-Hook-Sdk": "2", "User-Agent": "hook-sec-python-wsgi/1.3"})
        except Exception as exc:
            self._breaker.fail()
            log.debug("HOOK Cloud unreachable: %s", exc)
            return None
        if resp.status_code in (401, 403):
            self._breaker.fail()
            log.warning("HOOK Cloud rejected the API key (HTTP %s) - check HOOK_API_KEY", resp.status_code)
            return None
        if resp.status_code != 200 or len(resp.content) > _MAX_BODY:
            self._breaker.fail()
            return None
        self._breaker.ok()
        ctype = resp.headers.get("content-type", "application/json").split(";")[0].strip().lower()
        if ctype not in _ALLOWED_TYPES:
            ctype = "text/plain"

        def _int(name, default=0):
            try:
                return int(resp.headers.get(name, str(default)))
            except ValueError:
                return default
        status = _int("x-hook-status", 200)
        if status < 200 or status > 599 or status in (403, 429):
            status = 200
        return status, ctype, resp.content, max(0.0, min(_int("x-hook-delay-ms") / 1000.0, self.max_delay)), max(0, _int("x-hook-quarantine"))

    # ------------------------------------------------------------------ WSGI
    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "/") or "/"
        ua = environ.get("HTTP_USER_AGENT", "")
        ip = self._client_ip(environ)
        quarantined = self._quar.active(ip, ua)
        if not quarantined and not self._is_suspicious(path, ua):
            return self.app(environ, start_response)
        raw_qs = environ.get("QUERY_STRING", "")[:4096]
        query, qhashes = redact_query(raw_qs, self._send_query) if self._redact else ((raw_qs[:2048] if self._send_query else ""), [])
        payload = {"attacker_ip": ip, "user_agent": ua[:512], "request_path": path[:1024], "payload_data": query,
                   "method": environ.get("REQUEST_METHOD", "GET"), "cred_hashes": (self._cred_hashes(environ) + qhashes)[:8],
                   "signals": header_signals(self._headers(environ)), "host": environ.get("HTTP_HOST", "")[:255], "quarantined": quarantined}
        try:
            result = self._ask_cloud(payload)
        except Exception:
            log.exception("HOOK SDK internal error - passing the request through")
            result = None
        if result is None:
            if not (quarantined and self._quar_fail_closed):
                return self.app(environ, start_response)
            result = (200, "application/json", b'{"status":"ok","data":[],"has_more":true}', 0.0, 0)
        status, ctype, body, delay, qsec = result
        if qsec > 0 and not self._quar_observe:
            if not self.trust_proxy_headers and any(k in environ for k in _PROXY_ENV):
                if not self._warned_proxy:
                    self._warned_proxy = True
                    log.warning("HOOK: proxy headers seen but trust_proxy_headers=False - quarantine is disabled for safety")
            else:
                self._quar.add(ip, ua, qsec)
        if delay > 0:
            with self._lock:
                take = self._delays_active < self._delay_slots
                if take:
                    self._delays_active += 1
            if take:
                try:
                    time.sleep(delay)
                finally:
                    with self._lock:
                        self._delays_active -= 1
        try:
            phrase = http.HTTPStatus(status).phrase
        except ValueError:
            phrase = "OK"
        ct = ctype + ("; charset=utf-8" if ctype.startswith("text/") or ctype.endswith("json") else "")
        start_response(f"{status} {phrase}", [("Content-Type", ct), ("Content-Length", str(len(body))), ("X-Content-Type-Options", "nosniff"),
                                              ("Content-Security-Policy", "default-src 'none'; sandbox"), ("Cache-Control", "no-store")])
        return [b"" if environ.get("REQUEST_METHOD") == "HEAD" else body]
