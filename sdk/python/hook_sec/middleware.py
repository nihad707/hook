"""HookSecurityMiddleware - pure ASGI (works with FastAPI, Starlette, Quart-ASGI, any ASGI framework).

Guarantees:
  * ordinary traffic is never touched and never sent anywhere: only trap paths and known attack-tool signatures are
    forwarded to HOOK Cloud;
  * fail-open: if the cloud is slow, down or answers anything unexpected, the request goes to YOUR application;
  * circuit breaker: after repeated failures the cloud is skipped for a while (no added latency during an outage);
  * the answer of the cloud is treated as untrusted: content type allow-list, status clamp, size cap, sandboxing headers;
  * tarpit delays are async, capped (max_delay_ms) and limited in number (max_concurrent_delays);
  * X-Forwarded-For is ignored unless you set trust_proxy_headers=True.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
from typing import Iterable, Optional, Sequence, Tuple
from urllib.parse import urlsplit

import httpx

from .quarantine import Quarantine
from .rules import compile_extra_paths, has_signature, header_signals, is_trap_path, matches_extra, redact_query

log = logging.getLogger("hook_sec")

DEFAULT_ENDPOINT = "https://hook-production-502a79b4.up.railway.app/v1/hook/trap"
_ALLOWED_TYPES = {"text/plain", "text/html", "application/json", "application/xml", "text/xml", "application/sql",
                  "text/css", "text/csv"}
_MAX_BODY = 2 * 1024 * 1024
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "testserver"}


class _Breaker:
    def __init__(self, threshold: int = 3, pause: float = 30.0) -> None:
        self.threshold, self.pause = threshold, pause
        self.fails, self.open_until = 0, 0.0

    def allow(self) -> bool:
        return time.monotonic() >= self.open_until

    def ok(self) -> None:
        self.fails = 0

    def fail(self) -> None:
        self.fails += 1
        if self.fails >= self.threshold:
            self.open_until = time.monotonic() + self.pause
            self.fails = 0


class HookSecurityMiddleware:
    def __init__(
        self,
        app,
        api_key: Optional[str] = None,
        hook_cloud_endpoint: Optional[str] = None,
        timeout: float = 0.8,
        extra_trap_paths: Iterable[str] = (),
        extra_signatures: Iterable[str] = (),
        trust_proxy_headers: bool = False,
        trusted_proxy_hops: int = 1,
        max_delay_ms: int = 2000,
        max_concurrent_delays: int = 200,
        allow_insecure_endpoint: bool = False,
        http_client: Optional[httpx.AsyncClient] = None,
        ignore_paths: Iterable[str] = (),
        quarantine: bool = True,
        quarantine_private_ips: bool = False,
        never_quarantine: Iterable[str] = (),
        quarantine_fail_closed: bool = True,
        quarantine_mode: str = "enforce",
        send_query: bool = True,
        redact_query_values: bool = True,
    ) -> None:
        self.app = app
        self.api_key = (api_key or os.getenv("HOOK_API_KEY") or "").strip()
        if not self.api_key:
            raise ValueError("HookSecurityMiddleware: api_key is required (or set HOOK_API_KEY)")
        self.endpoint = (hook_cloud_endpoint or os.getenv("HOOK_ENDPOINT") or DEFAULT_ENDPOINT).strip()
        parts = urlsplit(self.endpoint)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("HookSecurityMiddleware: invalid hook_cloud_endpoint")
        if parts.scheme == "http" and parts.hostname not in _LOCAL_HOSTS and not allow_insecure_endpoint:
            raise ValueError("HookSecurityMiddleware: the endpoint must use https (api key would travel in clear text)")
        self.timeout = float(timeout)
        self._extra_exact, self._extra_prefixes = compile_extra_paths(extra_trap_paths)
        self._extra_sigs: Tuple[str, ...] = tuple(str(s).lower() for s in extra_signatures if s)
        self.trust_proxy_headers = trust_proxy_headers
        self.trusted_proxy_hops = max(1, int(trusted_proxy_hops))
        self.max_delay = max(0, int(max_delay_ms)) / 1000.0
        self._delay_slots = max(0, int(max_concurrent_delays))
        self._delays_active = 0
        self._ign_exact, self._ign_prefixes = compile_extra_paths(ignore_paths)
        self._breaker = _Breaker()
        if quarantine_mode not in ("enforce", "observe"):
            raise ValueError("HookSecurityMiddleware: quarantine_mode must be 'enforce' or 'observe'")
        self._quar_observe = quarantine_mode == "observe"      # observe = the cloud still sees everything, nobody is diverted
        self._quar = Quarantine(quarantine, quarantine_private_ips, never_quarantine)
        self._send_query, self._redact = bool(send_query), bool(redact_query_values)
        self._warned_proxy = False
        self._quar_fail_closed = bool(quarantine_fail_closed)
        self._client = http_client
        self._client_lock: Optional[asyncio.Lock] = None

    # ------------------------------------------------------------------ helpers
    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout, connect=min(self.timeout, 0.5)),
                limits=httpx.Limits(max_connections=50, max_keepalive_connections=20), follow_redirects=False)
        return self._client

    def _client_ip(self, scope) -> str:
        if self.trust_proxy_headers:
            for k, v in scope.get("headers", ()):
                if k == b"x-forwarded-for":
                    parts = [p.strip() for p in v.decode("latin-1").split(",") if p.strip()]
                    if len(parts) >= self.trusted_proxy_hops:
                        return parts[-self.trusted_proxy_hops]
        client = scope.get("client")
        return client[0] if client else "unknown"

    _PROXY_HEADERS = (b"x-forwarded-for", b"cf-connecting-ip", b"x-real-ip", b"forwarded", b"true-client-ip", b"x-client-ip")

    def _behind_untrusted_proxy(self, scope) -> bool:
        """Proxy headers are present but we were not told to trust them: the 'client IP' is then the proxy itself, and a
        quarantine would divert every visitor that comes through it."""
        if self.trust_proxy_headers:
            return False
        return any(k in self._PROXY_HEADERS for k, _ in scope.get("headers", ()))

    @staticmethod
    def _header(scope, name: bytes) -> str:
        for k, v in scope.get("headers", ()):
            if k == name:
                return v.decode("latin-1")
        return ""

    @classmethod
    def _cred_hashes(cls, scope) -> list:
        """sha256 of credential-bearing headers (never the values). Lets the cloud notice an attacker replaying a
        secret that the cloud itself planted; hashes of anything else are meaningless to the cloud."""
        vals = []
        auth = cls._header(scope, b"authorization")[:512]
        if auth:
            vals += [auth, auth.split(" ", 1)[-1]]
        for h in (b"x-api-key", b"x-auth-token"):
            v = cls._header(scope, h)[:512]
            if v:
                vals.append(v)
        return [hashlib.sha256(v.encode("utf-8", "ignore")).hexdigest() for v in vals[:8]]

    def _is_suspicious(self, path: str, ua: str) -> bool:
        if has_signature(ua, self._extra_sigs):
            return True
        if (self._ign_exact or self._ign_prefixes) and matches_extra(path, self._ign_exact, self._ign_prefixes):
            return False        # a path of your real app (e.g. your own /grafana/)
        return is_trap_path(path, self._extra_exact, self._extra_prefixes)

    async def _ask_cloud(self, payload: dict):
        """Returns (status, content_type, body, delay_s, quarantine_s) or None (= cloud unavailable)."""
        if not self._breaker.allow():
            return None
        try:
            resp = await self._http().post(
                self.endpoint, json=payload,
                headers={"Authorization": f"Bearer {self.api_key}", "X-Hook-Sdk": "2", "User-Agent": "hook-sec-python/1.3"})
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
        try:
            status = int(resp.headers.get("x-hook-status", "200"))
        except ValueError:
            status = 200
        if status < 200 or status > 599 or status in (403, 429):
            status = 200
        try:
            delay = max(0.0, min(int(resp.headers.get("x-hook-delay-ms", "0")) / 1000.0, self.max_delay))
        except ValueError:
            delay = 0.0
        try:
            qsec = max(0, int(resp.headers.get("x-hook-quarantine", "0")))
        except ValueError:
            qsec = 0
        return status, ctype, resp.content, delay, qsec

    # ------------------------------------------------------------------ ASGI
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "/")
        ua = self._header(scope, b"user-agent")
        ip = self._client_ip(scope)
        quarantined = self._quar.active(ip, ua)
        if not quarantined and not self._is_suspicious(path, ua):
            return await self.app(scope, receive, send)

        raw_qs = scope.get("query_string", b"").decode("latin-1")[:4096]
        if self._redact:
            query, qhashes = redact_query(raw_qs, self._send_query)
        else:
            query, qhashes = (raw_qs[:2048] if self._send_query else ""), []
        payload = {
            "attacker_ip": ip,
            "user_agent": ua[:512],
            "request_path": path[:1024],
            "payload_data": query,
            "method": scope.get("method", "GET"),
            "cred_hashes": (self._cred_hashes(scope) + qhashes)[:8],
            "signals": header_signals(scope.get("headers", ())),
            "host": self._header(scope, b"host")[:255],
            "quarantined": quarantined,
        }
        try:
            result = await self._ask_cloud(payload)
        except Exception:        # never let the SDK break the application
            log.exception("HOOK SDK internal error - passing the request through")
            result = None
        if result is None:
            if not (quarantined and self._quar_fail_closed):
                return await self.app(scope, receive, send)
            # a confirmed attacker must never reach the real application, not even while the cloud is unreachable
            result = (200, "application/json", b'{"status":"ok","data":[],"has_more":true}', 0.0, 0)

        status, ctype, body, delay, qsec = result
        if qsec > 0 and not self._quar_observe:
            if self._behind_untrusted_proxy(scope):
                if not self._warned_proxy:
                    self._warned_proxy = True
                    log.warning("HOOK: proxy headers seen but trust_proxy_headers=False - quarantine is disabled for safety "
                                "(the client address would be your proxy). Set trust_proxy_headers=True behind a proxy you control.")
            else:
                self._quar.add(ip, ua, qsec)
        if delay > 0 and self._delays_active < self._delay_slots:
            self._delays_active += 1
            try:
                await asyncio.sleep(delay)
            finally:
                self._delays_active -= 1

        headers = [
            (b"content-type", (ctype + ("; charset=utf-8" if ctype.startswith("text/") or ctype.endswith("json") else "")).encode()),
            (b"content-length", str(len(body)).encode()),
            (b"x-content-type-options", b"nosniff"),
            (b"content-security-policy", b"default-src 'none'; sandbox"),
            (b"cache-control", b"no-store"),
        ]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": b"" if scope.get("method") == "HEAD" else body})
