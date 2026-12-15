"""HOOK Cloud - Autonomous AI-Driven Deception & Sandbox Cloud (application factory).

Run (dev):   python main.py
Run (prod):  gunicorn main:app -k uvicorn.workers.UvicornWorker -w 4 -b 0.0.0.0:$PORT
Schema:      alembic upgrade head          (the app never creates or alters tables itself)

Several workers / replicas are supported: attacker state lives in Redis (REDIS_URL). Without Redis the service
falls back to process-local memory - then run exactly ONE worker.
Behind a reverse proxy (Railway, Render, nginx) set HOOK_TRUSTED_PROXY_HOPS=1 (default in production).
"""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse

from core.config import settings
from core.redis_client import mode as redis_mode
from engine.events import flush_events, purge_old_sessions
from routers import account, auth, integrations, legal, orgs, projects, trap, views

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("hook")

_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'; object-src 'none'")
if settings.TURNSTILE_SITEKEY:        # Cloudflare Turnstile widget on the registration form
    _CSP = _CSP.replace("script-src 'self'", "script-src 'self' https://challenges.cloudflare.com").replace(
        "frame-ancestors", "frame-src https://challenges.cloudflare.com; frame-ancestors")


async def _flush_loop() -> None:
    """Safety net for write-behind events: a quiet period after a burst must not leave rows in memory."""
    while True:
        await asyncio.sleep(5)
        try:
            await asyncio.to_thread(flush_events)
        except Exception:
            log.exception("periodic flush failed")


def _init_sentry() -> None:
    if not settings.SENTRY_DSN:
        return
    try:
        import sentry_sdk
        sentry_sdk.init(dsn=settings.SENTRY_DSN, environment=settings.ENV, send_default_pii=False, traces_sample_rate=0.0)
        log.info("Sentry error reporting enabled")
    except ImportError:
        log.warning("SENTRY_DSN is set but sentry-sdk is not installed (pip install sentry-sdk)")


async def _maintenance_loop() -> None:
    """Hourly: drop sessions older than HOOK_SESSION_RETENTION_DAYS."""
    while True:
        await asyncio.sleep(3600)
        try:
            n = await asyncio.to_thread(purge_old_sessions)
            if n:
                log.info("retention: removed %s old sessions", n)
        except Exception:
            log.exception("retention job failed")


@asynccontextmanager
async def lifespan(_: FastAPI):
    log.info("HOOK Cloud started: env=%s state_backend=%s db=%s proxy_hops=%s", settings.ENV, redis_mode(),
             "sqlite" if settings.IS_SQLITE else "postgres", settings.TRUSTED_PROXY_HOPS)
    if redis_mode() == "memory" and settings.is_production:
        log.warning("Running WITHOUT Redis: attacker state is per-process. Use exactly one worker or set REDIS_URL.")
    _init_sentry()
    tasks = [asyncio.create_task(_maintenance_loop()), asyncio.create_task(_flush_loop())]
    yield
    for t in tasks:
        t.cancel()
    await asyncio.to_thread(flush_events, True)


class _TooLarge(Exception):
    pass


class Hardening:
    """Pure ASGI middleware: request body cap (also for chunked uploads) + security headers."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = settings.MAX_BODY_BYTES
        cl = dict(scope["headers"]).get(b"content-length")
        if cl and cl.isdigit() and int(cl) > limit:
            return await JSONResponse({"detail": "Payload too large"}, status_code=413)(scope, receive, send)

        received, started = 0, False

        async def limited_receive():
            nonlocal received
            msg = await receive()
            if msg["type"] == "http.request":
                received += len(msg.get("body", b""))
                if received > limit:
                    raise _TooLarge()
            return msg

        path = scope.get("path", "")

        async def send_wrapper(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                h = MutableHeaders(scope=message)
                h.setdefault("X-Content-Type-Options", "nosniff")
                h.setdefault("X-Frame-Options", "DENY")
                h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
                h.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
                if settings.is_production:
                    h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
                if path in ("/", "/admin", "/privacy", "/terms"):
                    h.setdefault("Content-Security-Policy", _CSP)
                if path.startswith("/v1/") and path != "/v1/hook/trap":
                    h.setdefault("Cache-Control", "no-store")
            await send(message)

        try:
            await self.app(scope, limited_receive, send_wrapper)
        except _TooLarge:
            if not started:
                await JSONResponse({"detail": "Payload too large"}, status_code=413)(scope, receive, send_wrapper)


def create_app() -> FastAPI:
    app = FastAPI(
        title="HOOK — Deception for AI agents, scanners and bots", version="7.0", lifespan=lifespan,
        docs_url="/docs" if settings.DOCS_ENABLED else None, redoc_url=None,
        openapi_url="/openapi.json" if settings.DOCS_ENABLED else None,
    )
    app.add_middleware(Hardening)
    app.include_router(views.router)
    app.include_router(auth.router)
    app.include_router(projects.router)
    app.include_router(integrations.router)
    app.include_router(legal.router)
    app.include_router(orgs.router)
    app.include_router(account.router)
    app.include_router(trap.router)
    return app


app = create_app()


if __name__ == "__main__":
    import os

    import uvicorn
    uvicorn.run("main:app", host=os.getenv("HOST", "0.0.0.0" if os.getenv("PORT") else "127.0.0.1"),
                port=int(os.getenv("PORT", "8080")), proxy_headers=False, server_header=False)
