# Operations runbook

## Deploy (Railway or any container host)
Required env: `HOOK_ENV=production`, `HOOK_SECRET_KEY` (>= 32 random chars), `DATABASE_URL` (Postgres), `REDIS_URL` (recommended; without it state is per process).
`railway.json` runs `alembic upgrade head` before each deploy and uses `/healthz` (liveness) and `/readyz` (DB + Redis).
Set `HOOK_REGISTRATION_OPEN=false` once your accounts exist, or enable Turnstile.

## Before going public (needs your input)
Own domain for the API (the published SDKs default to the Railway URL; users override with `HOOK_ENDPOINT`), `HOOK_CONTACT_EMAIL`,
`HOOK_COMPANY_NAME`, SMTP, and a lawyer's review of `/privacy` and `/terms`.

## Backups
Postgres is the only durable state (accounts, hashed keys, sessions). Enable the provider's daily snapshots and test a restore
into a scratch database quarterly. Redis holds only attacker loop state and caches; losing it is harmless.

## Secret key rotation
1. Generate a new `HOOK_SECRET_KEY`; put the old value in `HOOK_SECRET_KEY_PREVIOUS`; redeploy. Login tokens issued before keep working.
2. After `HOOK_TOKEN_TTL` (12 h default) remove `HOOK_SECRET_KEY_PREVIOUS`.
Note: fake secrets planted in attacker worlds derive from this key, so after rotation a *returning* attacker may see different fake values
(state in Redis keeps existing sessions stable). Reuse detection for old planted secrets stops once their state expires.
Leaked API key: Control Center -> rotate key (old one dies immediately). Leaked read token: create a new one (replaces) or revoke.

## Monitoring
Set `HOOK_METRICS_TOKEN` and scrape `/metrics` with `Authorization: Bearer ...`. Alert on: `hook_trap_engine_errors_total` rising,
`hook_event_write_failures_total` > 0, `hook_alerts_total{result="failed"}` rising, `/readyz` failing. Add `SENTRY_DSN` for exceptions.

## Incident response
Suspected abuse of the service: set `HOOK_REGISTRATION_OPEN=false`, lower `HOOK_TRAP_RATE_PER_MIN`, rotate `HOOK_SECRET_KEY`.
A customer reports innocent visitors diverted: tell them to set `quarantine_mode="observe"` or `quarantine=False`; check `trust_proxy_headers`.
Cloud outage: SDKs fail open, customer sites keep working.

## Load
`python scripts/loadtest.py --url https://.../v1/hook/trap --key hook_... --workers 32`. Local reference (single uvicorn process, SQLite, generator on the same box):
about 430 req/s at p95 20 ms with 4 clients and ~230-440 req/s at 32-64 clients. Size Postgres/Redis and `WEB_CONCURRENCY` from your own run.
