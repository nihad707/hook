# HOOK Cloud 5.1

Deception-as-a-service. A small SDK in your app forwards **only suspicious requests** (trap paths such as `/.env`,
`/.git/config`, `/actuator/env`, and known attack tools) to HOOK Cloud, which answers with a consistent fake world.
Everyone else never touches HOOK. Every attacker session shows up in the Control Center.

```
core/      config, database, redis (circuit breaker), security, ratelimit, keys, utils
models/    SQLAlchemy models + Pydantic schemas
engine/    persona, vectors (29), credentials (leaked-secret reuse detection), routing, deception, state (Redis Lua / memory), events (write-behind)
routers/   auth, projects, trap, views
sdk/       python/ (hook-sec, ASGI)  ·  node/ (hooksec, Express/Connect)
migrations/ Alembic (0001 initial, 0002 unique session per IP)
tests/     engine, API, Python SDK, SDK -> cloud end-to-end
```

## Deploy

**Railway:** New project → GitHub repo (Dockerfile + `railway.json` are picked up) → add PostgreSQL and Redis → variables:

| Variable | Value |
|---|---|
| `HOOK_SECRET_KEY` | `python -c "import secrets; print(secrets.token_hex(32))"` (same on every replica) |
| `DATABASE_URL` | `${{Postgres.DATABASE_URL}}` |
| `REDIS_URL` | `${{Redis.REDIS_URL}}` |
| `HOOK_TRUSTED_PROXY_HOPS` | `1` (default in production; number of proxies in front of the app) |

Migrations run automatically (`preDeployCommand: alembic upgrade head`). After creating your own account set
`HOOK_REGISTRATION_OPEN=false` if the instance is private.

**Local:** `cp .env.example .env` (fill `HOOK_SECRET_KEY`) → `docker compose up --build` → http://localhost:8080 (`/admin`).

**Existing database from the old monolith:** `alembic upgrade head` is safe — it only creates what is missing, adds new
columns, removes duplicate sessions and adds the unique index.

## Connect a site

1. Control Center → create a project → copy the key (shown once).
2. `pip install hook-sec` (FastAPI/Starlette/any ASGI) or `npm i hooksec` (Express/Connect). Snippets with your key are in the **Integration** tab.
3. `curl -i https://your-site/.env` → a session appears in the profiler.

Safety of the SDKs: fail-open (cloud problems never break your site), circuit breaker, only trapped requests are sent (never
bodies/cookies), https enforced, `X-Forwarded-For` ignored unless you opt in, cloud answers treated as untrusted. See `sdk/*/README.md`.

## Security model

* Passwords: scrypt; login throttled per IP+email and per email (429, only on our own endpoints); constant-time unknown-user path.
* Control Center tokens: HMAC-signed, 12 h, kept in `sessionStorage` (not `localStorage`); CSP, `X-Frame-Options`, HSTS (production).
* API keys: 256-bit, stored hashed, shown once, rotate/delete take effect on all replicas immediately.
* Client IP: from the **last** `X-Forwarded-For` entry for `HOOK_TRUSTED_PROXY_HOPS` proxies, so clients cannot spoof it.
* Trap endpoint: invalid keys rate-limited per address, per-project rate limit (429 goes to the SDK, never to an attacker), body cap, truncated inputs.
* Attackers never get 403/429; floods are tarpitted (delay hint capped by the SDK) and led into deeper loops.
* Fake secrets are random strings; AWS/GitHub-looking values are not valid credentials.
* Data retention: sessions older than `HOOK_SESSION_RETENTION_DAYS` (30) are purged hourly; per-session log is capped.

## Operations

* `/healthz` liveness, `/readyz` readiness (DB check, reports `state_backend: redis|memory`).
* Without Redis the service runs with process-local state: use exactly one worker.
* `/docs` is disabled in production (`HOOK_DOCS=true` to enable).

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests -q            # engine, API, Python SDK, SDK→cloud end-to-end
cd sdk/node && npm test              # Node SDK
```
