# HOOK Cloud 6.0

Deception-as-a-service with proof-based alerts. A small SDK in your app forwards **only suspicious requests** (trap paths such as `/.env`,
`/.git/config`, `/actuator/env`, and known attack tools) to HOOK Cloud, which answers with a consistent fake world.
Everyone else never touches HOOK. Every attacker session shows up in the Control Center.

```
core/      config, database, redis (circuit breaker), security, ratelimit, keys, utils
models/    SQLAlchemy models + Pydantic schemas
engine/    persona, vectors (47), world (admin panels, Jenkins, Grafana, Elasticsearch, Vault, GraphQL, ...), quarantine, credentials (leaked-secret reuse detection), routing, deception, state (Redis Lua / memory), events (write-behind)
routers/   auth, projects, trap, views
sdk/       python/ (hook-sec: ASGI + WSGI)  ·  node/ (hooksec, Express/Connect)  ·  edge/ (Cloudflare Worker)
migrations/ Alembic (0001 initial … 0004 token versions, alerts, risk)
tests/     engine, API, Python SDK, SDK -> cloud end-to-end
```

## Documentation
See [`docs/`](docs/README.md): quickstart, runbook (backups, key rotation, incidents), integrations, data handling.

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
2. `pip install hook-sec` (ASGI: `HookSecurityMiddleware`, Flask/Django: `HookWSGIMiddleware`), `npm i hooksec` (Express/Connect) or the Cloudflare Worker in `sdk/edge/`. Snippets with your key are in the **Integration** tab.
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


## The closed fake world and quarantine

* `engine/world.py`: one attacker = one fake company. Users, tokens, servers, payments and secrets are derived from that
  persona, so they look identical in the admin panel, phpMyAdmin, Elasticsearch, CI logs, Vault, GraphQL and the SQL dump.
  Every link points to another page of the same world (relative paths on the customer's own host): a crawler or AI agent
  can wander for thousands of pages and never leaves.
* `engine/quarantine.py`: decides when an SDK should send ALL traffic of an address to the cloud (`HOOK_QUARANTINE_SECONDS`,
  default 6 h, 0 = off). For a quarantined address unknown paths answer like the company's own site (home, pages, generic
  JSON API, static stubs) - never 404, never the real app.
* The cloud never receives request bodies or cookies; only hashes of credential headers (to notice replayed planted secrets).
* Limits of the approach: only HTTP is simulated; private IPs inside the fake documents are dead ends by nature.


## v6: what is new and how to run it safely

**Quarantine is safe by default.** Entries are bound to (IP, User-Agent), so a visitor behind the same NAT or proxy edge is never
diverted; they are disabled when proxy headers are present but `trust_proxy_headers` is off; a storm breaker releases everybody if
an unusual number of quarantines appear. Start with `quarantine_mode="observe"` (Node: `quarantineMode: 'observe'`) if you want to
watch first, and always set `never_quarantine` for your office and monitoring.

**Alerts.** Control Center -> Alerts: https webhook (generic JSON signed with HMAC-SHA256, Slack, Discord). Fires at a risk threshold
(once per attacker per 15 min) and always when a planted credential is replayed. Verify `X-Hook-Signature = sha256(HMAC(secret, timestamp + "." + body))`.

**Detection, honestly.** The risk score combines signatures, browser-header consistency (a "Mozilla" client without Accept-Language
and Sec-Fetch headers), request speed and which documents were opened. It is a heuristic. The only proof is `cred_reuse`.

**Privacy.** Only trapped requests leave your server: IP, User-Agent, path, masked query, header *presence* flags, sha256 of credential
headers. Export (JSON/CSV), erase, and per-project retention are in the Control Center and the API
(`GET /v1/projects/{id}/export`, `DELETE /v1/projects/{id}/sessions`, `PATCH /v1/projects/{id}/settings`).

**Sessions.** `POST /v1/auth/logout` and `/v1/auth/change-password` revoke all issued tokens.

**Redis tests.** `redis-server --port 6390 &` then `HOOK_TEST_REDIS_URL=redis://127.0.0.1:6390/0 python -m pytest tests/test_redis.py`.
