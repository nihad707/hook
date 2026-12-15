# Changelog

## 8.0 (cloud)
Teams and access
- Organizations with roles: owner > admin > developer = analyst > viewer. Central permission matrix (`core/perms.py`); people can only manage roles below their own; the last owner cannot be removed.
- Invite colleagues by e-mail with a role (signed, single-use, 7-day links; works without mail by showing the link). Audit log per organization.
- Named tokens per project: create and revoke any time. Revoking a token no longer deletes the project or its logs.
- Account page: profile, password, organizations, sign out everywhere, delete account (with safeguards).
Detection and data
- Per-request history (`session_events`) and a plain-language "story" for every attacker; log detail drawer.
- IP intelligence: country, city, network, hosting detection, reverse DNS (ipwho.is or offline MaxMind; `HOOK_GEOIP=off` disables). Cached 30 days; private addresses never leave the server.
Alerts and export
- Telegram alerts; one Alerts page for webhook (Slack/Discord/generic), Telegram and e-mail, with per-channel tests.
- SIEM feeds: JSON Lines, CEF, LEEF, Elastic ECS, Splunk HEC, Syslog RFC 5424, STIX 2.1, CSV, with a polling cursor, plus `scripts/siem_forwarder.py`.
SDKs
- New: Go, Ruby, Java, PHP (no quarantine; they pass the shared conformance suite in `sdk/shared`).
UI
- Control Center rewritten as a sidebar app: Overview, Logs, Alerts, Integrations, SIEM, Team & roles, Account.
Upgrade: migration 0006 runs with `alembic upgrade head` and gives every existing user a personal organization.

## 7.0 (cloud) · hook-sec 1.4 · hooksec 3.4
Product
- AI-agent traps: fake MCP server / agent card at `/api/v2/internal/mcp` (advertises a planted bearer token; replay = proof), plus
  `/.well-known/{mcp.json,agent.json,agent-card.json,ai-plugin.json}` answered when the SDK is told to divert them (`extra_trap_paths`).
  These well-known paths are NOT trapped by default: real sites may serve them.
- Blocklist feed (`txt|json|nginx|iptables|cloudflare`) with read-only `hookr_` tokens; alert e-mail; "SDK connected" status via a background heartbeat
  (key + SDK version only; disable with `heartbeat=False` / `HOOK_HEARTBEAT=0`).
- Next.js / Vercel middleware (`sdk/edge/nextjs-middleware.mjs`), Worker refactored on a shared `hook-edge-core.mjs`.
- TypeScript types for hooksec, `py.typed` for hook-sec.
Accounts and ops
- Password reset and e-mail verification (single-use signed links, no account enumeration), optional SMTP and Cloudflare Turnstile.
- `HOOK_SECRET_KEY_PREVIOUS` for key rotation; Prometheus `/metrics`; optional Sentry; periodic event flush; DB connection released early on the trap hot path
  (found by the load test: pool exhaustion at 32+ concurrent requests).
- `/privacy`, `/terms` (generated from env, flagged as drafts until the operator identity is set), RFC 9116 `/.well-known/security.txt`.
- Migration 0005 (additive). Ruff, pip-audit and Dependabot in CI; trusted-publishing workflows (`py-v*`, `node-v*` tags); `scripts/loadtest.py`.

## 6.0 (cloud) · hook-sec 1.3 · hooksec 3.3
Security
- Quarantine can no longer divert innocent visitors: bound to IP + User-Agent, disabled behind untrusted proxies, storm breaker, `quarantine_mode="observe"`.
- Query strings: secret-looking values masked client-side, sha256 kept for replay detection; `send_query=False` option.
- Revocable Control Center tokens (`/v1/auth/logout`, `/v1/auth/change-password`).
- Webhook SSRF guard with DNS pinning; CSV export neutralises spreadsheet formulas.
Product
- Risk score 0-100, new `automation` class (browser UA without browser headers / machine speed), headers-presence signals.
- Signed webhook alerts (generic, Slack, Discord) + Alerts tab; export (JSON/CSV), erase, per-project retention.
- Fake world carries the customer's own brand/domain; realistic company and staff names.
- New integrations: `HookWSGIMiddleware` (Flask/Django), Cloudflare Worker.
Quality
- Cross-implementation tests (Python / Node / Worker rules and redaction identical), Redis integration tests, CI.
- Honest positioning: heuristic detection, proof via planted credentials.
