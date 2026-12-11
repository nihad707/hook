# Changelog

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
