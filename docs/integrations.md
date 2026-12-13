# Integrations

**Alerts** - Slack/Discord/generic webhook (HTTPS only, SSRF-guarded, HMAC-signed `X-Hook-Signature`) and e-mail (needs SMTP). Default threshold risk 70.

**Blocklist feed** - `GET /v1/projects/{id}/blocklist?min_risk=85&days=7&format=txt|json|nginx|iptables|cloudflare` with
`Authorization: Bearer hookr_...` (read-only token from Settings). Private/reserved addresses are never listed. Shared addresses
(NAT/VPN/mobile) can hide innocent users: use short expiry and review.

**SDK heartbeat** - SDKs POST `/v1/hook/ping` on first request and every ~30 min with the key and `X-Hook-Client: python 1.4.0 ...`. No visitor data.
Disable: `heartbeat=False` or `HOOK_HEARTBEAT=0`.

**Edge** - `sdk/edge/cloudflare-worker.mjs` and `nextjs-middleware.mjs` (both import `hook-edge-core.mjs`). Client IP: `CF-Connecting-IP` on Cloudflare, `x-real-ip` on Vercel.

**AI-agent traps** - `/api/v2/internal/mcp` is trapped by default (inside the SDK prefix). It looks like an internal MCP server and advertises a planted bearer token;
replaying that token anywhere marks the client `cred_reuse` (risk 100, the only proof signal). To also trap `/.well-known/mcp.json`, `/.well-known/agent.json`,
`/.well-known/agent-card.json`, `/.well-known/ai-plugin.json`, add them to `extra_trap_paths` (only if your real site does not serve them).
