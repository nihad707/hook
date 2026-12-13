# Quickstart

1. Open the Control Center (`/admin`), register, create a project. Copy the API key (shown once).
2. Install an SDK and add the middleware (snippets with your key are in the **Integration** tab):
   `pip install hook-sec` (FastAPI/Starlette: `HookSecurityMiddleware`; Flask/Django: `HookWSGIMiddleware`),
   `npm i hooksec` (Express), Cloudflare Worker or Next.js middleware from `sdk/edge/`.
3. Behind a proxy or CDN set `trust_proxy_headers=True` / `trustProxy: 1`, otherwise quarantine switches itself off for safety.
4. Deploy, request one page of your site; the Integration tab shows **SDK connected**.
5. Test the trap: `curl -i https://your-site/.env` -> a session appears in the profiler.
6. Add a Slack/Discord webhook in **Alerts** (create it for a *channel*, not an app DM) and press the test button.
7. Start with `quarantine_mode="observe"` for a day if you want to see what would be diverted before enforcing.
