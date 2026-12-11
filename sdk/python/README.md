# HOOK SDK for Python (`hook-sec`)

ASGI middleware for [HOOK Cloud](https://github.com/): suspicious requests (trap paths such as `/.env`, `/.git/config`,
`/actuator/env`, and known attack tools such as `nuclei`, `sqlmap`, `langchain` agents) get a convincing fake answer from
the cloud. Everyone else is never touched.

```bash
pip install hook-sec
```

```python
from fastapi import FastAPI
from hook_sec import HookSecurityMiddleware

app = FastAPI()
app.add_middleware(
    HookSecurityMiddleware,
    api_key="hook_...",                                  # or env HOOK_API_KEY
    hook_cloud_endpoint="https://YOUR-CLOUD/v1/hook/trap",  # or env HOOK_ENDPOINT
)
```

## Options

| Option | Default | Meaning |
|---|---|---|
| `api_key` | `$HOOK_API_KEY` | project key from the Control Center |
| `hook_cloud_endpoint` | `$HOOK_ENDPOINT` | must be `https` (except localhost) |
| `timeout` | `0.8` s | cloud timeout; on timeout the request goes to your app |
| `extra_trap_paths` | `()` | `"/private"` exact, `"/internal/*"` prefix |
| `extra_signatures` | `()` | extra User-Agent substrings, e.g. `["curl"]` (off by default: your monitoring uses curl) |
| `trust_proxy_headers` | `False` | read the client IP from `X-Forwarded-For` (only behind a proxy you control) |
| `trusted_proxy_hops` | `1` | number of your own proxies in front of the app |
| `max_delay_ms` | `2000` | upper bound of the tarpit delay applied by the SDK |
| `max_concurrent_delays` | `200` | more simultaneous delays are skipped, never queued |

## Safety properties

* **Fail-open**: cloud down / slow / wrong key => the request reaches your application normally.
* **Circuit breaker**: 3 consecutive failures pause the cloud for 30 s.
* **Privacy**: only trapped requests (path, query string, User-Agent, client IP) are sent; bodies and cookies never.
* **Untrusted answers**: content-type allow-list, status clamp, 2 MB cap, `CSP: sandbox` + `nosniff` on every fake answer.

## Verify

```bash
curl -i https://your-app.example.com/.env
```

The session appears in the Control Center's attacker profiler within seconds.


## Quarantine (v1.2)

After an address opens a high-value trap (`/.env`, a SQL dump, an admin console, ...) or is a known attack tool, the cloud asks
the SDK to **quarantine** it: for the next hours *every* request of that address - including requests for your real pages -
is answered by HOOK Cloud. The attacker never reaches your real application and cannot tell.

```python
app.add_middleware(
    HookSecurityMiddleware,
    api_key="hook_...",
    trust_proxy_headers=True,            # REQUIRED behind Cloudflare / nginx / a load balancer, so real client addresses are seen
    never_quarantine=["203.0.113.0/24"], # your office, monitoring, pentesters
    ignore_paths=["/grafana/"],          # real paths of YOUR app that must never be treated as a trap
)
```

Safety rails: private/loopback addresses are never quarantined (behind a proxy without `trust_proxy_headers` every visitor
looks like the proxy); entries are time-limited (max 24 h), memory-bounded and in-process; if the cloud is unreachable a
quarantined address gets a tiny local decoy (never the real app), everybody else is passed through (fail-open).
`quarantine=False` switches it off, `quarantine_private_ips=True` is for testing on localhost.


## v1.3: safer quarantine, WSGI, privacy
- Quarantine is bound to (IP, User-Agent), is disabled when proxy headers are seen without `trust_proxy_headers=True`, has a storm
  breaker, and `quarantine_mode="observe"` logs only. Set `never_quarantine=[...]` for office/monitoring.
- Query string: values of keys like token/password/key/secret are masked (`redact_query_values=True`); `send_query=False` sends none.
- Flask/Django/any WSGI: `from hook_sec import HookWSGIMiddleware` (`app.wsgi_app = HookWSGIMiddleware(app.wsgi_app, api_key=...)`).
  Tarpit delays block a worker thread, so they are capped lower (1 s, 20 at a time).
