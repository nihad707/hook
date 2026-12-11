# HOOK SDK for Node.js (`hooksec`)

```bash
npm i hooksec
```

```js
const express = require('express');
const { hookMiddleware } = require('hooksec');

const app = express();
app.use(hookMiddleware({
  apiKey: process.env.HOOK_API_KEY,
  cloudEndpoint: process.env.HOOK_ENDPOINT,   // https://YOUR-CLOUD/v1/hook/trap
  // trustProxy: 1,                           // only behind a load balancer you control
}));
```

Register it **before** your routes. Only trap paths (`/.env`, `/.git/…`, `/actuator/…`, `/api/v2/internal/…`, `*.sql`, …) and
known attack-tool User-Agents (`nuclei`, `sqlmap`, `langchain`, …) are sent to the cloud. Everything else, including curl and
your health checks, goes straight to your app.

| Option | Default | Meaning |
|---|---|---|
| `apiKey` | `$HOOK_API_KEY` | project key |
| `cloudEndpoint` | `$HOOK_ENDPOINT` | must be `https` (except localhost) |
| `timeout` | `800` ms | on timeout the request goes to your app |
| `extraTrapPaths` | `[]` | `"/private"` exact, `"/internal/*"` prefix |
| `extraSignatures` | `[]` | extra User-Agent substrings |
| `trustProxy` | `0` | number of your own proxies; reads `X-Forwarded-For` from the right |
| `maxDelayMs` | `2000` | upper bound of the tarpit delay |
| `maxConcurrentDelays` | `200` | more simultaneous delays are skipped |

Fail-open, circuit breaker (3 failures → 30 s pause), bodies/cookies never sent, cloud answers treated as untrusted
(content-type allow-list, status clamp, 2 MB cap, `CSP: sandbox`).


## Quarantine (v3.2)

After an address opens a high-value trap (`/.env`, a SQL dump, an admin console, ...) or is a known attack tool, the cloud asks
the SDK to **quarantine** it: for the next hours *every* request of that address - including requests for your real pages -
is answered by HOOK Cloud. The attacker never reaches your real application and cannot tell.

```js
app.use(hookMiddleware({
  apiKey: process.env.HOOK_API_KEY,
  trustProxy: 1,                         // REQUIRED behind Cloudflare / nginx / a load balancer
  neverQuarantine: ['203.0.113.0/24'],   // your office, monitoring, pentesters
  ignorePaths: ['/grafana/'],            // real paths of YOUR app that must never be treated as a trap
}));
```

Safety rails: private/loopback addresses are never quarantined; entries are time-limited (max 24 h), memory-bounded and
in-process; if the cloud is unreachable a quarantined address gets a tiny local decoy (never the real app), everybody else
is passed through (fail-open). `quarantine: false` switches it off, `quarantinePrivateIps: true` is for testing on localhost.


## v3.3: safer quarantine and privacy
Quarantine is bound to IP + User-Agent, disabled behind an untrusted proxy (set `trustProxy`), has a storm breaker, and
`quarantineMode: 'observe'` diverts nobody. Secret-looking query values are masked (`redactQueryValues`, `sendQuery: false` sends none).
Cloudflare users: see `../edge/cloudflare-worker.mjs`.
