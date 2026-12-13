"""Rough load test of POST /v1/hook/trap (stdlib + httpx). Usage:
    python scripts/loadtest.py --url http://127.0.0.1:8000/v1/hook/trap --key hook_xxx --seconds 10 --workers 32
Reports requests/s and latency percentiles. Never point it at a service you do not own."""
import argparse
import asyncio
import random
import statistics
import time

import httpx

PATHS = ["/.env", "/.git/config", "/backup.sql", "/api/v2/internal/exec", "/wp-login.php", "/actuator/env", "/api/v2/internal/mcp"]


async def worker(client, url, key, stop, lat, errs):
    while time.monotonic() < stop:
        ip = f"203.0.113.{random.randint(1, 254)}"
        body = {"attacker_ip": ip, "user_agent": "loadtest/1.0", "request_path": random.choice(PATHS), "method": "GET",
                "payload_data": "", "cred_hashes": [], "signals": {"al": False, "sf": False, "ac": True, "n": 5}, "host": "shop.example.org"}
        t = time.perf_counter()
        try:
            r = await client.post(url, json=body, headers={"Authorization": f"Bearer {key}", "X-Hook-Sdk": "2"})
            (lat if r.status_code == 200 else errs).append(time.perf_counter() - t if r.status_code == 200 else r.status_code)
        except Exception as exc:
            errs.append(type(exc).__name__)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--seconds", type=int, default=10)
    ap.add_argument("--workers", type=int, default=32)
    a = ap.parse_args()
    lat, errs = [], []
    async with httpx.AsyncClient(timeout=10, limits=httpx.Limits(max_connections=a.workers)) as c:
        stop = time.monotonic() + a.seconds
        await asyncio.gather(*[worker(c, a.url, a.key, stop, lat, errs) for _ in range(a.workers)])
    n = len(lat)
    print(f"ok={n} errors={len(errs)} rps={n / a.seconds:.0f}")
    if n > 20:
        q = statistics.quantiles(lat, n=100)
        print(f"latency ms: p50={q[49]*1000:.1f} p95={q[94]*1000:.1f} p99={q[98]*1000:.1f} max={max(lat)*1000:.1f}")
    if errs:
        from collections import Counter
        print("error kinds:", dict(Counter(map(str, errs)).most_common(5)))


asyncio.run(main())
