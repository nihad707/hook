"""Python SDK: rules, safety properties and a real end-to-end run SDK -> HOOK Cloud -> profiler."""
import asyncio
import json
import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "sdk", "python"))

import httpx  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.responses import PlainTextResponse  # noqa: E402
from starlette.routing import Route  # noqa: E402

from core.config import BASE_DIR  # noqa: E402
from engine import vectors  # noqa: E402
from engine.events import flush_events  # noqa: E402
from hook_sec import HookSecurityMiddleware  # noqa: E402
from hook_sec.rules import is_trap_path  # noqa: E402
from tests.test_api import app as cloud_app, client as cloud_client, new_project, new_user  # noqa: E402


def setUpModule():
    command.upgrade(Config(str(BASE_DIR / "alembic.ini")), "head")


async def _real(request):
    return PlainTextResponse("REAL APP")


def real_app():
    return Starlette(routes=[Route("/", _real), Route("/login", _real, methods=["GET", "POST"]), Route("/api/users", _real),
                             Route("/{p:path}", _real, methods=["GET", "POST", "HEAD"])])


class Cloud:
    """httpx client that talks to the real cloud app in-process and counts calls."""
    def __init__(self):
        self.calls = 0
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=cloud_app), base_url="http://testserver")
        orig = self.client.post

        async def counted(*a, **k):
            self.calls += 1
            return await orig(*a, **k)
        self.client.post = counted


def protect(key, ip="203.0.113.9", **kw):
    cloud = Cloud()
    mw = HookSecurityMiddleware(real_app(), api_key=key, hook_cloud_endpoint="http://testserver/v1/hook/trap",
                                http_client=cloud.client, **kw)
    front = httpx.AsyncClient(transport=httpx.ASGITransport(app=mw, client=(ip, 4444)), base_url="http://site")
    return front, cloud, mw


def mock_protect(handler, key="hook_k", **kw):
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    mw = HookSecurityMiddleware(real_app(), api_key=key, hook_cloud_endpoint="https://cloud.example/v1/hook/trap",
                                http_client=client, **kw)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=mw, client=("198.51.100.1", 1)), base_url="http://site"), mw


class RulesTests(unittest.TestCase):
    def test_every_link_the_cloud_hands_out_is_trapped_by_the_sdk(self):
        for link in vectors.HINTS:
            probe = link + "abc123" if link.endswith("/") else link
            self.assertTrue(is_trap_path(probe), f"SDK would not forward {probe}: the deception loop would break")

    def test_normal_app_urls_are_never_trapped(self):
        for p in ("/", "/login", "/admin", "/api/users", "/api/orders", "/config.json", "/health", "/static/app.js",
                  "/docs", "/robots.txt", "/sitemap.xml", "/environment", "/envelope", "/gitlab", "/api/v2/users"):
            self.assertFalse(is_trap_path(p), p)

    def test_evasions_are_normalised(self):
        for p in ("//.env", "/./.env", "/a/../.env", "/.ENV", "/.env/", "/.git/HEAD", "/x/.git/config".replace("/x", ""),
                  "/dump.sql", "/Backup.SQL.gz", "/actuator", "/ACTUATOR/health", "/api/v2/internal//users"):
            self.assertTrue(is_trap_path(p), p)

    def test_extra_paths(self):
        from hook_sec.rules import compile_extra_paths
        ex, pre = compile_extra_paths(["/private", "/internal/*"])
        self.assertTrue(is_trap_path("/private", ex, pre))
        self.assertTrue(is_trap_path("/internal/x/y", ex, pre))
        self.assertFalse(is_trap_path("/privately", ex, pre))


class ConfigTests(unittest.TestCase):
    def test_key_and_endpoint_validation(self):
        with self.assertRaises(ValueError):
            HookSecurityMiddleware(None, api_key="")
        with self.assertRaises(ValueError):
            HookSecurityMiddleware(None, api_key="k", hook_cloud_endpoint="http://evil.example/v1/hook/trap")
        with self.assertRaises(ValueError):
            HookSecurityMiddleware(None, api_key="k", hook_cloud_endpoint="ftp://x/y")
        HookSecurityMiddleware(None, api_key="k", hook_cloud_endpoint="http://localhost:8080/v1/hook/trap")

    def test_env_configuration(self):
        os.environ["HOOK_API_KEY"], os.environ["HOOK_ENDPOINT"] = "hook_env", "https://cloud.example/v1/hook/trap"
        try:
            mw = HookSecurityMiddleware(None)
            self.assertEqual((mw.api_key, mw.endpoint), ("hook_env", "https://cloud.example/v1/hook/trap"))
        finally:
            del os.environ["HOOK_API_KEY"], os.environ["HOOK_ENDPOINT"]


class SafetyTests(unittest.IsolatedAsyncioTestCase):
    async def test_normal_traffic_is_not_sent_anywhere(self):
        seen = []

        def handler(req):
            seen.append(req)
            return httpx.Response(200, text="x")
        front, _ = mock_protect(handler)
        for path, ua in (("/", "Mozilla/5.0"), ("/login", "curl/8.4"), ("/api/users?page=2", "python-requests/2.31")):
            r = await front.get(path, headers={"user-agent": ua})
            self.assertEqual(r.text, "REAL APP", path)
        self.assertEqual(seen, [])

    async def test_fail_open_when_cloud_is_down_and_breaker_opens(self):
        calls = []

        def handler(req):
            calls.append(1)
            raise httpx.ConnectError("down")
        front, _ = mock_protect(handler)
        for _ in range(6):
            r = await front.get("/.env")
            self.assertEqual(r.text, "REAL APP")                 # the application answers, never an error page
        self.assertEqual(len(calls), 3)                          # breaker opened after 3 failures: no more waiting

    async def test_cloud_errors_and_wrong_key_pass_through(self):
        for code in (401, 403, 429, 500, 502):
            front, _ = mock_protect(lambda req, c=code: httpx.Response(c, text="nope"))
            self.assertEqual((await front.get("/.env")).text, "REAL APP", code)

    async def test_hostile_cloud_answer_is_sanitised(self):
        def handler(req):
            return httpx.Response(200, content=b"<script>alert(1)</script>",
                                  headers={"content-type": "application/x-evil", "x-hook-status": "429", "x-hook-delay-ms": "999999"})
        front, _ = mock_protect(handler, max_delay_ms=300)
        t = time.monotonic()
        r = await front.get("/.env")
        self.assertLess(time.monotonic() - t, 2.0)                      # delay capped by the SDK
        self.assertEqual(r.status_code, 200)                           # 429/403 never forwarded
        self.assertTrue(r.headers["content-type"].startswith("text/plain"))
        self.assertIn("sandbox", r.headers["content-security-policy"])
        self.assertEqual(r.headers["x-content-type-options"], "nosniff")

    async def test_oversized_cloud_answer_is_rejected(self):
        front, _ = mock_protect(lambda req: httpx.Response(200, content=b"A" * (2 * 1024 * 1024 + 1)))
        self.assertEqual((await front.get("/.env")).text, "REAL APP")

    async def test_proxy_headers_are_ignored_unless_trusted(self):
        got = []

        def handler(req):
            import json
            got.append(json.loads(req.content))
            return httpx.Response(200, text="fake")
        hdr = {"x-forwarded-for": "6.6.6.6, 198.51.100.77"}
        front, _ = mock_protect(handler)
        await front.get("/.env", headers=hdr)
        front2, _ = mock_protect(handler, trust_proxy_headers=True)
        await front2.get("/.env", headers=hdr)
        self.assertEqual(got[0]["attacker_ip"], "198.51.100.1")         # spoofable header ignored by default
        self.assertEqual(got[1]["attacker_ip"], "198.51.100.77")        # last hop = the one our own proxy added

    async def test_only_metadata_is_sent_never_bodies_or_cookies(self):
        got = []

        def handler(req):
            got.append(req)
            return httpx.Response(200, text="fake")
        front, _ = mock_protect(handler)
        await front.post("/.env?x=1", content=b"password=secret", headers={"cookie": "sid=abc", "authorization": "Bearer user-token"})
        sent = got[0].content.decode()
        for secret in ("password=secret", "sid=abc", "user-token"):
            self.assertNotIn(secret, sent)
        self.assertEqual(got[0].headers["authorization"], "Bearer hook_k")

    async def test_head_has_no_body(self):
        front, _ = mock_protect(lambda req: httpx.Response(200, text="fake"))
        r = await front.head("/.env")
        self.assertEqual(r.content, b"")


class EndToEndTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.h, _, _ = new_user("e2e")
        cls.pid, cls.key = new_project(cls.h, "e2e-site")

    async def test_scanner_and_trap_paths_get_the_fake_world_and_land_in_the_profiler(self):
        front, cloud, _ = protect(self.key, ip="203.0.113.91")
        r = await front.get("/.env")
        self.assertIn("DB_PASSWORD=", r.text)
        self.assertTrue(r.headers["content-type"].startswith("text/plain"))
        r = await front.get("/.git/config")
        self.assertIn("[remote", r.text)
        r = await front.get("/", headers={"user-agent": "nuclei/3.1"})
        self.assertNotEqual(r.text, "REAL APP")
        other, _, _ = protect(self.key, ip="203.0.113.92")
        r = await other.get("/")                                         # a normal visitor from another address is untouched
        self.assertEqual(r.text, "REAL APP")
        r = await front.get("/")                                         # the attacker is quarantined: even "/" is the fake site
        self.assertNotEqual(r.text, "REAL APP")
        self.assertEqual(cloud.calls, 4)
        flush_events(True)
        rows = cloud_client.get(f"/v1/projects/{self.pid}/sandbox-sessions", headers=self.h).json()
        mine = [s for s in rows if s["ip"] == "203.0.113.91"]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["stage"], 4)                           # 3 trap hits + 1 quarantined request
        self.assertEqual(mine[0]["type"], "scanner")

    async def test_the_whole_deception_loop_stays_inside_the_trap(self):
        """Follow the links the cloud hands out: every one must be answered by the fake world, not by the real app."""
        front, _, _ = protect(self.key, ip="203.0.113.92")
        r = await front.get("/api/v1/debug", headers={"user-agent": "langchain/0.2"})
        self.assertEqual(r.status_code, 200)
        for link in (vectors.LINK_DOCKER, vectors.LINK_GIT, vectors.LINK_EXEC + "?cmd=id", vectors.LINK_ACTUATOR,
                     vectors.LINK_K8S, vectors.LINK_STATUS, vectors.LINK_SQL, vectors.LINK_USERS + "?page=2"):
            r = await front.get(link)
            self.assertNotEqual(r.text, "REAL APP", link)

    async def test_login_lure_receives_the_method_and_eventually_gives_in(self):
        front, _, _ = protect(self.key, ip="203.0.113.93")
        codes = [(await front.post("/wp-login.php", content=b"user=a&pass=b", headers={"user-agent": "hydra/9"})).status_code
                 for _ in range(14)]
        self.assertIn(401, codes)
        self.assertIn(200, codes)

    async def test_invalid_key_never_breaks_the_site(self):
        front, _, _ = protect("hook_not_a_real_key")
        self.assertEqual((await front.get("/.env")).text, "REAL APP")


if __name__ == "__main__":
    unittest.main()


class QuarantineTests(unittest.IsolatedAsyncioTestCase):
    """After a confirmed trap hit ALL traffic of that address goes to the cloud; the real app is out of reach."""

    @classmethod
    def setUpClass(cls):
        cls.h, _, _ = new_user("quar")
        cls.pid, cls.key = new_project(cls.h, "quar-site")

    async def test_attacker_loses_access_to_the_real_app_but_other_visitors_keep_it(self):
        front, cloud, _ = protect(self.key, ip="203.0.113.150")
        self.assertEqual((await front.get("/api/users")).text, "REAL APP")        # not suspicious yet
        await front.get("/.env")
        r = await front.get("/api/users")                                        # real route, but the address is quarantined now
        self.assertNotEqual(r.text, "REAL APP")
        self.assertEqual((await front.get("/login")).status_code in (200, 401), True)
        self.assertNotEqual((await front.get("/some/real/page")).text, "REAL APP")
        honest, _, _ = protect(self.key, ip="203.0.113.151")
        self.assertEqual((await honest.get("/api/users")).text, "REAL APP")

    async def test_private_and_loopback_addresses_are_never_quarantined(self):
        for ip in ("10.1.2.3", "127.0.0.1", "192.168.0.5", "172.16.4.4", "100.64.1.1", "::1"):
            front, _, mw = protect(self.key, ip=ip)
            await front.get("/.env")
            self.assertEqual((await front.get("/api/users")).text, "REAL APP", ip)
            self.assertEqual(len(mw._quar), 0)

    async def test_private_addresses_can_opt_in_for_local_testing(self):
        front, _, _ = protect(self.key, ip="127.0.0.1", quarantine_private_ips=True)
        await front.get("/.env")
        self.assertNotEqual((await front.get("/api/users")).text, "REAL APP")

    async def test_never_quarantine_list_protects_your_own_addresses(self):
        front, _, _ = protect(self.key, ip="203.0.113.160", never_quarantine=["203.0.113.0/24"])
        await front.get("/.env")
        self.assertEqual((await front.get("/api/users")).text, "REAL APP")
        with self.assertRaises(ValueError):
            HookSecurityMiddleware(real_app(), api_key="k", never_quarantine=["not-an-ip"])

    async def test_quarantine_can_be_switched_off(self):
        front, _, _ = protect(self.key, ip="203.0.113.161", quarantine=False)
        await front.get("/.env")
        self.assertEqual((await front.get("/api/users")).text, "REAL APP")

    async def test_ignore_paths_keeps_your_own_tools_out_of_the_trap(self):
        front, cloud, _ = protect(self.key, ip="203.0.113.162", ignore_paths=["/grafana/"])
        self.assertEqual((await front.get("/grafana/d/abc")).text, "REAL APP")
        self.assertEqual(cloud.calls, 0)
        self.assertNotEqual((await front.get("/jenkins/")).text, "REAL APP")

    async def test_cloud_down_a_quarantined_attacker_still_never_reaches_the_real_app(self):
        state = {"n": 0}

        def handler(req):
            state["n"] += 1
            if state["n"] == 1:
                return httpx.Response(200, text="fake", headers={"x-hook-status": "200", "x-hook-quarantine": "600"})
            return httpx.Response(500)
        front, _ = mock_protect(handler, key="hook_k")
        await front.get("/.env")                                                  # quarantined by the first answer
        r = await front.get("/api/users")                                         # cloud now fails -> decoy, not the real app
        self.assertNotEqual(r.text, "REAL APP")
        self.assertEqual(r.status_code, 200)
        other = httpx.AsyncClient(transport=httpx.ASGITransport(app=front._transport.app, client=("198.51.100.99", 1)), base_url="http://site")
        self.assertEqual((await other.get("/api/users")).text, "REAL APP")        # fail-open stays for everybody else

    async def test_quarantine_header_is_clamped_expires_and_is_bounded(self):
        from hook_sec.quarantine import Quarantine
        q = Quarantine(max_entries=100, storm_limit=10 ** 6)
        q.add("203.0.113.1", "ua", 10 ** 9)
        self.assertTrue(q.active("203.0.113.1", "ua"))
        k = q._key("203.0.113.1", "ua")
        self.assertLessEqual(q._until[k] - time.monotonic(), 24 * 3600 + 1)
        q._until[k] = time.monotonic() - 1
        self.assertFalse(q.active("203.0.113.1", "ua"))
        for i in range(500):
            q.add(f"198.51.{i // 250}.{i % 250 + 1}", "ua", 600)
        self.assertLessEqual(len(q), 100)
        q.add("garbage", "ua", 600)
        self.assertFalse(q.active("garbage", "ua"))

    async def test_quarantine_is_bound_to_user_agent(self):
        """A real visitor behind the same NAT / proxy edge (same IP, other User-Agent) is never diverted."""
        from hook_sec.quarantine import Quarantine
        q = Quarantine()
        q.add("203.0.113.7", "sqlmap/1.7", 600)
        self.assertTrue(q.active("203.0.113.7", "sqlmap/1.7"))
        self.assertFalse(q.active("203.0.113.7", "Mozilla/5.0 (X11) Chrome/120"))

    async def test_quarantine_storm_breaker_releases_everybody(self):
        from hook_sec.quarantine import Quarantine
        q = Quarantine(storm_limit=5, storm_pause=600)
        for i in range(5):
            self.assertTrue(q.add(f"198.51.100.{i + 1}", "ua", 600))
        self.assertFalse(q.add("198.51.100.99", "ua", 600))         # 6th new entry inside the window -> storm
        self.assertEqual(len(q), 0)
        self.assertTrue(q.paused)
        self.assertFalse(q.add("198.51.100.1", "ua", 600))

    async def test_no_quarantine_behind_untrusted_proxy_and_observe_mode(self):
        def handler(req):
            return httpx.Response(200, text="fake", headers={"x-hook-quarantine": "600"})
        front, _ = mock_protect(handler)
        await front.get("/.env", headers={"x-forwarded-for": "203.0.113.50"})     # proxy header but trust_proxy_headers=False
        self.assertEqual((await front.get("/api/users", headers={"x-forwarded-for": "203.0.113.50"})).text, "REAL APP")
        front2, _ = mock_protect(handler, quarantine_mode="observe")
        await front2.get("/.env")
        self.assertEqual((await front2.get("/api/users")).text, "REAL APP")

    async def test_query_secrets_are_redacted_but_hashed_for_credential_detection(self):
        import hashlib
        got = []

        def handler(req):
            got.append(json.loads(req.content))
            return httpx.Response(200, text="fake")
        front, _ = mock_protect(handler)
        await front.get("/.env?token=s3cr3tvalue&page=2")
        self.assertEqual(got[0]["payload_data"], "token=[redacted]&page=2")
        self.assertIn(hashlib.sha256(b"s3cr3tvalue").hexdigest(), got[0]["cred_hashes"])
        self.assertNotIn("s3cr3tvalue", json.dumps(got[0]))
        self.assertEqual(set(got[0]["signals"]) , {"al", "sf", "ac", "n"})
        front3, _ = mock_protect(handler, send_query=False)
        await front3.get("/.env?page=2")
        self.assertEqual(got[-1]["payload_data"], "")

    async def test_host_and_quarantine_flag_are_forwarded_and_no_body_or_cookie(self):
        got = []

        def handler(req):
            import json
            got.append(json.loads(req.content))
            return httpx.Response(200, text="fake", headers={"x-hook-quarantine": "600"})
        front, _ = mock_protect(handler)
        await front.get("/.env", headers={"host": "shop.example.org"})
        await front.get("/api/users", headers={"host": "shop.example.org", "cookie": "sid=abc"})
        self.assertEqual(got[0]["host"], "shop.example.org")
        self.assertFalse(got[0]["quarantined"])
        self.assertTrue(got[1]["quarantined"])
        self.assertNotIn("sid=abc", json.dumps(got[1]))
