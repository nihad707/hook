"""WSGI middleware: same contract as the ASGI one (fail-open, quarantine, redaction, proxy safety)."""
import json
import os
import sys
import unittest
from wsgiref.util import setup_testing_defaults

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sdk", "python"))

import httpx  # noqa: E402

from hook_sec import HookWSGIMiddleware  # noqa: E402


def real_app(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"REAL APP"]


def call(mw, path, ua="curl/8", method="GET", **env):
    environ = {}
    setup_testing_defaults(environ)
    environ.update({"PATH_INFO": path, "REQUEST_METHOD": method, "HTTP_USER_AGENT": ua, "REMOTE_ADDR": env.pop("ip", "198.51.100.1")})
    environ.update(env)
    out = {}

    def sr(status, headers):
        out["status"], out["headers"] = status, dict(headers)
    body = b"".join(mw(environ, sr))
    return out["status"], out["headers"], body


def make(handler, **kw):
    return HookWSGIMiddleware(real_app, api_key="hook_k", hook_cloud_endpoint="https://cloud.example/v1/hook/trap",
                              http_client=httpx.Client(transport=httpx.MockTransport(handler)), **kw)


class WsgiTests(unittest.TestCase):
    def test_normal_traffic_is_untouched_and_trap_gets_fake_answer(self):
        calls = []

        def handler(req):
            calls.append(json.loads(req.content))
            return httpx.Response(200, text="DB_PASSWORD=x", headers={"x-hook-status": "200", "x-hook-delay-ms": "0"})
        mw = make(handler)
        self.assertEqual(call(mw, "/api/users")[2], b"REAL APP")
        self.assertEqual(calls, [])
        st, hd, body = call(mw, "/.env", QUERY_STRING="token=abc123&page=1")
        self.assertEqual((st, body), ("200 OK", b"DB_PASSWORD=x"))
        self.assertEqual(hd["Content-Security-Policy"], "default-src 'none'; sandbox")
        self.assertEqual(calls[0]["payload_data"], "token=[redacted]&page=1")
        self.assertEqual(calls[0]["request_path"], "/.env")

    def test_fail_open_and_forbidden_status_clamp(self):
        mw = make(lambda r: httpx.Response(500))
        self.assertEqual(call(mw, "/.env")[2], b"REAL APP")
        mw = make(lambda r: httpx.Response(200, text="x", headers={"x-hook-status": "403"}))
        self.assertEqual(call(mw, "/.env")[0], "200 OK")
        mw = make(lambda r: httpx.Response(403))
        self.assertEqual(call(mw, "/.env")[2], b"REAL APP")

    def test_quarantine_bound_to_ua_and_never_behind_untrusted_proxy(self):
        mw = make(lambda r: httpx.Response(200, text="FAKE", headers={"x-hook-quarantine": "600"}))
        call(mw, "/.env", ua="sqlmap/1.7")
        self.assertEqual(call(mw, "/api/users", ua="sqlmap/1.7")[2], b"FAKE")                 # the attacker is held
        self.assertEqual(call(mw, "/api/users", ua="Mozilla/5.0 Chrome")[2], b"REAL APP")     # same IP, real visitor
        mw2 = make(lambda r: httpx.Response(200, text="FAKE", headers={"x-hook-quarantine": "600"}))
        call(mw2, "/.env", HTTP_X_FORWARDED_FOR="203.0.113.9")
        self.assertEqual(call(mw2, "/api/users", HTTP_X_FORWARDED_FOR="203.0.113.9")[2], b"REAL APP")

    def test_quarantined_attacker_never_reaches_app_when_cloud_dies(self):
        state = {"n": 0}

        def handler(req):
            state["n"] += 1
            return httpx.Response(200, text="FAKE", headers={"x-hook-quarantine": "600"}) if state["n"] == 1 else httpx.Response(500)
        mw = make(handler)
        call(mw, "/.env")
        self.assertNotEqual(call(mw, "/api/users")[2], b"REAL APP")
        self.assertEqual(call(mw, "/api/users", ip="198.51.100.77")[2], b"REAL APP")

    def test_config_validation(self):
        with self.assertRaises(ValueError):
            HookWSGIMiddleware(real_app, api_key="")
        with self.assertRaises(ValueError):
            HookWSGIMiddleware(real_app, api_key="k", hook_cloud_endpoint="http://evil.example/trap")
        with self.assertRaises(ValueError):
            HookWSGIMiddleware(real_app, api_key="k", hook_cloud_endpoint="https://c.example/t", quarantine_mode="x")


if __name__ == "__main__":
    unittest.main()


class HeartbeatTests(unittest.TestCase):
    def test_ping_url_and_schedule(self):
        from hook_sec._heartbeat import Heartbeat, ping_url
        self.assertEqual(ping_url("https://api.example.org/v1/hook/trap"), "https://api.example.org/v1/hook/ping")
        hb = Heartbeat(True)
        self.assertTrue(hb.due())
        self.assertFalse(hb.due())            # not again for ~30 min
        self.assertFalse(Heartbeat(False).due())

    def test_wsgi_pings_once_in_background_and_sends_no_visitor_data(self):
        import threading
        import time as _t
        seen = []

        def handler(request):
            seen.append(request)
            return httpx.Response(200, json={"status": "ok"})
        os.environ["HOOK_HEARTBEAT"] = "1"
        try:
            mw = HookWSGIMiddleware(lambda e, s: (s("200 OK", []), [b"x"])[1], api_key="hook_k", hook_cloud_endpoint="https://api.example.org/v1/hook/trap",
                                    http_client=httpx.Client(transport=httpx.MockTransport(handler)))
            env = {"PATH_INFO": "/", "REQUEST_METHOD": "GET", "HTTP_USER_AGENT": "Mozilla/5.0", "REMOTE_ADDR": "198.51.100.4"}
            for _ in range(3):
                mw(env, lambda *a: None)
            for _ in range(50):
                if seen:
                    break
                _t.sleep(0.02)
        finally:
            os.environ["HOOK_HEARTBEAT"] = "0"
        self.assertEqual(len(seen), 1)
        self.assertEqual(str(seen[0].url), "https://api.example.org/v1/hook/ping")
        self.assertTrue(seen[0].headers["x-hook-client"].startswith("python-wsgi 1."))
        self.assertEqual(seen[0].content, b"")
        self.assertGreaterEqual(threading.active_count(), 1)
