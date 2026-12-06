"""API tests: auth, projects/keys, trap protocol, ownership, limits. Real FastAPI app + real SQLite via Alembic."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from core.config import BASE_DIR, settings  # noqa: E402


def setUpModule():
    command.upgrade(Config(str(BASE_DIR / "alembic.ini")), "head")


from main import app  # noqa: E402

client = TestClient(app)
_n = 0


def new_user(prefix="u"):
    global _n
    _n += 1
    email, pw = f"{prefix}{_n}@example.com", "correct-horse-battery"
    assert client.post("/v1/auth/register", json={"email": email, "password": pw}).status_code == 201
    r = client.post("/v1/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}, email, pw


def new_project(headers, name="shop"):
    r = client.post("/v1/projects", json={"name": name}, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["project_id"], r.json()["api_key"]


def trap(key, path="/.env", ua="nuclei/3.1", method="GET", ip="203.0.113.5", query="", sdk="2", xff=None):
    h = {"Authorization": "Bearer " + key}
    if sdk:
        h["X-Hook-Sdk"] = sdk
    if xff:
        h["X-Forwarded-For"] = xff
    return client.post("/v1/hook/trap", headers=h, json={
        "attacker_ip": ip, "user_agent": ua, "request_path": path, "payload_data": query, "method": method})


class AuthTests(unittest.TestCase):
    def test_register_login_and_validation(self):
        h, email, pw = new_user()
        self.assertEqual(client.post("/v1/auth/register", json={"email": email, "password": pw}).status_code, 400)
        self.assertEqual(client.post("/v1/auth/register", json={"email": "not-an-email", "password": pw}).status_code, 422)
        self.assertEqual(client.post("/v1/auth/register", json={"email": "a@b.co", "password": "short"}).status_code, 422)

    def test_wrong_password_then_lockout_429(self):
        _, email, _ = new_user("lock")
        codes = [client.post("/v1/auth/login", json={"email": email, "password": "wrong-password"}).status_code for _ in range(7)]
        self.assertEqual(codes[:5], [400] * 5)
        self.assertIn(429, codes[5:])

    def test_protected_endpoints_need_a_valid_token(self):
        self.assertEqual(client.get("/v1/projects").status_code, 401)
        self.assertEqual(client.get("/v1/projects", headers={"Authorization": "Bearer nope"}).status_code, 401)

    def test_registration_can_be_closed(self):
        settings.REGISTRATION_OPEN = False
        try:
            self.assertEqual(client.post("/v1/auth/register", json={"email": "z@example.com", "password": "12345678"}).status_code, 403)
        finally:
            settings.REGISTRATION_OPEN = True


class ProjectTests(unittest.TestCase):
    def test_create_list_stats_and_ownership(self):
        h1, _, _ = new_user()
        h2, _, _ = new_user()
        pid, key = new_project(h1)
        self.assertTrue(key.startswith("hook_"))
        listed = client.get("/v1/projects", headers=h1).json()
        self.assertEqual([p["id"] for p in listed], [pid])
        self.assertEqual(listed[0]["prefix"], key[:8])
        self.assertEqual(client.get("/v1/projects", headers=h2).json(), [])
        for path in (f"/v1/projects/{pid}/sandbox-sessions", f"/v1/projects/{pid}/stats"):
            self.assertEqual(client.get(path, headers=h2).status_code, 404)
        self.assertEqual(client.delete(f"/v1/projects/{pid}", headers=h2).status_code, 404)
        self.assertEqual(client.post(f"/v1/projects/{pid}/rotate-key", headers=h2).status_code, 404)

    def test_project_limit(self):
        h, _, _ = new_user()
        old, settings.MAX_PROJECTS_PER_USER = settings.MAX_PROJECTS_PER_USER, 2
        try:
            new_project(h, "a")
            new_project(h, "b")
            self.assertEqual(client.post("/v1/projects", json={"name": "c"}, headers=h).status_code, 400)
        finally:
            settings.MAX_PROJECTS_PER_USER = old

    def test_rotate_and_delete_revoke_keys_immediately(self):
        h, _, _ = new_user()
        pid, key = new_project(h)
        self.assertEqual(trap(key).status_code, 200)
        r = client.post(f"/v1/projects/{pid}/rotate-key", headers=h)
        new_key = r.json()["api_key"]
        self.assertNotEqual(new_key, key)
        self.assertEqual(trap(key).status_code, 403)          # old key dead at once (cache invalidated)
        self.assertEqual(trap(new_key).status_code, 200)
        self.assertEqual(client.delete(f"/v1/projects/{pid}", headers=h).status_code, 204)
        self.assertEqual(trap(new_key).status_code, 403)
        self.assertEqual(client.get("/v1/projects", headers=h).json(), [])


class TrapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.h, _, _ = new_user("trap")
        cls.pid, cls.key = new_project(cls.h)

    def test_auth_errors_are_for_the_sdk_only(self):
        self.assertEqual(client.post("/v1/hook/trap", json={}).status_code, 401)
        self.assertEqual(trap("hook_wrong").status_code, 403)
        self.assertEqual(trap("garbage").status_code, 403)

    def test_v2_protocol_returns_raw_body_status_and_delay(self):
        r = trap(self.key, "/.env")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["content-type"].split(";")[0], "text/plain")
        self.assertIn("DB_PASSWORD=", r.text)
        self.assertEqual(r.headers["x-hook-status"], "200")
        self.assertGreaterEqual(int(r.headers["x-hook-delay-ms"]), 0)
        self.assertEqual(r.headers["x-hook-vector"], "env_file")

    def test_legacy_sdk_gets_json_with_200(self):
        r = trap(self.key, "/.env", sdk=None)
        self.assertEqual(r.status_code, 200)
        self.assertIn("content", r.json())

    def test_login_lure_uses_401_inside_header_not_http_status(self):
        seen = {trap(self.key, "/wp-login.php", "hydra/9", "POST", ip="203.0.113.77").headers["x-hook-status"] for _ in range(15)}
        self.assertIn("401", seen)
        self.assertIn("200", seen)
        self.assertNotIn("403", seen | {"429"})

    def test_garbage_input_never_breaks_the_trap(self):
        r = client.post("/v1/hook/trap", headers={"Authorization": "Bearer " + self.key, "X-Hook-Sdk": "2"},
                        json={"attacker_ip": None, "user_agent": "x" * 5000 + "\x00", "request_path": 12345,
                              "payload_data": "\x00" * 50, "method": ["GET"], "unexpected": {"a": 1}})
        self.assertEqual(r.status_code, 200)

    def test_sessions_are_recorded_and_visible_to_the_owner(self):
        for p in ("/.env", "/.git/config", "/api/v2/internal/exec"):
            trap(self.key, p, "langchain/0.2", ip="198.51.100.20", query="cmd=id")
        rows = client.get(f"/v1/projects/{self.pid}/sandbox-sessions", headers=self.h).json()
        mine = [s for s in rows if s["ip"] == "198.51.100.20"]
        self.assertEqual(len(mine), 1)                          # one session per (project, ip)
        self.assertEqual(mine[0]["type"], "ai_agent")
        self.assertEqual(mine[0]["stage"], 3)
        self.assertIn("env_file", mine[0]["log"])
        stats = client.get(f"/v1/projects/{self.pid}/stats", headers=self.h).json()
        self.assertGreaterEqual(stats["sessions"], 1)
        self.assertGreaterEqual(stats["deepest"], 3)
        found = client.get(f"/v1/projects/{self.pid}/sandbox-sessions?q=198.51", headers=self.h).json()
        self.assertTrue(found and all("198.51" in s["ip"] for s in found))

    def test_leaked_credential_reuse_is_flagged(self):
        import hashlib
        from engine.events import flush_events
        ip = "198.51.100.88"
        env = trap(self.key, "/.env", "python-httpx/0.27", ip=ip).text
        tok = [l for l in env.splitlines() if l.startswith("INTERNAL_API_TOKEN=")][0].split("=", 1)[1]
        h = {"Authorization": "Bearer " + self.key, "X-Hook-Sdk": "2"}
        body = {"attacker_ip": ip, "user_agent": "python-httpx/0.27", "request_path": "/api/v2/internal/db", "payload_data": "table=users",
                "method": "GET", "cred_hashes": [hashlib.sha256(("Bearer " + tok).encode()).hexdigest()]}
        r = client.post("/v1/hook/trap", headers=h, json=body)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["x-hook-vector"], "db_browser")
        self.assertIn("password_hash", r.text)
        trap(self.key, "/.env", "nuclei/3", ip=ip)                       # a later request must not erase the verdict
        flush_events(drain=True)
        mine = [x for x in client.get(f"/v1/projects/{self.pid}/sandbox-sessions", headers=self.h).json() if x["ip"] == ip][0]
        self.assertEqual(mine["type"], "cred_reuse")
        self.assertIn("USED LEAKED CREDENTIAL", mine["log"])

    def test_proxy_header_cannot_spoof_the_login_throttle_address(self):
        from core.utils import client_ip

        class R:                     # minimal request stub
            client = type("C", (), {"host": "10.0.0.9"})()
            headers = {"x-forwarded-for": "1.2.3.4, 198.51.100.9"}

        old = settings.TRUSTED_PROXY_HOPS
        try:
            settings.TRUSTED_PROXY_HOPS = 0
            self.assertEqual(client_ip(R), "10.0.0.9")          # header ignored without a trusted proxy
            settings.TRUSTED_PROXY_HOPS = 1
            self.assertEqual(client_ip(R), "198.51.100.9")      # last entry = appended by OUR proxy, client forgery ignored
        finally:
            settings.TRUSTED_PROXY_HOPS = old

    def test_project_rate_limit_returns_429_to_the_sdk(self):
        h, _, _ = new_user("rate")
        _, key = new_project(h)
        old, settings.TRAP_RATE_PER_MIN = settings.TRAP_RATE_PER_MIN, 3
        from core import ratelimit
        old_limit, ratelimit.trap_rate.limit = ratelimit.trap_rate.limit, 3
        try:
            codes = [trap(key).status_code for _ in range(6)]
        finally:
            settings.TRAP_RATE_PER_MIN, ratelimit.trap_rate.limit = old, old_limit
        self.assertEqual(codes[:3], [200] * 3)
        self.assertIn(429, codes[3:])


class HardeningTests(unittest.TestCase):
    def test_oversized_body_is_rejected(self):
        r = client.post("/v1/auth/login", content=b"x" * (settings.MAX_BODY_BYTES + 10), headers={"Content-Type": "application/json"})
        self.assertEqual(r.status_code, 413)

    def test_security_headers_pages_and_probes(self):
        r = client.get("/admin")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["x-frame-options"], "DENY")
        self.assertIn("frame-ancestors 'none'", r.headers["content-security-policy"])
        self.assertEqual(client.get("/").status_code, 200)
        self.assertEqual(client.get("/healthz").json(), {"status": "ok"})
        self.assertEqual(client.get("/readyz").json()["status"], "ok")
        self.assertEqual(client.get("/static/logo.png").status_code, 200)
        self.assertEqual(client.get("/favicon.ico").status_code, 200)
        self.assertEqual(client.get("/v1/projects").headers.get("cache-control"), "no-store")


if __name__ == "__main__":
    unittest.main()
