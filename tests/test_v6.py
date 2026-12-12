"""v6 features: token revocation, alerts (signed webhooks, SSRF guard), risk score, privacy export/erase, detection signals,
host-aware persona, per-project retention."""
import csv
import hashlib
import hmac
import io
import json
import os
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402

from core.config import BASE_DIR  # noqa: E402
from core.security import make_token, parse_token  # noqa: E402
from engine import alerts  # noqa: E402
from engine.events import flush_events, purge_old_sessions  # noqa: E402
from engine.persona import build_persona  # noqa: E402
from engine.risk import risk_score  # noqa: E402
from engine.routing import classify  # noqa: E402
from tests.test_api import client, new_project, new_user, setUpModule as _migrate  # noqa: E402

PUBLIC = "https://93.184.216.34/hooks/abc"        # a public literal: validation needs no DNS


def setUpModule():
    _migrate()


def hit(key, path="/.env", ua="nuclei/3.1", ip="203.0.113.5", query="", cred_hashes=None, signals=None, host=""):
    body = {"attacker_ip": ip, "user_agent": ua, "request_path": path, "payload_data": query, "method": "GET", "host": host}
    if cred_hashes:
        body["cred_hashes"] = cred_hashes
    if signals is not None:
        body["signals"] = signals
    return client.post("/v1/hook/trap", headers={"Authorization": "Bearer " + key, "X-Hook-Sdk": "2"}, json=body)


class TokenTests(unittest.TestCase):
    def test_logout_revokes_every_token(self):
        h, _, _ = new_user("tok")
        self.assertEqual(client.get("/v1/projects", headers=h).status_code, 200)
        self.assertEqual(client.post("/v1/auth/logout", headers=h).status_code, 200)
        self.assertEqual(client.get("/v1/projects", headers=h).status_code, 401)

    def test_change_password_kills_old_tokens_and_returns_a_new_one(self):
        h, email, pw = new_user("pwd")
        self.assertEqual(client.post("/v1/auth/change-password", headers=h, json={"current_password": "wrong-one-123", "new_password": "another-long-pass"}).status_code, 400)
        r = client.post("/v1/auth/change-password", headers=h, json={"current_password": pw, "new_password": "another-long-pass"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(client.get("/v1/projects", headers=h).status_code, 401)
        self.assertEqual(client.get("/v1/projects", headers={"Authorization": "Bearer " + r.json()["token"]}).status_code, 200)
        self.assertEqual(client.post("/v1/auth/login", json={"email": email, "password": pw}).status_code, 400)
        self.assertEqual(client.post("/v1/auth/login", json={"email": email, "password": "another-long-pass"}).status_code, 200)

    def test_token_parsing(self):
        uid, ver = parse_token(make_token(7, 3))
        self.assertEqual((uid, ver), (7, 3))
        self.assertIsNone(parse_token(make_token(7, 3)[:-2] + "xx"))
        self.assertIsNone(parse_token("v2.garbage.garbage"))


class WebhookValidationTests(unittest.TestCase):
    def test_ssrf_destinations_are_refused(self):
        for url in ("http://93.184.216.34/x", "https://127.0.0.1/x", "https://localhost/x", "https://169.254.169.254/latest",
                    "https://10.0.0.5/x", "https://192.168.1.1/x", "https://[::1]/x", "https://user:pw@93.184.216.34/x", "ftp://93.184.216.34/x",
                    "https://100.64.0.1/x"):
            with self.assertRaises(ValueError, msg=url):
                alerts.validate_webhook_url(url)
        self.assertEqual(alerts.validate_webhook_url(PUBLIC), PUBLIC)

    def test_api_rejects_private_destination(self):
        h, _, _ = new_user("ssrf")
        pid, _ = new_project(h)
        r = client.put(f"/v1/projects/{pid}/alerts", headers=h, json={"url": "https://169.254.169.254/latest/meta-data", "kind": "generic", "min_risk": 70})
        self.assertEqual(r.status_code, 422)
        self.assertFalse(client.get(f"/v1/projects/{pid}/alerts", headers=h).json()["enabled"])


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self._orig = alerts.transport
        alerts.transport = lambda scheme, host, ip, port, path, body, headers, timeout: (self.sent.append((ip, path, body, headers)) or 200)
        self.h, _, _ = new_user("alert")
        self.pid, self.key = new_project(self.h)

    def tearDown(self):
        alerts.transport = self._orig

    def _enable(self, kind="generic", min_risk=70):
        r = client.put(f"/v1/projects/{self.pid}/alerts", headers=self.h, json={"url": PUBLIC, "kind": kind, "min_risk": min_risk})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_signed_generic_alert_with_dedupe_and_credential_reuse(self):
        cfg = self._enable()
        self.assertTrue(cfg["secret"].startswith("whsec_"))
        self.assertNotIn("secret", client.get(f"/v1/projects/{self.pid}/alerts", headers=self.h).json())     # shown once
        hit(self.key, ip="198.51.100.20")                                                                    # nuclei -> scanner, risk >= 70
        self.assertEqual(len(self.sent), 1)
        ip, path, body, headers = self.sent[0]
        self.assertEqual(ip, "93.184.216.34")                                                                # connection pinned to the validated address
        payload = json.loads(body)
        self.assertEqual(payload["session"]["ip"], "198.51.100.20")
        self.assertGreaterEqual(payload["session"]["risk"], 70)
        expect = hmac.new(cfg["secret"].encode(), headers["X-Hook-Timestamp"].encode() + b"." + body, hashlib.sha256).hexdigest()
        self.assertEqual(headers["X-Hook-Signature"], "sha256=" + expect)
        hit(self.key, ip="198.51.100.20")                                                                    # same attacker, same reason -> no spam
        self.assertEqual(len(self.sent), 1)
        # the attacker uses the password we planted -> always alerts
        env = hit(self.key, ip="198.51.100.20").text
        pw = [ln.split("=", 1)[1] for ln in env.splitlines() if ln.startswith("DB_PASSWORD=")][0]
        hit(self.key, path="/api/v2/internal/db", ip="198.51.100.20", query=f"password={pw}")
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(json.loads(self.sent[1][2])["reason"], "cred_reuse")

    def test_low_risk_does_not_alert_and_slack_format_is_escaped(self):
        self._enable("slack", min_risk=95)
        hit(self.key, path="/robots.txt", ua="Mozilla/5.0 Chrome/120", ip="198.51.100.21", signals={"al": True, "sf": True, "ac": True, "n": 9})
        self.assertEqual(self.sent, [])
        self._enable("slack", min_risk=40)
        hit(self.key, path="/.env", ua="sqlmap <script>&", ip="198.51.100.22")
        self.assertEqual(len(self.sent), 1)
        text = json.loads(self.sent[0][2])["text"]
        self.assertNotIn("<script>", text)
        self.assertIn("&lt;script&gt;", text)

    def test_test_endpoint_and_disable(self):
        self.assertEqual(client.post(f"/v1/projects/{self.pid}/alerts/test", headers=self.h).status_code, 400)
        self._enable()
        r = client.post(f"/v1/projects/{self.pid}/alerts/test", headers=self.h)
        self.assertTrue(r.json()["delivered"])
        client.put(f"/v1/projects/{self.pid}/alerts", headers=self.h, json={"url": ""})
        self.sent.clear()
        hit(self.key, ip="198.51.100.23")
        self.assertEqual(self.sent, [])

    def test_slack_and_discord_addresses_switch_the_format_automatically(self):
        self.assertEqual(alerts.detect_kind("https://hooks.slack.com/services/T0/B0/x", "generic"), "slack")
        self.assertEqual(alerts.detect_kind("https://discord.com/api/webhooks/1/abc", "generic"), "discord")
        self.assertEqual(alerts.detect_kind("https://example.org/hook", "generic"), "generic")
        self.assertEqual(alerts.detect_kind("https://hooks.slack.com/services/T0/B0/x", "discord"), "discord")     # explicit choice stays
        r = client.put(f"/v1/projects/{self.pid}/alerts", headers=self.h, json={"url": "https://hooks.slack.com/services/T0/B0/x", "kind": "generic"})
        self.assertIn(r.status_code, (200, 422))                      # 422 only when the sandbox has no DNS
        if r.status_code == 200:
            self.assertEqual(r.json()["kind"], "slack")

    def test_failed_test_delivery_reports_status_and_response(self):
        self._enable()
        def failing(scheme, host, ip, port, path, body, headers, timeout):
            alerts._tls.body = "no_service"
            return 404
        alerts.transport = failing
        r = client.post(f"/v1/projects/{self.pid}/alerts/test", headers=self.h).json()
        self.assertEqual((r["delivered"], r["status"], r["response"]), (False, 404, "no_service"))

    def test_alert_settings_belong_to_the_owner(self):
        other, _, _ = new_user("alien")
        self.assertEqual(client.put(f"/v1/projects/{self.pid}/alerts", headers=other, json={"url": PUBLIC}).status_code, 404)


class RiskAndDetectionTests(unittest.TestCase):
    def test_risk_scale(self):
        self.assertEqual(risk_score("cred_reuse", "db_browser", 1, "db_password"), 100)
        self.assertGreater(risk_score("ai_agent", "env_file", 1, None), risk_score("scraper", "env_file", 1, None))
        self.assertLess(risk_score("probe", "robots_txt", 1, None), 40)
        self.assertLessEqual(risk_score("scanner", "env_file", 99, None), 99)

    def test_browser_ua_without_browser_headers_is_automation(self):
        ua = "mozilla/5.0 (x11; linux x86_64) chrome/120"
        self.assertEqual(classify(ua, "/.env", "GET", None, {"al": False, "sf": False, "ac": True, "n": 4}), "automation")
        self.assertEqual(classify(ua, "/.env", "GET", None, {"al": True, "sf": False, "ac": True, "n": 9}), "probe")
        self.assertEqual(classify(ua, "/.env", "GET", None, {}), "probe")                      # old SDK: no signals, no guess
        self.assertEqual(classify("googlebot mozilla/5.0", "/x", "GET", None, {"al": False, "sf": False}), "scraper")

    def test_session_api_exposes_risk_and_quarantine(self):
        h, _, _ = new_user("risk")
        pid, key = new_project(h)
        hit(key, ip="198.51.100.30", ua="Mozilla/5.0 Chrome/120", signals={"al": False, "sf": False, "ac": True, "n": 3})
        flush_events(True)
        s = client.get(f"/v1/projects/{pid}/sandbox-sessions", headers=h).json()[0]
        self.assertEqual(s["type"], "automation")
        self.assertGreaterEqual(s["risk"], 55)
        st = client.get(f"/v1/projects/{pid}/stats", headers=h).json()
        self.assertEqual(st["high_risk"], 1)        # automation (55) + a high-value document (+15)
        self.assertIn("cred_reuse", st)

    def test_signals_payload_is_sanitised(self):
        h, _, _ = new_user("sig")
        _, key = new_project(h)
        self.assertEqual(hit(key, signals={"al": "x" * 10 ** 4, "evil": "<script>", "n": "NaN"}).status_code, 200)
        self.assertEqual(hit(key, signals="garbage").status_code, 200)


class PersonaTests(unittest.TestCase):
    def test_persona_carries_the_customers_own_brand(self):
        gen = build_persona("seed-x")
        mine = build_persona("seed-x", "shop.my-store.co.uk:8443")
        self.assertEqual(mine.domain, "my-store.co.uk")
        self.assertEqual(mine.company, "My Store")
        self.assertTrue(all(u.endswith("@my-store.co.uk") for u in mine.users))
        self.assertEqual((gen.db_pass, gen.aws_secret, gen.api_token), (mine.db_pass, mine.aws_secret, mine.api_token))   # secrets never depend on the host
        for fake in ("Acme", "Globex", "Initech", "Hooli", "Umbrella", "Cyberdyne"):
            self.assertNotIn(fake, gen.company)
        self.assertEqual(build_persona("seed-x", "127.0.0.1").domain, gen.domain)             # IPs / localhost never become a brand

    def test_env_file_uses_the_hosts_brand(self):
        h, _, _ = new_user("brand")
        _, key = new_project(h)
        self.assertIn("APP_URL=https://my-store.co.uk", hit(key, host="shop.my-store.co.uk", ip="198.51.100.31").text)


class PrivacyTests(unittest.TestCase):
    def test_export_csv_is_formula_safe_and_erase_removes_everything(self):
        h, _, _ = new_user("priv")
        pid, key = new_project(h)
        hit(key, ip="198.51.100.40", ua="=HYPERLINK(\"http://evil\")")
        hit(key, ip="198.51.100.41", ua="sqlmap/1")
        flush_events(True)
        r = client.get(f"/v1/projects/{pid}/export?format=csv", headers=h)
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r.headers["content-disposition"])
        rows = list(csv.DictReader(io.StringIO(r.text)))
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(not x["agent"].startswith("=") for x in rows))
        self.assertEqual(len(client.get(f"/v1/projects/{pid}/export", headers=h).json()), 2)
        other, _, _ = new_user("peek")
        self.assertEqual(client.get(f"/v1/projects/{pid}/export", headers=other).status_code, 404)
        self.assertEqual(client.delete(f"/v1/projects/{pid}/sessions", headers=other).status_code, 404)
        sid = rows[0]["id"]
        self.assertEqual(client.delete(f"/v1/projects/{pid}/sessions/{sid}", headers=h).status_code, 204)
        self.assertEqual(client.delete(f"/v1/projects/{pid}/sessions", headers=h).json()["deleted"], 1)
        self.assertEqual(client.get(f"/v1/projects/{pid}/sandbox-sessions", headers=h).json(), [])

    def test_per_project_retention(self):
        from core.database import SessionLocal
        from models import SandboxSessionDB
        h, _, _ = new_user("ret")
        pid, key = new_project(h)
        hit(key, ip="198.51.100.50")
        flush_events(True)
        self.assertEqual(client.patch(f"/v1/projects/{pid}/settings", headers=h, json={"retention_days": 7}).json()["retention_days"], 7)
        with SessionLocal() as db:
            db.query(SandboxSessionDB).filter(SandboxSessionDB.project_id == pid).update({"last_seen": datetime.now(timezone.utc) - timedelta(days=8)})
            db.commit()
        purge_old_sessions()
        self.assertEqual(client.get(f"/v1/projects/{pid}/sandbox-sessions", headers=h).json(), [])
        self.assertEqual(client.patch(f"/v1/projects/{pid}/settings", headers=h, json={"retention_days": 0}).status_code, 422)


if __name__ == "__main__":
    unittest.main()
