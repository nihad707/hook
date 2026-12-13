"""Password reset, e-mail verification, key rotation, link tokens."""
import importlib
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import mailer  # noqa: E402
from core.config import settings  # noqa: E402
from core.security import make_link_token, make_token, parse_link_token, parse_token  # noqa: E402
from tests.test_api import client, setUpModule as _migrate  # noqa: E402


def setUpModule():
    _migrate()


def token_from_mail(kind):
    body = mailer.SENT[-1]["body"]
    return re.search(kind + r"=([\w.\-]+)", body).group(1)


class AccountTests(unittest.TestCase):
    def setUp(self):
        mailer.SENT.clear()

    def test_reset_flow_is_single_use_and_revokes_sessions(self):
        client.post("/v1/auth/register", json={"email": "r@example.org", "password": "oldpassword1"})
        tok = client.post("/v1/auth/login", json={"email": "r@example.org", "password": "oldpassword1"}).json()["token"]
        self.assertEqual(client.post("/v1/auth/forgot", json={"email": "r@example.org"}).status_code, 200)
        link = token_from_mail("reset")
        r = client.post("/v1/auth/reset", json={"token": link, "new_password": "brandnewpass1"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(client.post("/v1/auth/reset", json={"token": link, "new_password": "another-pass1"}).status_code, 400)  # single use
        self.assertEqual(client.get("/v1/projects", headers={"Authorization": "Bearer " + tok}).status_code, 401)
        self.assertEqual(client.post("/v1/auth/login", json={"email": "r@example.org", "password": "brandnewpass1"}).status_code, 200)

    def test_forgot_does_not_reveal_accounts(self):
        a = client.post("/v1/auth/forgot", json={"email": "nobody-here@example.org"})
        client.post("/v1/auth/register", json={"email": "known@example.org", "password": "oldpassword1"})
        b = client.post("/v1/auth/forgot", json={"email": "known@example.org"})
        self.assertEqual((a.status_code, a.json()), (b.status_code, b.json()))
        self.assertEqual(len(mailer.SENT), 1)

    def test_garbage_and_cross_purpose_tokens_are_rejected(self):
        t = make_link_token("verify", 1, "a@b.c", 60)
        self.assertIsNone(parse_link_token("reset", t))
        self.assertIsNotNone(parse_link_token("verify", t))
        self.assertIsNone(parse_link_token("verify", make_link_token("verify", 1, "x", -5)))
        self.assertIsNone(parse_link_token("verify", "junk"))
        self.assertEqual(client.post("/v1/auth/reset", json={"token": "junk", "new_password": "longenough1"}).status_code, 400)

    def test_verification_is_enforced_only_with_mail_configured(self):
        old = (settings.REQUIRE_EMAIL_VERIFICATION, settings.SMTP_HOST, settings.SMTP_FROM)
        try:
            settings.REQUIRE_EMAIL_VERIFICATION = True
            settings.SMTP_HOST, settings.SMTP_FROM = "", ""
            self.assertEqual(client.post("/v1/auth/register", json={"email": "v0@example.org", "password": "longenough1"}).json()["verify_email"], False)
            self.assertEqual(client.post("/v1/auth/login", json={"email": "v0@example.org", "password": "longenough1"}).status_code, 200)
        finally:
            settings.REQUIRE_EMAIL_VERIFICATION, settings.SMTP_HOST, settings.SMTP_FROM = old

    def test_unverified_user_cannot_log_in_until_link_is_used(self):
        old = (settings.REQUIRE_EMAIL_VERIFICATION, settings.SMTP_HOST, settings.SMTP_FROM)
        real_send = mailer.send
        try:
            settings.REQUIRE_EMAIL_VERIFICATION, settings.SMTP_HOST, settings.SMTP_FROM = True, "smtp.invalid", "hook@example.org"
            mailer.send = lambda to, subject, body, **k: mailer.SENT.append({"to": to, "subject": subject, "body": body}) or True
            self.assertTrue(client.post("/v1/auth/register", json={"email": "v1@example.org", "password": "longenough1"}).json()["verify_email"])
            self.assertEqual(client.post("/v1/auth/login", json={"email": "v1@example.org", "password": "longenough1"}).status_code, 403)
            self.assertEqual(client.post("/v1/auth/verify", json={"token": token_from_mail("verify")}).status_code, 200)
            self.assertEqual(client.post("/v1/auth/login", json={"email": "v1@example.org", "password": "longenough1"}).status_code, 200)
        finally:
            mailer.send = real_send
            settings.REQUIRE_EMAIL_VERIFICATION, settings.SMTP_HOST, settings.SMTP_FROM = old

    def test_key_rotation_accepts_previous_key_only_while_listed(self):
        import core.security as sec
        tok = make_token(7, 0)
        old_key = settings.SECRET_KEY
        try:
            settings.SECRET_KEY = "n" * 40
            settings.SECRET_KEYS_PREVIOUS = [old_key]
            importlib.reload(sec)
            self.assertEqual(sec.parse_token(tok), (7, 0))
            settings.SECRET_KEYS_PREVIOUS = []
            importlib.reload(sec)
            self.assertIsNone(sec.parse_token(tok))
        finally:
            settings.SECRET_KEY = old_key
            settings.SECRET_KEYS_PREVIOUS = []
            importlib.reload(sec)
        self.assertEqual(parse_token(make_token(9, 1)), (9, 1))


if __name__ == "__main__":
    unittest.main()


class MetricsTests(unittest.TestCase):
    def test_metrics_off_without_token_and_protected_with_one(self):
        self.assertEqual(client.get("/metrics").status_code, 404)
        old = settings.METRICS_TOKEN
        try:
            settings.METRICS_TOKEN = "m" * 24
            self.assertEqual(client.get("/metrics").status_code, 401)
            self.assertEqual(client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code, 401)
            r = client.get("/metrics", headers={"Authorization": "Bearer " + "m" * 24})
            self.assertEqual(r.status_code, 200)
            self.assertIn("hook_event_queue_length", r.text)
        finally:
            settings.METRICS_TOKEN = old


class IntegrationTests(unittest.TestCase):
    def _project(self, email):
        from tests.test_api import new_project, new_user
        h, _, _ = new_user(email.split("@")[0])
        pid, key = new_project(h)
        return h["Authorization"][7:], pid, key

    def test_ping_marks_sdk_connected_and_only_for_valid_keys(self):
        tok, pid, key = self._project("ping@example.org")
        auth = {"Authorization": "Bearer " + tok}
        self.assertFalse(client.get(f"/v1/projects/{pid}/integration", headers=auth).json()["sdk_connected"])
        self.assertEqual(client.post("/v1/hook/ping", headers={"Authorization": "Bearer hook_nope"}).status_code, 403)
        r = client.post("/v1/hook/ping", headers={"Authorization": "Bearer " + key, "X-Hook-Client": "python 1.4.0"})
        self.assertEqual(r.status_code, 200)
        st = client.get(f"/v1/projects/{pid}/integration", headers=auth).json()
        self.assertTrue(st["sdk_connected"])
        self.assertEqual(st["sdk"], "python 1.4.0")

    def test_read_token_reads_blocklist_but_cannot_send_traps_or_rotate(self):
        from tests.test_v6 import hit
        tok, pid, key = self._project("blk@example.org")
        auth = {"Authorization": "Bearer " + tok}
        hit(key, ip="93.184.216.40")                       # nuclei on /.env: high risk, public address
        hit(key, ip="10.0.0.7")                            # private: must never appear
        from engine.events import flush_events
        flush_events(True)
        rt = client.post(f"/v1/projects/{pid}/read-token", headers=auth).json()["read_token"]
        self.assertTrue(rt.startswith("hookr_"))
        rh = {"Authorization": "Bearer " + rt}
        r = client.get(f"/v1/projects/{pid}/blocklist?min_risk=60", headers=rh)
        self.assertEqual(r.status_code, 200)
        self.assertIn("93.184.216.40", r.text)
        self.assertNotIn("10.0.0.7", r.text)
        self.assertIn("deny 93.184.216.40;", client.get(f"/v1/projects/{pid}/blocklist?min_risk=60&format=nginx", headers=rh).text)
        self.assertEqual(client.get(f"/v1/projects/{pid}/blocklist?format=bogus", headers=rh).status_code, 422)
        # a read token is not an ingest key and not a user session
        self.assertEqual(client.post("/v1/hook/trap", headers=rh, json={"attacker_ip": "1.2.3.4", "request_path": "/.env"}).status_code, 403)
        self.assertEqual(client.post(f"/v1/projects/{pid}/rotate-key", headers=rh).status_code, 401)
        self.assertEqual(client.get(f"/v1/projects/{pid}/sandbox-sessions", headers=rh).status_code, 401)
        # another project's read token is refused
        _, pid2, _ = self._project("blk2@example.org")
        self.assertEqual(client.get(f"/v1/projects/{pid2}/blocklist", headers=rh).status_code, 403)
        # key rotation keeps the read token working; the ingest key stays valid for ingest
        client.post(f"/v1/projects/{pid}/rotate-key", headers=auth)
        self.assertEqual(client.get(f"/v1/projects/{pid}/blocklist", headers=rh).status_code, 200)
        self.assertEqual(client.delete(f"/v1/projects/{pid}/read-token", headers=auth).status_code, 204)
        self.assertEqual(client.get(f"/v1/projects/{pid}/blocklist", headers=rh).status_code, 403)

    def test_alert_email_setting_validates(self):
        tok, pid, _ = self._project("mail@example.org")
        auth = {"Authorization": "Bearer " + tok}
        self.assertEqual(client.patch(f"/v1/projects/{pid}/settings", json={"alert_email": "bad"}, headers=auth).status_code, 422)
        r = client.patch(f"/v1/projects/{pid}/settings", json={"alert_email": "Sec@Example.org"}, headers=auth)
        self.assertEqual(r.json()["alert_email"], "sec@example.org")
        r = client.patch(f"/v1/projects/{pid}/settings", json={"retention_days": 7}, headers=auth)
        self.assertEqual(r.json()["alert_email"], "sec@example.org")          # untouched when not sent


class LegalTests(unittest.TestCase):
    def test_pages_render_and_escape_operator_values(self):
        old = (settings.COMPANY_NAME, settings.CONTACT_EMAIL, settings.PUBLIC_URL)
        try:
            settings.COMPANY_NAME, settings.CONTACT_EMAIL = "", ""
            self.assertEqual(client.get("/.well-known/security.txt").status_code, 404)
            self.assertIn("Draft", client.get("/privacy").text)
            settings.COMPANY_NAME, settings.CONTACT_EMAIL, settings.PUBLIC_URL = "<b>Acme</b> Ltd", "sec@acme.example", "https://api.acme.example"
            for path in ("/privacy", "/terms"):
                r = client.get(path)
                self.assertEqual(r.status_code, 200)
                self.assertNotIn("<b>Acme</b>", r.text)
                self.assertIn("&lt;b&gt;Acme&lt;/b&gt; Ltd", r.text)
                self.assertNotIn("Draft", r.text)
            st = client.get("/.well-known/security.txt").text
            self.assertIn("Contact: mailto:sec@acme.example", st)
            self.assertIn("Expires: 20", st)
            self.assertIn("default-src 'self'", client.get("/privacy").headers["content-security-policy"])
        finally:
            settings.COMPANY_NAME, settings.CONTACT_EMAIL, settings.PUBLIC_URL = old


class MailApiTests(unittest.TestCase):
    def test_brevo_api_payload(self):
        import json
        import urllib.request
        sent = {}

        class R:
            status = 201
            def __enter__(self): return self
            def __exit__(self, *a): return False
        real = urllib.request.urlopen
        old = (settings.MAIL_API, settings.MAIL_API_KEY, settings.SMTP_FROM)
        try:
            urllib.request.urlopen = lambda req, timeout=0: sent.update(url=req.full_url, h=dict(req.header_items()), b=json.loads(req.data)) or R()
            settings.MAIL_API, settings.MAIL_API_KEY, settings.SMTP_FROM = "brevo", "xkey", "hook@example.org"
            self.assertTrue(mailer.enabled())
            self.assertTrue(mailer.send("u@example.org", "Hi", "Body", background=False))
        finally:
            urllib.request.urlopen = real
            settings.MAIL_API, settings.MAIL_API_KEY, settings.SMTP_FROM = old
        self.assertEqual(sent["url"], "https://api.brevo.com/v3/smtp/email")
        self.assertEqual(sent["h"]["Api-key"], "xkey")
        self.assertEqual(sent["b"]["to"], [{"email": "u@example.org"}])
