"""IP intelligence, attack story, per-request events, session detail and SIEM formats."""
import json
import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.test_api import client, setUpModule as _migrate  # noqa: E402
from tests.test_orgs import H, signup  # noqa: E402
from tests.test_v6 import hit  # noqa: E402


def setUpModule():
    _migrate()


class IpIntelTests(unittest.TestCase):
    def setUp(self):
        from engine import ipintel
        from core.config import settings
        self.ipintel, self.settings, self.old = ipintel, settings, settings.GEOIP
        settings.GEOIP = "ipwho"
        self.calls = []
        self.old_fetch, self.old_rdns = ipintel.fetch_json, ipintel.rdns_lookup

        def fake(url, timeout=4.0):
            self.calls.append(url)
            return {"success": True, "country": "Germany", "country_code": "DE", "city": "Falkenstein",
                    "connection": {"asn": 24940, "org": "Hetzner Online GmbH", "isp": "Hetzner", "domain": "hetzner.com"}}
        ipintel.fetch_json = fake
        ipintel.rdns_lookup = lambda ip, timeout=2.0: None

    def tearDown(self):
        self.ipintel.fetch_json, self.ipintel.rdns_lookup = self.old_fetch, self.old_rdns
        self.settings.GEOIP = self.old

    def test_private_never_leaves_the_server(self):
        for ip in ("10.0.0.4", "127.0.0.1", "192.168.1.9", "::1"):
            self.assertTrue(self.ipintel.lookup(ip)["private"])
        self.assertEqual(self.calls, [])

    def test_lookup_is_cached(self):
        a = self.ipintel.lookup("93.184.216.77")
        b = self.ipintel.lookup("93.184.216.77")
        self.assertEqual(a.get("country_code"), "DE")
        self.assertEqual(b.get("country"), "Germany")
        self.assertEqual(len(self.calls), 1)

    def test_disabled_mode(self):
        self.settings.GEOIP = "off"
        self.assertTrue(self.ipintel.lookup("93.184.216.77").get("disabled"))
        self.assertEqual(self.calls, [])


class DetailAndSiemTests(unittest.TestCase):
    def setUp(self):
        n = self.id().split(".")[-1][5:19]
        self.tok = signup(f"{n}-det@example.org")
        p = client.post("/v1/projects", json={"name": "web"}, headers=H(self.tok)).json()
        self.pid, self.key = p["project_id"], p["api_key"]
        for path in ("/.env", "/wp-admin/", "/admin/login"):
            hit(self.key, path=path, ip="93.184.216.60", ua="evil;bot=x|y")
        from engine.events import flush_events
        flush_events(True)
        self.sid = client.get(f"/v1/projects/{self.pid}/sandbox-sessions", headers=H(self.tok)).json()[0]["id"]

    def test_session_detail_has_story_events_and_ipinfo(self):
        r = client.get(f"/v1/projects/{self.pid}/sessions/{self.sid}", headers=H(self.tok))
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertEqual(d["session"]["ip"], "93.184.216.60")
        self.assertGreaterEqual(len(d["events"]), 3)
        self.assertTrue(d["story"]["summary"])
        self.assertIn("ip_info", d)

    def test_session_detail_is_scoped(self):
        other = signup(self.id().split(".")[-1][5:19] + "-x@example.org")
        self.assertEqual(client.get(f"/v1/projects/{self.pid}/sessions/{self.sid}", headers=H(other)).status_code, 404)

    def test_siem_formats_and_cursor(self):
        base = f"/v1/projects/{self.pid}/siem"
        for fmt in ("jsonl", "cef", "leef", "ecs", "splunk", "syslog", "stix", "csv"):
            r = client.get(base, params={"format": fmt}, headers=H(self.tok))
            self.assertEqual(r.status_code, 200, fmt + r.text)
            self.assertTrue(r.text.strip(), fmt)
        cef = client.get(base, params={"format": "cef"}, headers=H(self.tok)).text.splitlines()[0]
        self.assertTrue(cef.startswith("CEF:0|HOOK|"))
        self.assertIn("src=93.184.216.60", cef)
        self.assertIn("bot\\=x|y", cef)  # '=' escaped in extension values
        r = client.get(base, params={"format": "jsonl"}, headers=H(self.tok))
        nxt = r.headers["X-Hook-Next-Id"]
        self.assertEqual(len(r.text.strip().splitlines()), int(r.headers["X-Hook-Count"]))
        again = client.get(base, params={"format": "jsonl", "after_id": nxt}, headers=H(self.tok))
        self.assertEqual(again.headers["X-Hook-Count"], "0")
        self.assertEqual(client.get(base, params={"format": "nope"}, headers=H(self.tok)).status_code, 422)

    def test_siem_needs_permission(self):
        self.assertIn(client.get(f"/v1/projects/{self.pid}/siem").status_code, (401, 403))
        stranger = signup(self.id().split(".")[-1][5:19] + "-s@example.org")
        self.assertEqual(client.get(f"/v1/projects/{self.pid}/siem", headers=H(stranger)).status_code, 404)


class FormatUnitTests(unittest.TestCase):
    def ev(self, **kw):
        e = {"id": 1, "ts": datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc), "project": "p", "project_id": 1, "ip": "1.2.3.4",
             "method": "GET", "path": "/a", "vector": "env_file", "atype": "scanner", "stage": 1, "risk": 80, "status": 200,
             "quarantined": 0, "reused": None, "ua": "ua"}
        e.update(kw)
        return e

    def test_csv_formula_injection_neutralised(self):
        from engine import siem
        out = siem.to_csv([self.ev(ua="=HYPERLINK(\"x\")")])
        self.assertIn("'=HYPERLINK", out)

    def test_cef_header_pipe_and_newline(self):
        from engine import siem
        line = siem.to_cef(self.ev(vector="a|b\nc"))
        self.assertNotIn("\n", line)
        self.assertIn("a\\|b", line)

    def test_syslog_and_leef_one_line(self):
        from engine import siem
        e = self.ev(ua='x"]\ny')
        self.assertEqual(siem.to_syslog(e).count("\n"), 0)
        self.assertEqual(siem.to_leef(e).count("\n"), 0)

    def test_stix_bundle(self):
        from engine import siem
        b = siem.to_stix([self.ev(), self.ev(risk=95)])
        ind = [o for o in b["objects"] if o["type"] == "indicator"]
        self.assertEqual(len(ind), 1)
        self.assertEqual(ind[0]["confidence"], 95)
        json.dumps(b)


if __name__ == "__main__":
    unittest.main()
