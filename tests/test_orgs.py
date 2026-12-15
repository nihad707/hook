"""Organizations, roles, invitations, named tokens, account deletion."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.test_api import client, setUpModule as _migrate  # noqa: E402
from tests.test_v6 import hit  # noqa: E402


def setUpModule():
    _migrate()


def H(tok):
    return {"Authorization": "Bearer " + tok}


def signup(email, pw="longenough1"):
    client.post("/v1/auth/register", json={"email": email, "password": pw})
    return client.post("/v1/auth/login", json={"email": email, "password": pw}).json()["token"]


def join(owner_tok, org_id, email, role):
    r = client.post(f"/v1/orgs/{org_id}/invitations", json={"email": email, "role": role}, headers=H(owner_tok))
    assert r.status_code == 201, r.text
    token = re.search(r"invite=([\w.\-]+)", r.json()["link"]).group(1)
    assert client.get("/v1/auth/invite-info", params={"token": token}).json()["role"] == role
    a = client.post("/v1/auth/accept-invite", json={"token": token, "password": "longenough1"})
    assert a.status_code == 200, a.text
    return client.post("/v1/auth/login", json={"email": email, "password": "longenough1"}).json()["token"], token


class OrgTests(unittest.TestCase):
    def setUp(self):
        n = self.id().split(".")[-1][5:19]
        self.owner = signup(f"{n}-owner@example.org")
        self.org = client.get("/v1/orgs", headers=H(self.owner)).json()[0]["id"]
        p = client.post("/v1/projects", json={"name": "shop"}, headers=H(self.owner)).json()
        self.pid, self.key = p["project_id"], p["api_key"]
        self.n = n

    def test_registration_creates_workspace_and_project_in_it(self):
        projs = client.get("/v1/projects", headers=H(self.owner)).json()
        self.assertEqual(projs[0]["role"], "owner")
        self.assertEqual(projs[0]["org_id"], self.org)
        self.assertIn("project.delete", projs[0]["permissions"])

    def test_revoking_a_token_never_deletes_the_project_or_its_logs(self):
        hit(self.key, ip="93.184.216.50")
        from engine.events import flush_events
        flush_events(True)
        r = client.post(f"/v1/projects/{self.pid}/keys", json={"name": "staging"}, headers=H(self.owner))
        self.assertEqual(r.status_code, 201)
        new_token, kid = r.json()["token"], r.json()["id"]
        self.assertTrue(new_token.startswith("hook_"))
        # the new token works, then is revoked: project and sessions stay
        self.assertEqual(client.post("/v1/hook/ping", headers={"Authorization": "Bearer " + new_token}).status_code, 200)
        self.assertEqual(client.delete(f"/v1/projects/{self.pid}/keys/{kid}", headers=H(self.owner)).status_code, 204)
        self.assertEqual(client.post("/v1/hook/ping", headers={"Authorization": "Bearer " + new_token}).status_code, 403)
        self.assertEqual(len(client.get("/v1/projects", headers=H(self.owner)).json()), 1)
        self.assertGreaterEqual(len(client.get(f"/v1/projects/{self.pid}/sandbox-sessions", headers=H(self.owner)).json()), 1)
        # the original token is untouched
        self.assertEqual(client.post("/v1/hook/ping", headers={"Authorization": "Bearer " + self.key}).status_code, 200)
        names = [k["name"] for k in client.get(f"/v1/projects/{self.pid}/keys", headers=H(self.owner)).json()]
        self.assertIn("staging", names)

    def test_role_matrix_on_a_real_project(self):
        dev, _ = join(self.owner, self.org, f"{self.n}-dev@example.org", "developer")
        ana, _ = join(self.owner, self.org, f"{self.n}-ana@example.org", "analyst")
        vie, _ = join(self.owner, self.org, f"{self.n}-vie@example.org", "viewer")
        base = f"/v1/projects/{self.pid}"
        # viewer: read only
        self.assertEqual(client.get(f"{base}/sandbox-sessions", headers=H(vie)).status_code, 200)
        self.assertEqual(client.get(f"{base}/keys", headers=H(vie)).status_code, 403)
        self.assertEqual(client.get(f"{base}/export", headers=H(vie)).status_code, 403)
        self.assertEqual(client.delete(f"{base}/sessions", headers=H(vie)).status_code, 403)
        # analyst: reads and exports, changes nothing
        self.assertEqual(client.get(f"{base}/export", headers=H(ana)).status_code, 200)
        self.assertEqual(client.patch(f"{base}/settings", json={"retention_days": 5}, headers=H(ana)).status_code, 403)
        # developer: tokens and settings, no delete, no erase, no team
        self.assertEqual(client.post(f"{base}/keys", json={"name": "ci"}, headers=H(dev)).status_code, 201)
        self.assertEqual(client.patch(f"{base}/settings", json={"retention_days": 9}, headers=H(dev)).status_code, 200)
        self.assertEqual(client.delete(base, headers=H(dev)).status_code, 403)
        self.assertEqual(client.delete(f"{base}/sessions", headers=H(dev)).status_code, 403)
        self.assertEqual(client.post(f"/v1/orgs/{self.org}/invitations", json={"email": "x@example.org", "role": "viewer"}, headers=H(dev)).status_code, 403)
        self.assertEqual(client.post("/v1/projects", json={"name": "api", "org_id": self.org}, headers=H(dev)).status_code, 200)
        self.assertEqual(client.post("/v1/projects", json={"name": "z", "org_id": self.org}, headers=H(vie)).status_code, 403)
        # a stranger sees nothing and cannot even tell the project exists
        stranger = signup(f"{self.n}-x@example.org")
        self.assertEqual(client.get(f"{base}/sandbox-sessions", headers=H(stranger)).status_code, 404)
        self.assertEqual(client.get(f"/v1/orgs/{self.org}/members", headers=H(stranger)).status_code, 404)
        # the member sees the project in his list with his role
        role = [p for p in client.get("/v1/projects", headers=H(dev)).json() if p["id"] == self.pid][0]["role"]
        self.assertEqual(role, "developer")
        # owner can delete
        self.assertEqual(client.delete(base, headers=H(self.owner)).status_code, 204)

    def test_hierarchy_rules(self):
        adm, _ = join(self.owner, self.org, f"{self.n}-adm@example.org", "admin")
        dev, _ = join(self.owner, self.org, f"{self.n}-dev@example.org", "developer")
        inv = lambda tok, role, mail: client.post(f"/v1/orgs/{self.org}/invitations", json={"email": mail, "role": role}, headers=H(tok))
        self.assertEqual(inv(adm, "owner", "o2@example.org").status_code, 403)     # admin cannot create owners
        self.assertEqual(inv(adm, "admin", "a2@example.org").status_code, 403)     # nor peers
        self.assertEqual(inv(adm, "viewer", "v2@example.org").status_code, 201)
        members = {m["email"]: m for m in client.get(f"/v1/orgs/{self.org}/members", headers=H(adm)).json()["members"]}
        owner_id = members[f"{self.n}-owner@example.org"]["user_id"]
        dev_id = members[f"{self.n}-dev@example.org"]["user_id"]
        self.assertEqual(client.patch(f"/v1/orgs/{self.org}/members/{owner_id}", json={"role": "viewer"}, headers=H(adm)).status_code, 403)
        self.assertEqual(client.delete(f"/v1/orgs/{self.org}/members/{owner_id}", headers=H(adm)).status_code, 403)
        self.assertEqual(client.patch(f"/v1/orgs/{self.org}/members/{dev_id}", json={"role": "analyst"}, headers=H(adm)).status_code, 200)
        # the last owner cannot leave or be demoted
        self.assertEqual(client.delete(f"/v1/orgs/{self.org}/members/{owner_id}", headers=H(self.owner)).status_code, 400)
        # audit trail records who did what
        log = client.get(f"/v1/orgs/{self.org}/audit", headers=H(self.owner)).json()
        self.assertIn("member.role", [a["action"] for a in log])
        self.assertEqual(client.get(f"/v1/orgs/{self.org}/audit", headers=H(dev)).status_code, 403)

    def test_invitation_is_single_use_and_revocable(self):
        tok, token = join(self.owner, self.org, f"{self.n}-v@example.org", "viewer")
        self.assertEqual(client.post("/v1/auth/accept-invite", json={"token": token, "password": "longenough1"}).status_code, 400)
        r = client.post(f"/v1/orgs/{self.org}/invitations", json={"email": f"{self.n}-w@example.org", "role": "viewer"}, headers=H(self.owner)).json()
        token2 = re.search(r"invite=([\w.\-]+)", r["link"]).group(1)
        self.assertEqual(client.delete(f"/v1/orgs/{self.org}/invitations/{r['id']}", headers=H(self.owner)).status_code, 204)
        self.assertEqual(client.post("/v1/auth/accept-invite", json={"token": token2, "password": "longenough1"}).status_code, 400)
        self.assertEqual(client.post("/v1/auth/accept-invite", json={"token": "junk"}).status_code, 400)

    def test_delete_account_rules(self):
        dev, _ = join(self.owner, self.org, f"{self.n}-d@example.org", "developer")
        r = client.request("DELETE", "/v1/account", json={"password": "wrong-pass"}, headers=H(self.owner))
        self.assertEqual(r.status_code, 403)
        # sole owner of a shared org: refused
        self.assertEqual(client.request("DELETE", "/v1/account", json={"password": "longenough1"}, headers=H(self.owner)).status_code, 400)
        # a member may leave with the account; the org and its project survive
        self.assertEqual(client.request("DELETE", "/v1/account", json={"password": "longenough1"}, headers=H(dev)).status_code, 204)
        self.assertEqual(len(client.get("/v1/projects", headers=H(self.owner)).json()), 1)
        # alone in the org: everything goes
        solo = signup(f"{self.n}-solo@example.org")
        client.post("/v1/projects", json={"name": "tmp"}, headers=H(solo))
        self.assertEqual(client.request("DELETE", "/v1/account", json={"password": "longenough1"}, headers=H(solo)).status_code, 204)
        self.assertNotEqual(client.post("/v1/auth/login", json={"email": f"{self.n}-solo@example.org", "password": "longenough1"}).status_code, 200)

    def test_roles_catalog(self):
        cat = client.get("/v1/roles").json()
        self.assertEqual([r["role"] for r in cat["roles"]], ["owner", "admin", "developer", "analyst", "viewer"])


if __name__ == "__main__":
    unittest.main()


class AlertChannelTests(unittest.TestCase):
    def setUp(self):
        self.tok = signup("alertch@example.org")
        self.pid = client.post("/v1/projects", json={"name": "x"}, headers=H(self.tok)).json()["project_id"]

    def test_telegram_validation_storage_secrecy_and_delivery(self):
        from engine import alerts
        base = f"/v1/projects/{self.pid}/alerts"
        self.assertEqual(client.put(base, json={"telegram_token": "nope", "telegram_chat": "1"}, headers=H(self.tok)).status_code, 422)
        token = "123456789:" + "A" * 35
        self.assertEqual(client.put(base, json={"telegram_token": token}, headers=H(self.tok)).status_code, 422)     # chat id missing
        self.assertEqual(client.put(base, json={"telegram_token": token, "telegram_chat": "<script>"}, headers=H(self.tok)).status_code, 422)
        r = client.put(base, json={"telegram_token": token, "telegram_chat": "-1001234567890"}, headers=H(self.tok))
        self.assertEqual(r.status_code, 200)
        v = client.get(base, headers=H(self.tok)).json()
        self.assertTrue(v["telegram"]["enabled"])
        self.assertNotIn(token, str(v))                       # the token is never shown again
        sent = []
        real = alerts.tg_transport
        alerts.tg_transport = lambda t, payload: sent.append((t, payload)) or (200, '{"ok":true}')
        try:
            res = client.post(base + "/test", json={"channel": "telegram"}, headers=H(self.tok)).json()
        finally:
            alerts.tg_transport = real
        self.assertTrue(res["delivered"])
        self.assertEqual(sent[0][0], token)
        self.assertEqual(sent[0][1]["chat_id"], "-1001234567890")
        self.assertIn("<b>", sent[0][1]["text"])
        # html in attacker-controlled fields is escaped
        txt = alerts.telegram_text("p<b>", "hostile", {"ip": "1.2.3.4", "type": "x", "risk": 80, "stage": 1, "method": "GET",
                                                         "path": "/<img src=x>", "vector": "v", "agent": "<script>"})
        self.assertNotIn("<img", txt)
        self.assertNotIn("<script>", txt)
        # switching one channel off leaves the others alone
        client.put(base, json={"email": "a@example.org"}, headers=H(self.tok))
        client.put(base, json={"telegram_token": ""}, headers=H(self.tok))
        v = client.get(base, headers=H(self.tok)).json()
        self.assertFalse(v["telegram"]["enabled"])
        self.assertEqual(v["email"]["address"], "a@example.org")
