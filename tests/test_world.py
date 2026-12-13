"""The closed fake world: every door answers, documents are stable and mutually consistent, a crawler can never leave it."""
import json
import os
import random
import re
import sys
import unittest
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import deceive  # noqa: E402
from engine.deception import ALLOWED_TYPES, FORBIDDEN_STATUSES  # noqa: E402
from engine.persona import build_persona  # noqa: E402
from engine.quarantine import clean_host, quarantine_seconds  # noqa: E402
from engine.state import AttackState, make_seed  # noqa: E402

DOORS = ["/.env", "/admin/dashboard", "/phpmyadmin/", "/jenkins/", "/grafana/", "/_cat/indices", "/v1/sys/health", "/v1/agent/self",
         "/graphql", "/wp-json/", "/api/v4/projects", "/s3/", "/.bash_history", "/terraform.tfstate", "/_all_dbs", "/telescope/requests",
         "/actuator/httptrace", "/kibana/", "/api/datasources", "/sftp-config.json", "/.gitlab-ci.yml", "/manager/html",
         "/api/v2/internal/mcp", "/.well-known/mcp.json", "/.well-known/agent.json", "/.well-known/ai-plugin.json"]


def state(ip="198.51.100.9", stage=1, tarpit=0):
    st = AttackState(1, ip, make_seed(1, ip), stage, tarpit, None, 0, True)
    return st


def ask(st, path, query="", method="GET", quarantined=False):
    name, code, ctype, body = deceive(st, path, query, method, host="shop.example.org", quarantined=quarantined)
    text = body if isinstance(body, str) else json.dumps(body)
    return name, code, ctype, text


_LINK = re.compile(r"""(?:href="|"next[_a-z]*": ?"|"redirect": ?"|"poll_url": ?"|"url": ?"|_next": ?")(/[^"\s<>]*)""")


class AgentTrapTests(unittest.TestCase):
    def test_mcp_card_plants_the_persona_token_and_stays_in_the_world(self):
        st = state()
        name, code, _, text = ask(st, "/api/v2/internal/mcp")
        self.assertEqual((name, code), ("mcp_server", 200))
        card = json.loads(text)
        self.assertEqual(card["auth"]["token"], build_persona(st.seed, "shop.example.org").api_token)
        self.assertTrue(all(u.startswith("https://shop.example.org/") for u in card["resources"]))
        self.assertEqual(ask(st, "/api/v2/internal/mcp", method="POST")[0], "mcp_server")
        self.assertEqual(ask(st, "/.well-known/agent.json")[0], "agent_card")


class WorldTests(unittest.TestCase):
    def test_every_door_answers_200_with_an_allowed_type_and_is_stable(self):
        st = state()
        for path in DOORS:
            a, b = ask(st, path), ask(st, path)
            self.assertEqual(a[1], 200, path)
            self.assertIn(a[2].split(";")[0], ALLOWED_TYPES, path)
            self.assertEqual(a[3], b[3], f"{path} changed between two fetches")
            self.assertNotIn(a[0], ("fallback", "paged_items"), path)

    def test_each_world_vector_is_reachable_by_some_path(self):
        from engine.world import WORLD_VECTORS
        from engine.routing import route
        used = {route(p) for p in DOORS + ["/admin/users", "/admin/users/3", "/s3/keys/deploy_rsa", "/couch/_all_docs", "/users/_search"]}
        used |= {"world_home", "world_page", "api_generic", "static_stub"}     # reached through the quarantine fallback
        missing = set(WORLD_VECTORS) - used
        self.assertFalse(missing, f"vectors no route points to: {missing}")

    def test_hostile_input_never_breaks_the_world(self):
        rng = random.Random(7)
        paths = ["/admin/users/%00", "/admin/users/9999999999999999999", "/jenkins/job/<script>/1/consoleText", "/_search?size=abc&from=-5",
                 "/phpmyadmin/?db=../../etc/passwd&table='; drop table users;--&pos=zz", "/graphql?query=" + "{users" * 200, "/v1/kv/" + "a" * 3000,
                 "/admin/sql?q=select * from " + "x" * 500, "/grafana/" + "../" * 50, "/wp-json/wp/v2/users?per_page=999999", "/a/b/c/d/e/f/g.json"]
        paths += ["/" + "".join(rng.choice("abcxyz/._-%0123?=&<>\"'") for _ in range(rng.randint(1, 60))) for _ in range(300)]
        for q in (False, True):
            for tarpit in (0, 6):
                st = state(tarpit=tarpit)
                for path in paths:
                    pth, _, qs = path.partition("?")
                    for method in ("GET", "POST"):
                        name, code, ctype, text = ask(st, pth, qs, method, q)
                        self.assertNotIn(code, FORBIDDEN_STATUSES)
                        self.assertIn(ctype.split(";")[0], ALLOWED_TYPES)
                        self.assertLess(len(text), 1_500_000, f"{path} -> {name} is too big")

    def test_reflected_input_is_escaped(self):
        st = state()
        for path, qs in (("/admin/<script>alert(1)</script>", ""), ("/admin/sql", "q=<img src=x onerror=alert(1)>"), ("/jenkins/script", "script=<b>x</b>"),
                         ("/phpmyadmin/", "db=<svg/onload=alert(1)>&table=users")):
            _, _, ctype, text = ask(st, path, qs)
            if ctype.startswith("text/html"):
                self.assertNotIn("<script>alert", text)
                self.assertNotIn("<img src=x", text)
                self.assertNotIn("<svg/onload", text)

    def test_crawler_stays_inside_the_world_and_finds_a_lot(self):
        st = state()
        seen, queue = set(), deque(DOORS)
        while queue and len(seen) < 400:
            path = queue.popleft()
            pth, _, qs = path.partition("?")
            if path in seen:
                continue
            seen.add(path)
            name, code, ctype, text = ask(st, pth, qs, quarantined=True)
            self.assertEqual(code, 200, path)
            if ctype.startswith("text/html"):
                for href in re.findall(r'href="([^"]*)"', text):
                    self.assertTrue(href.startswith("/"), f"{path} links out of the world: {href}")
            for link in _LINK.findall(text):
                if link not in seen and len(link) < 300:
                    queue.append(link.replace("&amp;", "&"))
        self.assertGreaterEqual(len(seen), 150, f"the world is too small: {len(seen)} pages")

    def test_the_same_person_looks_the_same_everywhere(self):
        st = state()
        p = build_persona(st.seed)
        users = json.loads(ask(st, "/api/v2/internal/admin/users")[3])["users"]
        u = users[3]
        self.assertIn(u["email"], ask(st, "/admin/users/4")[3])
        self.assertIn(u["password_hash"], ask(st, "/backup.sql")[3])
        self.assertIn(u["api_token"], ask(st, "/admin/users")[3])
        self.assertIn(u["api_token"], ask(st, "/users/_search", "size=10")[3])
        self.assertIn(u["email"], ask(st, "/graphql", "query={users{email}}")[3])
        self.assertIn(u["email"], ask(st, "/phpmyadmin/", "db=x&table=users")[3])
        for path in ("/.env", "/docker-compose.yml", "/admin/keys", "/admin/settings", "/.bash_history", "/jenkins/job/deploy-prod/9/consoleText"):
            text = ask(st, path)[3]
            self.assertTrue(any(v in text for v in (p.db_pass, p.api_token, p.token)), path)
        self.assertEqual(json.loads(ask(st, "/v1/secret/data/prod/db")[3])["data"]["data"]["password"], p.db_pass)

    def test_two_attackers_get_two_different_companies(self):
        a, b = state("198.51.100.1"), state("198.51.100.2")
        self.assertNotEqual(ask(a, "/admin/users")[3], ask(b, "/admin/users")[3])

    def test_login_lure_leads_into_the_admin_panel(self):
        st = state(stage=1)
        last = None
        for _ in range(12):
            last = ask(st, "/admin/login", method="POST")
            if last[1] == 200:
                break
        self.assertEqual(last[1], 200)
        self.assertEqual(json.loads(last[3])["redirect"], "/admin/dashboard")

    def test_quarantined_unknown_paths_look_like_the_company_site(self):
        st = state()
        self.assertEqual(ask(st, "/", quarantined=True)[0], "world_home")
        self.assertEqual(ask(st, "/api/v1/rates", quarantined=True)[0], "api_generic")
        self.assertEqual(ask(st, "/static/app.js", quarantined=True)[0], "static_stub")
        self.assertEqual(ask(st, "/pricing", quarantined=True)[0], "world_page")
        self.assertIn("shop.example.org", ask(st, "/.env", quarantined=True)[3])        # links stay on the customer's own host

    def test_quarantine_decision(self):
        state()
        self.assertGreater(quarantine_seconds("env_file", "probe", 1, False), 0)
        self.assertEqual(quarantine_seconds("robots_txt", "probe", 1, False), 0)
        self.assertEqual(quarantine_seconds("login", "probe", 1, False), 0)
        self.assertGreater(quarantine_seconds("login", "probe", 2, False), 0)
        self.assertGreater(quarantine_seconds("robots_txt", "scanner", 1, False), 0)
        self.assertGreater(quarantine_seconds("world_page", "probe", 1, True), 0)

    def test_host_header_is_validated(self):
        self.assertEqual(clean_host("Shop.Example.org:8443"), "shop.example.org:8443")
        for bad in ("a b", "evil.com/../x", "<script>", "", "x" * 400, "a\r\nb"):
            self.assertEqual(clean_host(bad), "")


if __name__ == "__main__":
    unittest.main()
