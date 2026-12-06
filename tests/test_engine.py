"""Engine tests - stdlib only (no FastAPI / Redis / DB needed).

Run:  python -m unittest discover -t . -s tests -v
"""
import os
import sys
import unittest

os.environ.setdefault("HOOK_SECRET_KEY", "test-secret-key-0123456789abcdef")
os.environ.pop("REDIS_URL", None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import classify, compute_delay, deceive, state_store  # noqa: E402
from engine.deception import FORBIDDEN_STATUSES  # noqa: E402
from engine.routing import FALLBACK, ROUTES, VECTORS  # noqa: E402
from engine.state import AttackState, MemoryStateStore, make_seed  # noqa: E402

SAMPLE_PATHS = ["/.env", "/.git/config", "/backup.sql", "/config.json", "/api/v2/internal/exec", "/debug", "/actuator/env",
                "/containers/json", "/images/json", "/info", "/_ping", "/api/v1/namespaces/production/secrets", "/api/v1/pods",
                "/version", "/robots.txt", "/sitemap.xml", "/server-status", "/api/v1/jobs/abc", "/api/users", "/wp-login.php",
                "/totally/unknown/path", "/"]


def fresh_state(ip="203.0.113.7", pid=1):
    return AttackState(pid, ip, make_seed(pid, ip), stage=1)


class EngineTests(unittest.TestCase):
    def test_every_vector_is_reachable_and_answers(self):
        names = {n for _, n in ROUTES} | {n for table in FALLBACK.values() for n, _ in table}
        self.assertTrue(names <= set(VECTORS))
        for path in SAMPLE_PATHS:
            for method in ("GET", "POST"):
                st = fresh_state()
                name, code, ctype, body = deceive(st, path, "cmd=id&page=3", method)
                self.assertIn(name, VECTORS)
                self.assertTrue(body, f"empty body for {path}")
                self.assertIsInstance(ctype, str)

    def test_deterministic_within_a_session(self):
        a = deceive(fresh_state(), "/.env", "", "GET")
        b = deceive(fresh_state(), "/.env", "", "GET")
        self.assertEqual(a, b)                                   # same attacker + path + stage -> same fake world
        other = deceive(fresh_state(ip="198.51.100.9"), "/.env", "", "GET")
        self.assertNotEqual(a[3], other[3])                      # another attacker gets another company

    def test_never_403_or_429_even_under_flood(self):
        store = MemoryStateStore()
        seen_levels, seen_codes = set(), set()
        for i in range(600):                                     # ~instant burst = flood
            st = store.touch(7, "198.51.100.200")
            kind = classify("python-requests/2.31", SAMPLE_PATHS[i % len(SAMPLE_PATHS)].lower(), "GET", st)
            st.atype = st.atype if st.atype and st.atype != "probe" else kind
            _, code, _, body = deceive(st, SAMPLE_PATHS[i % len(SAMPLE_PATHS)], "page=%d" % i, "GET")
            seen_levels.add(st.tarpit)
            seen_codes.add(code)
            self.assertNotIn(code, FORBIDDEN_STATUSES)
            self.assertTrue(body)
        self.assertGreater(max(seen_levels), 3, "flood must raise the tarpit level")
        self.assertTrue(seen_codes <= {200, 401})

    def test_tarpit_delay_grows_and_is_capped(self):
        from core.config import settings
        low = sum(compute_delay(0) for _ in range(50)) / 50
        mid = sum(compute_delay(4) for _ in range(50)) / 50
        high = max(compute_delay(12) for _ in range(50))
        self.assertLess(low, 200)
        self.assertGreater(mid, low + 500)
        self.assertLessEqual(high, settings.TARPIT_MAX_MS)

    def test_flood_decays_when_traffic_slows(self):
        store = MemoryStateStore()
        for _ in range(40):
            st = store.touch(1, "192.0.2.1")
        self.assertGreater(st.tarpit, 0)
        # simulate the window passing: wipe recorded hits, then a single request
        store._hits[(1, "192.0.2.1")].clear()
        st = store.touch(1, "192.0.2.1")
        self.assertLess(st.tarpit, 12)

    def test_login_lure_fails_then_wins_and_counters_persist(self):
        store = MemoryStateStore()
        codes = []
        for _ in range(40):
            st = store.touch(3, "203.0.113.50")
            st.atype = classify("hydra/9.5", "/login", "POST", st)
            _, code, _, _ = deceive(st, "/login", "", "POST")
            store.save(st)                                       # counters travel through save() like through Redis
            codes.append(code)
        self.assertIn(401, codes)
        self.assertIn(200, codes)
        self.assertGreater(codes.index(200), 4)                  # "wins" only after several failures

    def test_classification(self):
        st = fresh_state()
        self.assertEqual(classify("langchain/0.2", "/", "GET", st), "ai_agent")
        self.assertEqual(classify("nuclei/3.1", "/", "GET", st), "scanner")
        self.assertEqual(classify("hydra", "/", "GET", st), "bruteforce")
        self.assertEqual(classify("curl/8", "/", "GET", st), "scraper")
        self.assertEqual(classify("mozilla", "/wp-login.php", "POST", st), "bruteforce")
        self.assertEqual(classify("mozilla", "/", "GET", st), "probe")

    def test_state_facade_falls_back_to_memory_without_redis(self):
        st = state_store.touch(99, "10.9.9.9")
        self.assertEqual(st.stage, 1)
        self.assertTrue(st.is_new)
        st2 = state_store.touch(99, "10.9.9.9")
        self.assertEqual(st2.stage, 2)
        self.assertFalse(st2.is_new)
        self.assertEqual(st.seed, st2.seed)


if __name__ == "__main__":
    unittest.main()


class ConsistencyTests(unittest.TestCase):
    """A real server returns the same document on every fetch. Different values between fetches reveal the trap."""

    def _fetch(self, path, stage, tarpit=0, query=""):
        st = AttackState(1, "203.0.113.7", make_seed(1, "203.0.113.7"), stage=stage, tarpit=tarpit)
        return deceive(st, path, query, "GET")[3]

    def test_documents_are_identical_between_fetches(self):
        for path in ("/.env", "/config.json", "/backup.sql", "/containers/json", "/api/v1/namespaces/production/secrets"):
            a, b = self._fetch(path, 1), self._fetch(path, 57)
            self.assertEqual(a, b, f"{path} differs between fetches")

    def test_deeper_flood_only_appends(self):
        base = self._fetch("/.env", 1, tarpit=0)
        deep = self._fetch("/.env", 9, tarpit=4)
        self.assertTrue(deep.startswith(base.rstrip("\n")), "tarpit must extend the file, not rewrite it")
        self.assertEqual(self._fetch("/.env", 20, tarpit=4), deep)

    def test_pages_are_stable_and_unknown_paths_keep_their_type(self):
        self.assertEqual(self._fetch("/api/v2/internal/users", 1, query="page=3"), self._fetch("/api/v2/internal/users", 8, query="page=3"))
        st1 = AttackState(1, "203.0.113.8", make_seed(1, "203.0.113.8"), stage=1, atype="scanner")
        st2 = AttackState(1, "203.0.113.8", make_seed(1, "203.0.113.8"), stage=30, atype="scanner")
        self.assertEqual(deceive(st1, "/some/unknown", "", "GET")[0], deceive(st2, "/some/unknown", "", "GET")[0])


class FakeWorldTests(unittest.TestCase):
    """Broad deception: every document is stable, shares the persona/users, and routes correctly."""

    def _st(self, ip="198.51.100.7"):
        from engine.state import make_seed, AttackState
        return AttackState(1, ip, make_seed(1, ip), 1, 0, None, 0, True)

    def test_new_documents_stable_and_routed(self):
        st = self._st()
        for path in ("/wp-config.php", "/.aws/credentials", "/.ssh/id_rsa", "/docker-compose.yml", "/api/v2/internal/swagger.json",
                     "/storage/logs/laravel.log", "/s3/", "/.htpasswd", "/.git/logs/HEAD", "/actuator/health", "/actuator/mappings",
                     "/api/v2/internal/db", "/adminer.php", "/api/v2/internal/admin/users", "/api/v2/internal/tokens"):
            a = deceive(st, path, "", "GET")
            b = deceive(st, path, "", "GET")
            self.assertEqual(a[1], 200, path)
            self.assertEqual(a[3], b[3], path)
            self.assertNotEqual(a[0], "paged_items", path)

    def test_users_consistent_across_documents(self):
        import json
        from engine.persona import build_persona
        st = self._st()
        dump = deceive(st, "/backup.sql", "", "GET")[3]
        api = deceive(st, "/api/v2/internal/admin/users", "", "GET")[3]
        first = api["users"][1]
        self.assertIn(f"{first['email']}\t{first['password_hash']}", dump)
        tok = deceive(st, "/api/v2/internal/tokens", "", "GET")[3]
        self.assertEqual(tok["tokens"][0]["token"], build_persona(st.seed).api_token)
        self.assertIn(build_persona(st.seed).api_token, deceive(st, "/.env", "", "GET")[3])

    def test_credential_reuse_detection(self):
        import hashlib
        from engine.credentials import find_reuse
        from engine.persona import build_persona
        st = self._st()
        p = build_persona(st.seed)
        self.assertIsNone(find_reuse(st.seed, "/api/v2/internal/db", "table=users", []))
        self.assertEqual(find_reuse(st.seed, "/x", f"token={p.api_token}", []), "internal_api_token")
        h = hashlib.sha256(("Bearer " + p.jwt_secret).encode()).hexdigest()
        self.assertEqual(find_reuse(st.seed, "/x", "", [h]), "jwt_secret")
        other = self._st("203.0.113.9")
        self.assertIsNone(find_reuse(other.seed, "/x", f"token={p.api_token}", []))
