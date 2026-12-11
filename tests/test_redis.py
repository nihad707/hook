"""Redis path (Lua state, shared limiter). Runs only when HOOK_TEST_REDIS_URL is set, e.g.
   redis-server --port 6390 & HOOK_TEST_REDIS_URL=redis://127.0.0.1:6390/0 python -m pytest tests/test_redis.py"""
import os
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import redis_client  # noqa: E402
from core.config import settings  # noqa: E402

URL = os.getenv("HOOK_TEST_REDIS_URL", "")


@unittest.skipUnless(URL, "HOOK_TEST_REDIS_URL not set")
class RedisTests(unittest.TestCase):
    def setUp(self):
        self._old = (settings.REDIS_URL, redis_client._client, redis_client._down_until)
        settings.REDIS_URL, redis_client._client, redis_client._down_until = URL, None, 0.0
        redis_client.get().flushdb()

    def tearDown(self):
        settings.REDIS_URL, redis_client._client, redis_client._down_until = self._old

    def test_mode_and_atomic_stage_counter_under_concurrency(self):
        from engine.state import state_store
        self.assertEqual(redis_client.mode(), "redis")
        with ThreadPoolExecutor(16) as ex:
            stages = list(ex.map(lambda _: state_store.touch(1, "203.0.113.9").stage, range(100)))
        self.assertEqual(sorted(stages), list(range(1, 101)))            # no lost or duplicated step across workers

    def test_shared_limiter_and_alert_dedupe(self):
        from core.ratelimit import Limiter
        lim = Limiter("t", 3, 60)
        self.assertEqual([lim.incr("k") for _ in range(4)], [1, 2, 3, 4])
        self.assertTrue(lim.blocked("k"))
        lim.reset("k")
        self.assertFalse(lim.blocked("k"))

    def test_flood_raises_tarpit_level_and_atype_survives(self):
        from engine.state import state_store
        st = None
        for _ in range(settings.FLOOD_STEP * 2):
            st = state_store.touch(2, "203.0.113.10")
        self.assertGreaterEqual(st.tarpit, 2)
        st.atype = "scanner"
        state_store.save(st)
        self.assertEqual(state_store.touch(2, "203.0.113.10").atype, "scanner")

    def test_dead_redis_falls_back_to_memory(self):
        from engine.state import state_store
        settings.REDIS_URL, redis_client._client = "redis://127.0.0.1:1/0", None
        self.assertEqual(redis_client.mode(), "memory")
        self.assertEqual(state_store.touch(3, "203.0.113.11").stage, 1)
