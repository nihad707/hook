"""Test bootstrap: isolated SQLite database, no Redis, fixed secret. Runs before any test module imports the app."""
import os
import tempfile

_DB = os.path.join(tempfile.mkdtemp(prefix="hooktest_"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_DB}"
os.environ.setdefault("HOOK_SECRET_KEY", "test-secret-key-0123456789abcdef")
os.environ["HOOK_ENV"] = "development"
os.environ["HOOK_REGISTER_MAX_PER_HOUR"] = "1000"      # all test clients share one address
os.environ.pop("REDIS_URL", None)
