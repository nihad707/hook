"""All configuration comes from environment variables (see .env.example)."""
from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
log = logging.getLogger("hook.config")


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _bool(name: str, default: bool) -> bool:
    v = os.getenv(name)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


class Settings:
    def __init__(self) -> None:
        self.ENV = os.getenv("HOOK_ENV", "development").strip().lower()
        self.is_production = self.ENV == "production"

        db = os.getenv("DATABASE_URL", "").strip() or f"sqlite:///{BASE_DIR / 'hook.db'}"
        if db.startswith("postgres://"):
            db = "postgresql+psycopg2://" + db[len("postgres://"):]
        elif db.startswith("postgresql://"):
            db = "postgresql+psycopg2://" + db[len("postgresql://"):]
        self.DATABASE_URL = db
        self.IS_SQLITE = db.startswith("sqlite")
        self.REDIS_URL = os.getenv("REDIS_URL", "").strip()

        key = os.getenv("HOOK_SECRET_KEY", "").strip()
        if not key:
            if self.is_production:
                raise RuntimeError("HOOK_SECRET_KEY is required in production "
                                   "(python -c \"import secrets; print(secrets.token_hex(32))\")")
            key = secrets.token_hex(32)
            log.warning("HOOK_SECRET_KEY not set: using an ephemeral key (tokens die on restart)")
        elif self.is_production and len(key) < 32:
            raise RuntimeError("HOOK_SECRET_KEY must be at least 32 characters")
        self.SECRET_KEY = key
        # key rotation: tokens signed with any of these still verify (comma separated, newest first). Remove after TOKEN_TTL.
        self.SECRET_KEYS_PREVIOUS = [k.strip() for k in os.getenv("HOOK_SECRET_KEY_PREVIOUS", "").split(",") if len(k.strip()) >= 16]

        self.DOCS_ENABLED = _bool("HOOK_DOCS", not self.is_production)
        self.REGISTRATION_OPEN = _bool("HOOK_REGISTRATION_OPEN", True)
        self.MAX_BODY_BYTES = _int("HOOK_MAX_BODY_BYTES", 65536)

        # How many reverse proxies sit in front of the app (Railway/Render/nginx = 1). 0 = trust only the socket peer.
        self.TRUSTED_PROXY_HOPS = _int("HOOK_TRUSTED_PROXY_HOPS", 1 if self.is_production else 0)

        # tarpit
        self.TARPIT_MAX_MS = _int("HOOK_TARPIT_MAX_MS", 3000)
        self.QUARANTINE_SECONDS = _int("HOOK_QUARANTINE_SECONDS", 6 * 3600)   # 0 = never ask SDKs to quarantine an address
        self.FLOOD_WINDOW_S = _int("HOOK_FLOOD_WINDOW_S", 10)
        self.FLOOD_STEP = max(1, _int("HOOK_FLOOD_STEP", 8))
        self.FLOOD_MAX_LEVEL = _int("HOOK_FLOOD_MAX_LEVEL", 12)
        self.STATE_TTL_S = _int("HOOK_STATE_TTL_S", 86400)
        self.MEMORY_STATE_MAX = _int("HOOK_MEMORY_STATE_MAX", 50000)

        # control center
        self.TOKEN_TTL = _int("HOOK_TOKEN_TTL", 12 * 3600)
        self.LOGIN_LOCK_SECONDS = _int("HOOK_LOGIN_LOCK_SECONDS", 900)
        self.LOGIN_MAX_FAILURES = _int("HOOK_LOGIN_MAX_FAILURES", 5)
        self.REGISTER_MAX_PER_HOUR = _int("HOOK_REGISTER_MAX_PER_HOUR", 10)
        self.MAX_PROJECTS_PER_USER = _int("HOOK_MAX_PROJECTS_PER_USER", 20)

        # trap endpoint protection
        self.TRAP_RATE_PER_MIN = _int("HOOK_TRAP_RATE_PER_MIN", 6000)     # per project
        self.BADKEY_PER_MIN = _int("HOOK_BADKEY_PER_MIN", 30)             # invalid keys per client IP
        self.KEY_CACHE_TTL = _int("HOOK_KEY_CACHE_TTL", 60)

        # alerts (webhooks)
        self.ALERT_TIMEOUT = _int("HOOK_ALERT_TIMEOUT", 4)
        self.ALERT_MAX_PER_HOUR = _int("HOOK_ALERT_MAX_PER_HOUR", 60)       # per project
        self.ALERT_DEDUPE_S = _int("HOOK_ALERT_DEDUPE_S", 900)               # same attacker, same reason
        self.ALERT_ALLOW_PRIVATE = _bool("HOOK_ALERT_ALLOW_PRIVATE", False)  # only for local testing (SSRF guard off)
        self.ALERT_ALLOW_HTTP = _bool("HOOK_ALERT_ALLOW_HTTP", False)

        # data retention
        self.SESSION_RETENTION_DAYS = _int("HOOK_SESSION_RETENTION_DAYS", 30)
        self.LOG_MAX_LINES = _int("HOOK_LOG_MAX_LINES", 60)
        self.LOG_MAX_CHARS = _int("HOOK_LOG_MAX_CHARS", 12000)

        # identity / legal pages (placeholders until you set them: nothing is invented)
        self.COMPANY_NAME = os.getenv("HOOK_COMPANY_NAME", "").strip()
        self.CONTACT_EMAIL = os.getenv("HOOK_CONTACT_EMAIL", "").strip()
        self.PUBLIC_URL = os.getenv("HOOK_PUBLIC_URL", "").strip().rstrip("/")
        self.SUBPROCESSORS = os.getenv("HOOK_SUBPROCESSORS", "Railway (hosting)").strip()

        # e-mail (optional). Without SMTP_HOST, messages are written to the log instead of being sent.
        self.SMTP_HOST = os.getenv("HOOK_SMTP_HOST", "").strip()
        self.SMTP_PORT = _int("HOOK_SMTP_PORT", 587)
        self.SMTP_USER = os.getenv("HOOK_SMTP_USER", "").strip()
        self.SMTP_PASSWORD = os.getenv("HOOK_SMTP_PASSWORD", "")
        self.SMTP_FROM = os.getenv("HOOK_SMTP_FROM", "").strip() or self.CONTACT_EMAIL
        # HTTP mail API (works where the host blocks SMTP, e.g. Railway Hobby): "brevo" or "resend" + an API key
        self.MAIL_API = os.getenv("HOOK_MAIL_API", "").strip().lower()
        self.MAIL_API_KEY = os.getenv("HOOK_MAIL_API_KEY", "").strip()
        self.SMTP_SSL = _bool("HOOK_SMTP_SSL", self.SMTP_PORT == 465)
        # only effective when SMTP is configured (otherwise nobody could ever verify)
        self.REQUIRE_EMAIL_VERIFICATION = _bool("HOOK_REQUIRE_EMAIL_VERIFICATION", False)
        self.RESET_TTL = _int("HOOK_RESET_TTL", 3600)
        self.VERIFY_TTL = _int("HOOK_VERIFY_TTL", 3 * 86400)

        # bot protection for registration (Cloudflare Turnstile; both unset = off)
        self.TURNSTILE_SECRET = os.getenv("HOOK_TURNSTILE_SECRET", "").strip()
        self.TURNSTILE_SITEKEY = os.getenv("HOOK_TURNSTILE_SITEKEY", "").strip()

        # operations
        self.METRICS_TOKEN = os.getenv("HOOK_METRICS_TOKEN", "").strip()          # /metrics is 404 without it
        self.SENTRY_DSN = os.getenv("SENTRY_DSN", "").strip()
        # IP intelligence: "ipwho" (ipwho.is over https, no key), "mmdb" (local MaxMind files) or "off"
        self.GEOIP = os.getenv("HOOK_GEOIP", "ipwho").strip().lower()
        self.GEOIP_DB = os.getenv("HOOK_GEOIP_DB", "").strip()
        self.GEOIP_ASN_DB = os.getenv("HOOK_GEOIP_ASN_DB", "").strip()
        self.BLOCKLIST_MAX = _int("HOOK_BLOCKLIST_MAX", 5000)


settings = Settings()
