"""What counts as suspicious. Kept deliberately narrow: ordinary application URLs and ordinary clients
(browsers, curl, health checks, server-to-server calls) are NEVER diverted.

Keep in sync with the Node SDK (sdk/node/rules.js) and with the links the cloud hands out
(engine/vectors.py HINTS) - tests/test_sdk_coverage.py enforces this.
"""
from __future__ import annotations

import re
from typing import Iterable, List, Tuple

EXACT_PATHS = frozenset({
    "/.env", "/backup.sql", "/admin/db_dump.sql", "/api/v1/debug", "/containers/json", "/images/json",
    "/server-status", "/server-info", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin", "/phpinfo.php", "/_debug",
    "/.npmrc", "/actuator", "/wp-admin", "/backup", "/wp-config.php", "/.htpasswd", "/.htaccess", "/docker-compose.yml",
    "/adminer.php", "/storage/logs/laravel.log", "/.bash_history", "/.mysql_history", "/.pgpass", "/.git-credentials",
    "/sftp-config.json", "/terraform.tfstate", "/terraform.tfstate.backup", "/.gitlab-ci.yml", "/deploy.sh", "/jenkinsfile",
    "/application.properties", "/secrets.yml", "/credentials.json", "/id_rsa", "/id_rsa.pub", "/pma", "/jenkins", "/grafana",
    "/_cat", "/_cluster", "/_nodes", "/_all_dbs", "/_search", "/manager/html", "/jmx-console", "/telescope", "/_ignition",
})

PREFIXES = (
    "/.env", "/.git/", "/.svn/", "/.aws/", "/.docker/", "/actuator/", "/api/v2/internal/", "/api/v1/namespaces/",
    "/wp-admin/", "/phpmyadmin/", "/backup/", "/.ssh/", "/s3/", "/storage/logs/", "/pma/", "/jenkins/", "/grafana/", "/_cat/",
    "/_cluster/", "/_nodes/", "/_utils/", "/v1/agent/", "/v1/catalog/", "/v1/sys/", "/telescope/", "/_ignition/", "/_profiler/",
    "/.vscode/", "/.github/", "/cgi-bin/", "/manager/", "/jmx-console/", "/.terraform/",
)

SUFFIXES = (".sql", ".sql.gz")

# Tools that are never a legitimate visitor of a production site. Generic clients (curl, python-requests, ...) are
# NOT listed on purpose: they are used by your own monitoring and integrations. Add them via extra_signatures if wanted.
SIGNATURES = (
    "nuclei", "sqlmap", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster", "feroxbuster", "ffuf", "wfuzz",
    "wpscan", "acunetix", "nessus", "openvas", "hydra", "medusa", "langchain", "autogen", "gpt-agent", "auto-gpt",
    "autogpt", "crewai", "ai-scanner", "ai-agent",
)

_SLASHES = re.compile(r"/{2,}")


def normalize_path(path: str) -> str:
    """Lower-case, collapse '//' and resolve '.'/'..' segments so '//.env', '/./.env' and '/a/../.env' all match."""
    p = _SLASHES.sub("/", (path or "/").split("?")[0].lower())
    out: List[str] = []
    for seg in p.split("/"):
        if seg == "..":
            if out:
                out.pop()
        elif seg and seg != ".":
            out.append(seg)
    res = "/" + "/".join(out)
    return res + "/" if p.endswith("/") and res != "/" else res


def compile_extra_paths(extra: Iterable[str]) -> Tuple[frozenset, Tuple[str, ...]]:
    """'/private' -> exact; '/internal/*' or '/internal/' -> prefix."""
    exact, prefixes = set(), []
    for item in extra or ():
        s = str(item).strip().lower()
        if not s.startswith("/"):
            continue
        if s.endswith("*"):
            prefixes.append(s[:-1])
        elif s.endswith("/"):
            prefixes.append(s)
        else:
            exact.add(s)
    return frozenset(exact), tuple(prefixes)


def is_trap_path(path: str, extra_exact: frozenset = frozenset(), extra_prefixes: Tuple[str, ...] = ()) -> bool:
    p = normalize_path(path)
    bare = p.rstrip("/") or "/"
    if bare in EXACT_PATHS or p in EXACT_PATHS or bare in extra_exact or p in extra_exact:
        return True
    if p.startswith(PREFIXES):
        return True
    if extra_prefixes and p.startswith(extra_prefixes):
        return True
    return bare.endswith(SUFFIXES)


def matches_extra(path: str, exact: frozenset, prefixes: Tuple[str, ...]) -> bool:
    """Only the customer's own list (used by ignore_paths: paths of your real app that must never be treated as a trap)."""
    p = normalize_path(path)
    bare = p.rstrip("/") or "/"
    return bare in exact or p in exact or (bool(prefixes) and p.startswith(prefixes))


def has_signature(user_agent: str, extra: Tuple[str, ...] = ()) -> bool:
    ua = (user_agent or "").lower()
    return any(s in ua for s in SIGNATURES) or any(s in ua for s in extra)


# ---------------------------------------------------------------------------------------------------------------------
# Privacy: the query string is the only free-form text that leaves your server. Values of secret-looking keys are masked
# before sending; a sha256 of each masked value goes along so the cloud can still recognise a planted (fake) secret that
# an attacker replays, without ever seeing the value.
import hashlib as _hashlib
from urllib.parse import unquote_plus as _unquote_plus

_SENSITIVE = re.compile(r"(token|secret|passw|pwd|key|auth|sig|session|cookie|credential|jwt|bearer|code)", re.I)


def redact_query(qs: str, send: bool = True, max_hashes: int = 4) -> Tuple[str, List[str]]:
    """-> (query string to send, sha256 hashes of masked values). Non-sensitive pairs are kept byte-for-byte (same as the Node SDK)."""
    if not send or not qs:
        return "", []
    out, hashes = [], []
    for part in str(qs).split("&")[:50]:
        if not part:
            continue
        k, sep, v = part.partition("=")
        if _SENSITIVE.search(_unquote_plus(k)):
            dv = _unquote_plus(v)
            if dv:
                if len(hashes) < max_hashes:
                    hashes.append(_hashlib.sha256(dv.encode("utf-8", "ignore")).hexdigest())
                v = "[redacted]"
        out.append(f"{k}={v}" if sep else k)
    return "&".join(out)[:2048], hashes


def header_signals(headers) -> dict:
    """Presence flags of a few headers every real browser sends. Names only, never values."""
    names = {k.lower() if isinstance(k, str) else k.decode("latin-1").lower() for k, _ in headers}
    return {"al": "accept-language" in names, "sf": "sec-fetch-site" in names, "ac": "accept" in names, "n": min(len(names), 99)}
