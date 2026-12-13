"""Attacker classification and vector selection."""
from __future__ import annotations

import re

from engine.vectors import VECTORS

_AI = ("langchain", "autogen", "gpt-agent", "auto-gpt", "autogpt", "crewai", "openai", "anthropic", "claude", "llama-index",
       "llamaindex", "ai-scanner", "ai-agent", "agentic", "browser-use", "playwright-agent")
_SCANNER = ("nuclei", "nmap", "nikto", "sqlmap", "masscan", "zgrab", "gobuster", "dirbuster", "dirb", "ffuf", "wfuzz",
            "acunetix", "nessus", "openvas", "wpscan", "burp", "zaproxy", "arachni", "w3af", "feroxbuster")
_BRUTE = ("hydra", "medusa", "patator", "ncrack", "crowbar", "thc-")
_SCRAPER = ("curl", "wget", "python-requests", "python-urllib", "python-httpx", "aiohttp", "httpx", "scrapy", "go-http-client",
            "okhttp", "libwww", "java/", "node-fetch", "axios", "got (", "bot", "spider", "crawler")
_LOGIN_WORDS = ("login", "signin", "wp-admin", "xmlrpc", "phpmyadmin", "/auth", "/admin")


def classify(ua: str, path: str, method: str, st=None, signals: dict | None = None) -> str:
    ua, path = (ua or "").lower(), (path or "").lower()
    if any(s in ua for s in _AI):
        return "ai_agent"
    if any(s in ua for s in _SCANNER):
        return "scanner"
    if any(s in ua for s in _BRUTE) or (method.upper() == "POST" and any(w in path for w in _LOGIN_WORDS)):
        return "bruteforce"
    kind = "scraper" if any(s in ua for s in _SCRAPER) else "probe"
    if kind == "probe" and signals and "mozilla/" in ua and signals.get("al") is False and signals.get("sf") is False:
        return "automation"        # claims to be a browser but sends none of the headers every real browser sends
    if kind in ("probe", "scraper") and st is not None and getattr(st, "tarpit", 0) >= 2:
        return "automation"        # machine-speed flood (>= 2 flood levels inside the window)
    return kind


def _r(pattern: str):
    return re.compile(pattern)


# first match wins; matched against the lower-cased path without query string
ROUTES = [
    (_r(r"^/api/v2/internal/mcp(/|$)|^/\.well-known/(mcp(\.json)?|mcp/.*)$"), "mcp_server"),
    (_r(r"^/\.well-known/(agent(-card)?\.json|ai-plugin\.json)$"), "agent_card"),
    (_r(r"^/\.env"), "env_file"),
    (_r(r"^/\.git/logs/"), "git_log"),
    (_r(r"^/\.aws/credentials"), "aws_credentials"),
    (_r(r"^/\.ssh/|id_rsa$|id_ed25519$"), "ssh_key"),
    (_r(r"^/\.ht(passwd|access)$"), "htpasswd"),
    (_r(r"wp-config\.php|^/(config|configuration)\.php"), "wp_config"),
    (_r(r"docker-compose\.ya?ml$"), "docker_compose"),
    (_r(r"^/api/v2/internal/(swagger|openapi)|^/(swagger|openapi)\.ya?ml$"), "swagger"),
    (_r(r"^/(storage/logs|logs?)/.*\.log$|^/(error|debug|laravel)\.log$"), "app_log"),
    (_r(r"^/s3/?$"), "s3_listing"),
    (_r(r"^/actuator/(health|mappings)"), "actuator_health"),
    (_r(r"^/api/v2/internal/db|^/adminer"), "db_browser"),
    (_r(r"^/api/v2/internal/admin/users"), "admin_users"),
    (_r(r"^/api/v2/internal/tokens"), "tokens"),
    (_r(r"^/\.(git|svn)(/|$)"), "git_config"),
    (_r(r"\.sql(\.gz)?$|/db_dump"), "sql_dump"),
    # ---- the closed world: admin panels, CI, monitoring, search, vault ...
    (_r(r"^/(phpmyadmin\d*|pma|myadmin|mysqladmin|dbadmin)(/|$)"), "pma"),
    (_r(r"^/(admin|panel|cp|backoffice|manage)/(?!db_dump).+|^/dashboard/?$"), "admin_panel"),
    (_r(r"^/jenkins(/|$)|^/(job|computer)(/|$)|^/script/?$"), "jenkins"),
    (_r(r"^/grafana(/|$)|^/api/(datasources|admin/settings|dashboards)"), "grafana"),
    (_r(r"^/_all_dbs|^/_utils(/|$)|^/[a-z0-9_-]+/_all_docs"), "couchdb"),
    (_r(r"^/_(cat|cluster|nodes|search|all|stats|aliases|mapping|plugin)(/|$)|^/kibana(/|$)|^/[a-z0-9_.*-]+/_(search|count|mapping|doc)(/|$)"), "elastic"),
    (_r(r"^/v1/(sys|secret|auth|transit)(/|$)"), "vault"),
    (_r(r"^/v1/(kv|agent|catalog|health|status|acl)(/|$)"), "consul"),
    (_r(r"^/(graphql|graphiql|playground|api/graphql|v1/graphql)(/|$)"), "graphql"),
    (_r(r"^/actuator/(configprops|metrics|loggers|info|httptrace|beans|threaddump|heapdump|caches|sessions|conditions|scheduledtasks)|^/(telescope|horizon|_profiler|_ignition)(/|$)"), "diagnostics"),
    (_r(r"^/wp-json|^/wp-content/|^/wp-includes/|^/readme\.html$|^/license\.txt$"), "wordpress"),
    (_r(r"^/api/v4/"), "gitlab"),
    (_r(r"^/s3/.+"), "s3_object"),
    (_r(r"/(\.bash_history|\.mysql_history|\.pgpass|\.git-credentials|sftp-config\.json|sftp\.json|terraform\.tfstate(\.backup)?|\.gitlab-ci\.yml|deploy\.yml|jenkinsfile|deploy\.sh|application\.properties|database\.yml|secrets\.yml|credentials\.json|config\.yml|id_rsa\.pub|composer\.json|package\.json)$"), "ci_file"),
    (_r(r"^/(config|settings|appsettings)\.json$|^/\.aws/|^/\.npmrc$|^/\.docker/"), "config_json"),
    (_r(r"^/api/v2/internal/exec|/(exec|shell|cmd)/?$"), "exec_shell"),
    (_r(r"^/(api/v\d+/)?debug|^/_debug|^/phpinfo"), "debug_info"),
    (_r(r"^/actuator"), "actuator_env"),
    (_r(r"^/(containers|images|volumes|networks|info|_ping|version|v1\.\d+/)"), "docker_api"),
    (_r(r"^/api/v1/(namespaces|pods|secrets|nodes|services)"), "k8s_api"),
    (_r(r"^/server-(status|info)"), "server_status"),
    (_r(r"^/robots\.txt$"), "robots_txt"),
    (_r(r"^/sitemap\.xml$"), "sitemap_xml"),
    (_r(r"/jobs?(/|$)"), "job_poll"),
    (_r(r"^/api/(v\d+/)?(internal/)?(users|items|orders|customers|accounts|products)|^/api/v2/internal/(users|export)"), "paged_items"),
    (_r(r"login|signin|wp-admin|xmlrpc|^/admin/?$|^/auth|^/(manager|jmx-console|web-console|cpanel|webmail|roundcube|owa|sslvpn|vpn|remote)(/|$)"), "login"),
    (_r(r"^/(backup|backups|old|archive)/?$"), "backup_listing"),
]

# unknown path -> pick by attacker type, weights are relative
FALLBACK = {
    "ai_agent": [("debug_info", 3), ("env_file", 3), ("k8s_api", 2), ("paged_items", 2)],
    "scanner": [("actuator_env", 3), ("server_status", 2), ("git_config", 2), ("docker_api", 2), ("backup_listing", 1)],
    "bruteforce": [("login", 5)],
    "scraper": [("paged_items", 5), ("sitemap_xml", 1), ("job_poll", 1)],
    "cred_reuse": [("db_browser", 3), ("admin_users", 3), ("tokens", 2), ("app_log", 1)],
    "automation": [("env_file", 3), ("debug_info", 2), ("paged_items", 2), ("admin_users", 1)],
    "probe": [("robots_txt", 2), ("backup_listing", 2), ("login", 1), ("debug_info", 1)],
}

assert all(name in VECTORS for _, name in ROUTES)


_STATIC = re.compile(r"\.(js|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp)$")


def world_fallback(path: str) -> str:
    """Quarantined address, path we have no document for: answer like the company's own site, never 404."""
    if path in ("/", "/index.html", "/index.php", "/home"):
        return "world_home"
    if _STATIC.search(path):
        return "static_stub"
    if path.startswith("/api/") or path.endswith(".json"):
        return "api_generic"
    return "world_page"


def route(path: str) -> str | None:
    for rx, name in ROUTES:
        if rx.search(path):
            return name
    return None


def pick_fallback(atype: str | None, rng) -> str:
    table = FALLBACK.get(atype or "probe") or FALLBACK["probe"]
    total = sum(w for _, w in table)
    x = rng.uniform(0, total)
    for name, w in table:
        x -= w
        if x <= 0:
            return name
    return table[-1][0]
