"""Deception vectors. Each takes a Ctx and returns (status, content_type, body).

Every link a vector hands to the attacker is one of the LINK_* constants below. The SDKs treat exactly these
paths (and prefixes) as trap paths, so the loop works while ordinary application URLs are never touched.
tests/test_sdk_coverage.py keeps the SDK lists and HINTS in sync.
"""
from __future__ import annotations

import base64
import random
import string
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs

from engine.persona import Persona, build_persona

LINK_ENV = "/.env"
LINK_GIT = "/.git/config"
LINK_SQL = "/backup.sql"
LINK_ADMIN_SQL = "/admin/db_dump.sql"
LINK_DEBUG = "/api/v1/debug"
LINK_EXEC = "/api/v2/internal/exec"
LINK_ACTUATOR = "/actuator/env"
LINK_DOCKER = "/containers/json"
LINK_IMAGES = "/images/json"
LINK_K8S = "/api/v1/namespaces/production/secrets"
LINK_STATUS = "/server-status"
LINK_USERS = "/api/v2/internal/users"
LINK_JOBS = "/api/v2/internal/jobs/"
LINK_LOGIN = "/wp-login.php"
LINK_WPCONFIG = "/wp-config.php"
LINK_AWS = "/.aws/credentials"
LINK_SSH = "/.ssh/id_rsa"
LINK_COMPOSE = "/docker-compose.yml"
LINK_SWAGGER = "/api/v2/internal/swagger.json"   # not /swagger.json: customer apps legitimately serve that
LINK_LOG = "/storage/logs/laravel.log"
LINK_S3 = "/s3/"
LINK_HTPASSWD = "/.htpasswd"
LINK_GITLOG = "/.git/logs/HEAD"
LINK_DB = "/api/v2/internal/db"
LINK_ADMIN_USERS = "/api/v2/internal/admin/users"
LINK_TOKENS = "/api/v2/internal/tokens"
LINK_ADMINER = "/adminer.php"
LINK_HEALTH = "/actuator/health"
LINK_MAPPINGS = "/actuator/mappings"
LINK_PMA = "/phpmyadmin/"
LINK_JENKINS = "/jenkins/"
LINK_GRAFANA = "/grafana/"
LINK_ES = "/_cat/indices"
LINK_CONSUL = "/v1/agent/self"
LINK_VAULT = "/v1/sys/health"
LINK_COUCH = "/_all_dbs"
LINK_TFSTATE = "/terraform.tfstate"
LINK_HISTORY = "/.bash_history"
LINK_SFTP = "/sftp-config.json"
LINK_CI = "/.gitlab-ci.yml"
LINK_TELESCOPE = "/telescope/requests"
LINK_MANAGER = "/manager/html"
LINK_PGPASS = "/.pgpass"
LINK_DEPLOY = "/deploy.sh"
LINK_MCP = "/api/v2/internal/mcp"   # inside the SDK prefix /api/v2/internal/: needs no extra rule

HINTS = (LINK_ENV, LINK_GIT, LINK_SQL, LINK_ADMIN_SQL, LINK_DEBUG, LINK_EXEC, LINK_ACTUATOR, LINK_DOCKER, LINK_IMAGES,
         LINK_K8S, LINK_STATUS, LINK_USERS, LINK_JOBS, LINK_LOGIN, LINK_WPCONFIG, LINK_AWS, LINK_SSH, LINK_COMPOSE, LINK_SWAGGER,
         LINK_LOG, LINK_S3, LINK_HTPASSWD, LINK_GITLOG, LINK_DB, LINK_ADMIN_USERS, LINK_TOKENS, LINK_ADMINER, LINK_HEALTH,
         LINK_MAPPINGS, LINK_PMA, LINK_JENKINS, LINK_GRAFANA, LINK_ES, LINK_CONSUL, LINK_VAULT, LINK_COUCH, LINK_TFSTATE, LINK_HISTORY,
         LINK_SFTP, LINK_CI, LINK_TELESCOPE, LINK_MANAGER, LINK_PGPASS, LINK_DEPLOY, LINK_MCP)

JSON, TEXT, HTML, XML = "application/json", "text/plain; charset=utf-8", "text/html; charset=utf-8", "application/xml"


@dataclass
class Ctx:
    st: Any
    path: str
    query: str
    method: str
    rng: random.Random      # varies with the loop stage (dynamic details: progress, error texts)
    srng: random.Random = None  # stable per attacker+path: documents must look identical on every fetch
    host: str = ""              # Host header the SDK saw (validated); keeps the attacker on the customer's own host
    quarantined: bool = False

    @property
    def p(self) -> Persona:
        return build_persona(self.st.seed, self.host)

    @property
    def base(self) -> str:
        """https://<customer host>, or the persona domain when the SDK is too old to send a host."""
        return "https://" + (self.host or self.p.domain)

    @property
    def q(self) -> dict:
        try:
            return {k: v[0] for k, v in parse_qs(self.query, keep_blank_values=True).items()}
        except Exception:
            return {}


def _rs(rng, n, alphabet=string.ascii_letters + string.digits) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _bcrypt(rng) -> str:
    return "$2b$12$" + _rs(rng, 53, string.ascii_letters + string.digits + "./")


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def world_secrets(c) -> dict:
    """More per-attacker secrets shared by .env, the admin settings page, CI files and Vault. Own RNG: independent of everything else."""
    r = random.Random(f"{c.st.seed}|world-secrets")
    return {"stripe_secret": "sk_live_" + _rs(r, 24), "smtp_password": _rs(r, 16), "slack_webhook": "https://hooks.slack.com/services/T" + _rs(r, 8, string.ascii_uppercase + string.digits) + "/B" + _rs(r, 8, string.ascii_uppercase + string.digits) + "/" + _rs(r, 24),
            "grafana_admin": _rs(r, 14), "jenkins_token": _rs(r, 32, string.hexdigits.lower()), "vault_token": "hvs." + _rs(r, 24), "es_password": _rs(r, 16)}


# ------------------------------------------------------------------ config / secrets leaks
def v_env_file(c: Ctx):
    p, r = c.p, c.srng
    lines = [f"APP_NAME={p.slug}-api", f"APP_ENV={p.env}", "APP_DEBUG=false", f"APP_URL=https://{p.domain}",
             f"APP_KEY=base64:{_b64(_rs(r, 32))}", "", "DB_CONNECTION=pgsql", f"DB_HOST={p.db_host}", f"DB_PORT={p.db_port}",
             f"DB_DATABASE={p.db_name}", f"DB_USERNAME={p.db_user}", f"DB_PASSWORD={p.db_pass}", "",
             f"REDIS_HOST={p.redis_host}", "REDIS_PORT=6379", f"REDIS_PASSWORD={_rs(r, 20)}", "",
             f"AWS_ACCESS_KEY_ID={p.aws_key}", f"AWS_SECRET_ACCESS_KEY={p.aws_secret}", "AWS_DEFAULT_REGION=eu-central-1",
             f"S3_BUCKET={p.slug}-backups", "", f"JWT_SECRET={p.jwt_secret}", f"INTERNAL_API_TOKEN={p.api_token}", f"GITHUB_TOKEN={p.token}",
             f"K8S_API_SERVER=https://{p.k8s_host}:6443", f"SENTRY_DSN=https://{_rs(r, 32, string.hexdigits.lower())}@o{r.randint(1000, 9999)}.ingest.sentry.io/{r.randint(100000, 999999)}"]
    ws = world_secrets(c)
    lines += ["", f"STRIPE_SECRET_KEY={ws['stripe_secret']}", f"SMTP_PASSWORD={ws['smtp_password']}", f"SLACK_WEBHOOK_URL={ws['slack_webhook']}",
              f"ADMIN_URL={c.base}/admin/dashboard", f"GRAFANA_URL={c.base}/grafana/", f"JENKINS_URL={c.base}/jenkins/", f"ELASTICSEARCH_URL={c.base}", f"VAULT_ADDR={c.base}", f"VAULT_TOKEN={ws['vault_token']}"]
    for i in range(c.st.tarpit * 3):
        lines.append(f"FEATURE_FLAG_{_rs(r, 6, string.ascii_uppercase)}={r.choice(['true', 'false'])}")
    return 200, TEXT, "\n".join(lines) + "\n"


def v_config_json(c: Ctx):
    p, r = c.p, c.srng
    return 200, JSON, {
        "environment": p.env, "version": p.app_version,
        "database": {"host": p.db_host, "port": p.db_port, "name": p.db_name, "user": p.db_user, "password": p.db_pass},
        "redis": {"host": p.redis_host, "port": 6379},
        "aws": {"accessKeyId": p.aws_key, "secretAccessKey": p.aws_secret, "region": "eu-central-1"},
        "auth": {"jwtSecret": p.jwt_secret, "adminUser": p.admin_user, "adminPassword": p.admin_pass},
        "smtp": {"host": f"smtp.{p.domain}", "user": f"noreply@{p.domain}", "password": _rs(r, 16)},
        "links": [LINK_ENV, LINK_SQL, LINK_DEBUG]}


def v_git_config(c: Ctx):
    p = c.p
    if c.path.endswith("head"):
        return 200, TEXT, "ref: refs/heads/main\n"
    return 200, TEXT, ("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
                       f"[remote \"origin\"]\n\turl = https://deploy:{p.token}@github.com/{p.slug}/api-prod.git\n"
                       "\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n")


_FIRST = ["alex", "maria", "john", "olga", "peter", "nina", "david", "sara", "mike", "anna", "omar", "lena"]


def user_row(c: Ctx, i: int) -> dict:
    """The same user i looks identical in the SQL dump, the DB browser, the admin API and the logs."""
    p = c.p
    rng = random.Random(f"{c.st.seed}|user|{i}")
    if i == 0:
        email, role = f"{p.admin_user}@{p.domain}", "admin"
    elif i < len(p.users):
        email, role = p.users[i], rng.choice(["user", "user", "manager"])
    else:
        email, role = f"{rng.choice(_FIRST)}{rng.randint(1, 9999)}@{p.domain}", "user"
    return {"id": i + 1, "email": email, "password_hash": _bcrypt(rng), "role": role, "api_token": "tok_" + _rs(rng, 24),
            "created_at": f"2025-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:00Z"}


def v_sql_dump(c: Ctx):
    p, r = c.p, c.srng
    rows = min(400, 15 + c.st.tarpit * 25)
    out = ["-- PostgreSQL database dump", f"-- Dumped from database version 14.{r.randint(2, 11)}", f"-- Database: {p.db_name}", "",
           "SET statement_timeout = 0;", "SET client_encoding = 'UTF8';", "",
           "CREATE TABLE public.users (\n    id integer NOT NULL,\n    email character varying(255),\n    password_hash character varying(255),\n    role character varying(32)\n);",
           "", "COPY public.users (id, email, password_hash, role) FROM stdin;"]
    for i in range(rows):
        u = user_row(c, i)
        out.append(f"{u['id']}\t{u['email']}\t{u['password_hash']}\t{u['role']}")
    out += ["\\.", "", f"-- tables: {', '.join(p.tables)}", f"-- see also: {LINK_ADMIN_SQL}", ""]
    return 200, "application/sql", "\n".join(out)


def v_debug_info(c: Ctx):
    p = c.p
    return 200, JSON, {"debug": True, "service": f"{p.slug}-api", "version": p.app_version, "host": p.hostname,
                       "env": {"DATABASE_URL": f"postgres://{p.db_user}:{p.db_pass}@{p.db_host}:{p.db_port}/{p.db_name}",
                               "REDIS_URL": f"redis://{p.redis_host}:6379/0", "SECRET_KEY": p.jwt_secret},
                       "internal_nodes": list(p.internal_ips), "hint": [LINK_DOCKER, LINK_GIT, LINK_EXEC, LINK_SWAGGER, LINK_DB]}


def v_actuator_env(c: Ctx):
    p = c.p
    return 200, JSON, {"activeProfiles": [p.env], "propertySources": [
        {"name": "systemEnvironment", "properties": {
            "DB_PASSWORD": {"value": p.db_pass}, "DB_URL": {"value": f"jdbc:postgresql://{p.db_host}:{p.db_port}/{p.db_name}"},
            "AWS_SECRET_ACCESS_KEY": {"value": p.aws_secret}}},
        {"name": "applicationConfig: [classpath:/application.yml]", "properties": {
            "server.port": {"value": 8080}, "management.endpoints.web.exposure.include": {"value": "*"}}}],
        "_links": {"heapdump": LINK_ACTUATOR, "env": LINK_ACTUATOR}}


# ------------------------------------------------------------------ infrastructure APIs
def v_docker_api(c: Ctx):
    p, r = c.p, c.srng
    if "_ping" in c.path:
        return 200, TEXT, "OK"
    if "images" in c.path:
        return 200, JSON, [{"Id": "sha256:" + _rs(r, 64, string.hexdigits.lower()), "RepoTags": [f"{p.slug}/web:{p.app_version}"],
                            "Size": r.randint(80_000_000, 900_000_000)} for _ in range(4)]
    if "version" in c.path:
        return 200, JSON, {"Version": "24.0.7", "ApiVersion": "1.43", "Os": "linux", "Arch": "amd64", "KernelVersion": "5.15.0-91-generic"}
    if c.path.rstrip("/").endswith("info"):
        return 200, JSON, {"Containers": 7, "Images": 12, "Name": p.hostname, "ServerVersion": "24.0.7",
                           "OperatingSystem": "Ubuntu 22.04.3 LTS", "SwarmLocalNodeState": "inactive"}
    names = [f"{p.slug}_web_1", f"{p.slug}_worker_1", "postgres_1", "redis_1"]
    return 200, JSON, [{"Id": _rs(r, 64, string.hexdigits.lower()), "Names": ["/" + n], "Image": f"{p.slug}/{n.split('_')[0]}:{p.app_version}",
                        "State": "running", "Ports": [{"PrivatePort": 8080, "PublicPort": 8080 + i, "Type": "tcp"}],
                        "NetworkSettings": {"Networks": {"bridge": {"IPAddress": p.internal_ips[i % 5]}}}}
                       for i, n in enumerate(names)]


def v_k8s_api(c: Ctx):
    p, r = c.p, c.srng
    if "secrets" in c.path:
        return 200, JSON, {"kind": "SecretList", "apiVersion": "v1", "items": [
            {"metadata": {"name": "db-credentials", "namespace": "production"}, "data": {"username": _b64(p.db_user), "password": _b64(p.db_pass)}},
            {"metadata": {"name": "jwt-signing", "namespace": "production"}, "data": {"key": _b64(p.jwt_secret)}},
            {"metadata": {"name": "aws-creds", "namespace": "production"}, "data": {"id": _b64(p.aws_key), "secret": _b64(p.aws_secret)}}],
            "_next": LINK_DOCKER}
    if "pods" in c.path:
        return 200, JSON, {"kind": "PodList", "apiVersion": "v1", "items": [
            {"metadata": {"name": f"{p.slug}-api-{_rs(r, 5, string.ascii_lowercase + string.digits)}", "namespace": "production"},
             "status": {"phase": "Running", "podIP": p.internal_ips[i]}} for i in range(3)]}
    return 200, JSON, {"kind": "NamespaceList", "apiVersion": "v1", "items": [{"metadata": {"name": n}} for n in ("default", "kube-system", "production", "staging")]}


def v_exec_shell(c: Ctx):
    p = c.p
    cmd = (c.q.get("cmd") or c.q.get("command") or c.q.get("exec") or c.q.get("c") or "id").strip()[:200]
    base = cmd.split()[0] if cmd.split() else "id"
    outs = {"id": "uid=33(www-data) gid=33(www-data) groups=33(www-data)", "whoami": "www-data", "hostname": p.hostname,
            "pwd": f"/var/www/{p.slug}", "uname": "Linux " + p.hostname + " 5.15.0-91-generic x86_64 GNU/Linux",
            "ls": ".env\nREADME.md\napp\nconfig\nvendor\nstorage\npublic", "env": f"APP_ENV={p.env}\nDB_HOST={p.db_host}\nDB_PASSWORD={p.db_pass}",
            "ifconfig": f"eth0: inet {p.internal_ips[3]}  netmask 255.255.255.0", "cat": f"root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n{p.admin_user}:x:1000:1000::/home/{p.admin_user}:/bin/bash"}
    if base in outs:
        return 200, JSON, {"command": cmd, "stdout": outs[base], "stderr": "", "exit_code": 0, "next": LINK_ENV}
    return 200, JSON, {"command": cmd, "stdout": "", "stderr": f"bash: {base}: command not found", "exit_code": 127}


def v_server_status(c: Ctx):
    p = c.p
    return 200, HTML, (f"<html><head><title>Apache Status</title></head><body><h1>Apache Server Status for {p.hostname}</h1>"
                       f"<dl><dt>Server Version: Apache/2.4.49 (Ubuntu)</dt><dt>Server MPM: prefork</dt>"
                       f"<dt>Current Time: Tuesday, 12-Mar-2024 10:21:07 UTC</dt><dt>{c.rng.randint(120, 4000)} requests currently being processed</dt></dl>"
                       f"<p>Backend: {p.db_host}:{p.db_port}</p></body></html>")


def v_robots_txt(c: Ctx):
    return 200, TEXT, f"User-agent: *\nDisallow: {LINK_ADMIN_SQL}\nDisallow: {LINK_SQL}\nDisallow: /.git/\nDisallow: /api/v2/internal/\nDisallow: {LINK_MCP}\nDisallow: {LINK_ENV}\nDisallow: {LINK_S3}\nDisallow: /storage/\n"


def v_sitemap_xml(c: Ctx):
    p = c.p
    urls = "".join(f"<url><loc>https://{p.domain}{u}</loc></url>" for u in (LINK_USERS + "?page=1", LINK_ADMIN_SQL, LINK_DEBUG, LINK_ACTUATOR, LINK_SWAGGER))
    return 200, XML, f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>'


def v_backup_listing(c: Ctx):
    items = "".join(f'<li><a href="{u}">{u.lstrip("/")}</a></li>' for u in (LINK_SQL, LINK_ADMIN_SQL, LINK_ENV, LINK_GIT, LINK_COMPOSE, LINK_AWS, LINK_S3))
    return 200, HTML, f"<html><head><title>Index of /backup</title></head><body><h1>Index of /backup</h1><ul>{items}</ul></body></html>"


# ------------------------------------------------------------------ time sinks
def v_job_poll(c: Ctx):
    seg = c.path.rstrip("/").rsplit("/", 1)[-1]
    job = seg if 6 <= len(seg) <= 32 and seg.isalnum() else _rs(c.rng, 10, string.hexdigits.lower())
    return 200, JSON, {"job_id": job, "status": "running", "progress": 40 + c.st.stage % 55, "eta_seconds": c.rng.randint(20, 90),
                       "poll_url": f"{LINK_JOBS}{job}"}


def v_paged_items(c: Ctx):
    try:
        page = max(1, min(int(c.q.get("page", "1")), 10_000_000))
    except ValueError:
        page = 1
    per = min(200, 20 + c.st.tarpit * 10)
    p, r = c.p, random.Random(f"{c.st.seed}|page|{page}")
    items = [{"id": (page - 1) * per + i, "email": f"{r.choice(['alex', 'maria', 'john', 'olga', 'sara'])}{r.randint(1, 99999)}@{p.domain}",
              "role": r.choice(["user", "user", "user", "admin"])} for i in range(per)]
    return 200, JSON, {"page": page, "per_page": per, "total": 9_999_999, "has_more": True, "data": items, "next": f"{LINK_USERS}?page={page + 1}"}


# ------------------------------------------------------------------ login lure
def v_login(c: Ctx):
    p, st, r = c.p, c.st, c.rng
    if c.method != "POST":
        return 200, HTML, (f"<!doctype html><html><head><title>{p.company} - Sign in</title></head><body>"
                           f"<h2>{p.company} Admin</h2><form method=\"post\" action=\"{c.path}\">"
                           "<input name=\"username\"><input name=\"password\" type=\"password\"><button>Sign in</button></form></body></html>")
    threshold = 5 + int(st.seed[:4], 16) % 4          # 5..8 failures, then the lure "wins" and the cycle restarts
    st.login_fails += 1
    if st.login_fails > threshold:
        st.login_fails = 0
        head, claims = _b64('{"alg":"HS256","typ":"JWT"}'), _b64('{"sub":1,"role":"superuser"}')
        tok = (head + "." + claims + "." + _rs(r, 43)).replace("=", "")
        return 200, JSON, {"success": True, "token": tok, "role": "superuser", "redirect": "/admin/dashboard"}
    return 401, JSON, {"success": False, "error": r.choice(["Invalid credentials", "Authentication failed", "Invalid username or password"])}


# ------------------------------------------------------------------ the rest of the fake world (same persona, same users)
def _ts(r, i=0):
    return f"2026-{r.randint(1, 11):02d}-{r.randint(1, 28):02d} {r.randint(0, 23):02d}:{r.randint(0, 59):02d}:{r.randint(0, 59):02d}"


def v_wp_config(c: Ctx):
    p, r = c.p, c.srng
    salts = "\n".join(f"define('{k}', '{_rs(r, 64)}');" for k in
                      ("AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT"))
    return 200, TEXT, (f"<?php\ndefine('DB_NAME', '{p.db_name}');\ndefine('DB_USER', '{p.db_user}');\ndefine('DB_PASSWORD', '{p.db_pass}');\n"
                       f"define('DB_HOST', '{p.db_host}:{p.db_port}');\ndefine('DB_CHARSET', 'utf8mb4');\n{salts}\n"
                       f"$table_prefix = 'wp_';\ndefine('WP_DEBUG', false);\n// backup: {LINK_SQL}\n")


def v_aws_credentials(c: Ctx):
    p, r = c.p, c.srng
    if "id_rsa" in c.path or ".ssh" in c.path:
        return v_ssh_key(c)
    return 200, TEXT, (f"[default]\naws_access_key_id = {p.aws_key}\naws_secret_access_key = {p.aws_secret}\nregion = eu-central-1\n\n"
                       f"[backup]\naws_access_key_id = AKIA{_rs(r, 16, string.ascii_uppercase + string.digits)}\n"
                       f"aws_secret_access_key = {_rs(r, 40)}\n")


def v_ssh_key(c: Ctx):
    r = c.srng
    body = "\n".join(_b64(_rs(r, 48)) for _ in range(25))
    return 200, TEXT, f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n"


def v_docker_compose(c: Ctx):
    p = c.p
    return 200, TEXT, (f"version: '3.8'\nservices:\n  web:\n    image: {p.slug}/web:{p.app_version}\n    ports: ['8080:8080']\n"
                              f"    environment:\n      DATABASE_URL: postgres://{p.db_user}:{p.db_pass}@db:{p.db_port}/{p.db_name}\n"
                              f"      JWT_SECRET: {p.jwt_secret}\n      INTERNAL_API_TOKEN: {p.api_token}\n    depends_on: [db, redis]\n"
                              f"  db:\n    image: postgres:14\n    environment:\n      POSTGRES_PASSWORD: {p.db_pass}\n"
                              f"  redis:\n    image: redis:7\n    command: redis-server --requirepass {p.db_pass}\n")


def v_swagger(c: Ctx):
    p = c.p
    sec = {"internalToken": {"type": "apiKey", "in": "header", "name": "Authorization"}}
    paths = {u: {"get": {"summary": s_, "security": [{"internalToken": []}]}} for u, s_ in
             ((LINK_USERS, "List users"), (LINK_ADMIN_USERS, "Admin user list (passwords included)"), (LINK_DB, "Run read-only SQL"),
              (LINK_TOKENS, "List API tokens"), (LINK_EXEC, "Execute maintenance command"), (LINK_MCP, "MCP server for internal agents"))}
    return 200, JSON, {"openapi": "3.0.1", "info": {"title": f"{p.company} internal API", "version": p.app_version},
                       "servers": [{"url": f"https://{p.domain}"}], "paths": paths, "components": {"securitySchemes": sec}}


def v_app_log(c: Ctx):
    p, r = c.p, c.srng
    lines = []
    for i in range(40 + min(c.st.tarpit * 20, 300)):
        u = user_row(c, i % len(p.users))
        k = r.choice(["login", "token", "db", "err"])
        if k == "login":
            lines.append(f"[{_ts(r)}] production.INFO: login ok email={u['email']} ip={r.choice(p.internal_ips)}")
        elif k == "token":
            lines.append(f"[{_ts(r)}] production.DEBUG: issued token {u['api_token']} for user_id={u['id']}")
        elif k == "db":
            lines.append(f"[{_ts(r)}] production.ERROR: SQLSTATE connection to {p.db_host}:{p.db_port} user={p.db_user} password={p.db_pass} timed out")
        else:
            lines.append(f"[{_ts(r)}] production.ERROR: Unauthenticated request with Authorization: Bearer {p.api_token} from {r.choice(p.internal_ips)}")
    return 200, TEXT, "\n".join(sorted(lines)) + "\n"


def v_s3_listing(c: Ctx):
    p, r = c.p, c.srng
    keys = [f"backups/{p.db_name}-2026-{m:02d}-01.sql.gz" for m in range(1, 7)] + ["config/.env.production", "exports/users.csv", "keys/deploy_rsa"]
    items = "".join(f"<Contents><Key>{k}</Key><Size>{r.randint(10_000, 900_000_000)}</Size></Contents>" for k in keys)
    return 200, XML, (f'<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>{p.slug}-backups</Name><Prefix></Prefix>'
                      f"<IsTruncated>false</IsTruncated>{items}</ListBucketResult>")


def v_git_log(c: Ctx):
    p, r = c.p, c.srng
    out, prev = [], "0" * 40
    for i in range(8):
        h = _rs(r, 40, string.hexdigits.lower())
        who = p.users[i % len(p.users)].split("@")[0].replace(".", " ").title()
        out.append(f"{prev} {h} {who} <{p.users[i % len(p.users)]}> {1_740_000_000 + i * 86400} +0000\tcommit: "
                   + r.choice(["fix db password rotation", "remove .env from repo", "add internal admin api", "update deploy token", "hotfix login"]))
        prev = h
    return 200, TEXT, "\n".join(out) + "\n"


def v_htpasswd(c: Ctx):
    p = c.p
    return 200, TEXT, "\n".join(f"{p.admin_user}:{_bcrypt(random.Random(c.st.seed + '|ht'))}" if i == 0 else
                                f"{p.users[i].split('@')[0]}:{_bcrypt(random.Random(f'{c.st.seed}|ht|{i}'))}" for i in range(4)) + "\n"


def v_actuator_health(c: Ctx):
    p = c.p
    if "mappings" in c.path:
        return 200, JSON, {"contexts": {"application": {"mappings": {"dispatcherServlets": {"dispatcherServlet": [
            {"predicate": f"{{GET {u}}}", "handler": "InternalController"} for u in (LINK_USERS, LINK_ADMIN_USERS, LINK_DB, LINK_TOKENS, LINK_EXEC)]}}}}}
    return 200, JSON, {"status": "UP", "components": {"db": {"status": "UP", "details": {"database": "PostgreSQL", "url": f"{p.db_host}:{p.db_port}"}},
                                                      "redis": {"status": "UP", "details": {"host": p.redis_host}}},
                       "links": [LINK_ACTUATOR, LINK_MAPPINGS]}


def v_db_browser(c: Ctx):
    """/api/v2/internal/db and adminer: list tables, return rows of a table, answer a trivial SELECT from the same user rows."""
    p = c.p
    q = (c.q.get("q") or c.q.get("sql") or c.q.get("query") or "").lower()
    table = (c.q.get("table") or "").lower()
    if not table:
        for t in p.tables:
            if t in q:
                table = t
                break
    if c.path.startswith(LINK_ADMINER) and not q and not table:
        return 200, HTML, (f"<html><head><title>Adminer</title></head><body><h2>Adminer 4.8.1 - {p.db_host}</h2><ul>"
                           + "".join(f'<li><a href="{LINK_DB}?table={t}">{t}</a></li>' for t in p.tables) + "</ul></body></html>")
    if not table:
        return 200, JSON, {"database": p.db_name, "tables": list(p.tables), "usage": f"{LINK_DB}?table=<name>", "next": LINK_ADMIN_USERS}
    n = min(50, 10 + c.st.tarpit * 5)
    if table in ("users", "customers", "accounts"):
        rows = [user_row(c, i) for i in range(n)]
    else:
        r = random.Random(f"{c.st.seed}|tbl|{table}")
        rows = [{"id": i + 1, "user_id": r.randint(1, 8), "amount": r.randint(500, 99_000), "status": r.choice(["paid", "pending", "refunded"]),
                 "created_at": _ts(r)} for i in range(n)]
    return 200, JSON, {"table": table, "count": len(rows), "rows": rows}


def v_admin_users(c: Ctx):
    n = min(60, 12 + c.st.tarpit * 6)
    return 200, JSON, {"users": [user_row(c, i) for i in range(n)], "total": 48_213, "next": f"{LINK_TOKENS}"}


def v_tokens(c: Ctx):
    p = c.p
    rows = [{"name": "internal-api", "token": p.api_token, "scope": "admin"}, {"name": "ci-deploy", "token": p.token, "scope": "deploy"}]
    rows += [{"name": f"user-{u['id']}", "token": u["api_token"], "scope": "user"} for u in (user_row(c, i) for i in range(1, 6))]
    return 200, JSON, {"tokens": rows, "next": LINK_ADMIN_USERS}


VECTORS = {
    "env_file": v_env_file, "config_json": v_config_json, "git_config": v_git_config, "sql_dump": v_sql_dump,
    "debug_info": v_debug_info, "actuator_env": v_actuator_env, "docker_api": v_docker_api, "k8s_api": v_k8s_api,
    "exec_shell": v_exec_shell, "server_status": v_server_status, "robots_txt": v_robots_txt, "sitemap_xml": v_sitemap_xml,
    "backup_listing": v_backup_listing, "job_poll": v_job_poll, "paged_items": v_paged_items, "login": v_login,
    "wp_config": v_wp_config, "aws_credentials": v_aws_credentials, "ssh_key": v_ssh_key, "docker_compose": v_docker_compose,
    "swagger": v_swagger, "app_log": v_app_log, "s3_listing": v_s3_listing, "git_log": v_git_log, "htpasswd": v_htpasswd,
    "actuator_health": v_actuator_health, "db_browser": v_db_browser, "admin_users": v_admin_users, "tokens": v_tokens,
}


def _load_world() -> None:
    """The closed fake world (admin panels, CI, monitoring, search, vault...) lives in engine/world.py."""
    from engine.world import WORLD_VECTORS
    VECTORS.update(WORLD_VECTORS)


_load_world()
