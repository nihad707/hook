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

HINTS = (LINK_ENV, LINK_GIT, LINK_SQL, LINK_ADMIN_SQL, LINK_DEBUG, LINK_EXEC, LINK_ACTUATOR, LINK_DOCKER, LINK_IMAGES,
         LINK_K8S, LINK_STATUS, LINK_USERS, LINK_JOBS, LINK_LOGIN)

JSON, TEXT, HTML, XML = "application/json", "text/plain; charset=utf-8", "text/html; charset=utf-8", "application/xml"


@dataclass
class Ctx:
    st: Any
    path: str
    query: str
    method: str
    rng: random.Random      # varies with the loop stage (dynamic details: progress, error texts)
    srng: random.Random = None  # stable per attacker+path: documents must look identical on every fetch

    @property
    def p(self) -> Persona:
        return build_persona(self.st.seed)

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


# ------------------------------------------------------------------ config / secrets leaks
def v_env_file(c: Ctx):
    p, r = c.p, c.srng
    lines = [f"APP_NAME={p.slug}-api", f"APP_ENV={p.env}", "APP_DEBUG=false", f"APP_URL=https://{p.domain}",
             f"APP_KEY=base64:{_b64(_rs(r, 32))}", "", "DB_CONNECTION=pgsql", f"DB_HOST={p.db_host}", f"DB_PORT={p.db_port}",
             f"DB_DATABASE={p.db_name}", f"DB_USERNAME={p.db_user}", f"DB_PASSWORD={p.db_pass}", "",
             f"REDIS_HOST={p.redis_host}", "REDIS_PORT=6379", f"REDIS_PASSWORD={_rs(r, 20)}", "",
             f"AWS_ACCESS_KEY_ID={p.aws_key}", f"AWS_SECRET_ACCESS_KEY={p.aws_secret}", "AWS_DEFAULT_REGION=eu-central-1",
             f"S3_BUCKET={p.slug}-backups", "", f"JWT_SECRET={p.jwt_secret}", f"GITHUB_TOKEN={p.token}",
             f"K8S_API_SERVER=https://{p.k8s_host}:6443", f"SENTRY_DSN=https://{_rs(r, 32, string.hexdigits.lower())}@o{r.randint(1000, 9999)}.ingest.sentry.io/{r.randint(100000, 999999)}"]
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


def v_sql_dump(c: Ctx):
    p, r = c.p, c.srng
    rows = min(400, 15 + c.st.tarpit * 25)
    out = ["-- PostgreSQL database dump", f"-- Dumped from database version 14.{r.randint(2, 11)}", f"-- Database: {p.db_name}", "",
           "SET statement_timeout = 0;", "SET client_encoding = 'UTF8';", "",
           "CREATE TABLE public.users (\n    id integer NOT NULL,\n    email character varying(255),\n    password_hash character varying(255),\n    role character varying(32)\n);",
           "", "COPY public.users (id, email, password_hash, role) FROM stdin;"]
    for i in range(1, rows + 1):
        email = f"{r.choice(['alex', 'maria', 'john', 'olga', 'sara', 'omar'])}{r.randint(1, 9999)}@{p.domain}"
        out.append(f"{i}\t{email}\t{_bcrypt(r)}\t{'admin' if i == 1 else 'user'}")
    out += ["\\.", "", f"-- tables: {', '.join(p.tables)}", f"-- see also: {LINK_ADMIN_SQL}", ""]
    return 200, "application/sql", "\n".join(out)


def v_debug_info(c: Ctx):
    p = c.p
    return 200, JSON, {"debug": True, "service": f"{p.slug}-api", "version": p.app_version, "host": p.hostname,
                       "env": {"DATABASE_URL": f"postgres://{p.db_user}:{p.db_pass}@{p.db_host}:{p.db_port}/{p.db_name}",
                               "REDIS_URL": f"redis://{p.redis_host}:6379/0", "SECRET_KEY": p.jwt_secret},
                       "internal_nodes": list(p.internal_ips), "hint": [LINK_DOCKER, LINK_GIT, LINK_EXEC]}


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
            "ls": f".env\nREADME.md\napp\nconfig\nvendor\nstorage\npublic", "env": f"APP_ENV={p.env}\nDB_HOST={p.db_host}\nDB_PASSWORD={p.db_pass}",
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
    return 200, TEXT, f"User-agent: *\nDisallow: {LINK_ADMIN_SQL}\nDisallow: {LINK_SQL}\nDisallow: /.git/\nDisallow: /api/v2/internal/\nDisallow: {LINK_ENV}\n"


def v_sitemap_xml(c: Ctx):
    p = c.p
    urls = "".join(f"<url><loc>https://{p.domain}{u}</loc></url>" for u in (LINK_USERS + "?page=1", LINK_ADMIN_SQL, LINK_DEBUG, LINK_ACTUATOR))
    return 200, XML, f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>'


def v_backup_listing(c: Ctx):
    items = "".join(f'<li><a href="{u}">{u.lstrip("/")}</a></li>' for u in (LINK_SQL, LINK_ADMIN_SQL, LINK_ENV, LINK_GIT))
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
        return 200, JSON, {"success": True, "token": tok, "role": "superuser", "redirect": LINK_ADMIN_SQL}
    return 401, JSON, {"success": False, "error": r.choice(["Invalid credentials", "Authentication failed", "Invalid username or password"])}


VECTORS = {
    "env_file": v_env_file, "config_json": v_config_json, "git_config": v_git_config, "sql_dump": v_sql_dump,
    "debug_info": v_debug_info, "actuator_env": v_actuator_env, "docker_api": v_docker_api, "k8s_api": v_k8s_api,
    "exec_shell": v_exec_shell, "server_status": v_server_status, "robots_txt": v_robots_txt, "sitemap_xml": v_sitemap_xml,
    "backup_listing": v_backup_listing, "job_poll": v_job_poll, "paged_items": v_paged_items, "login": v_login,
}
