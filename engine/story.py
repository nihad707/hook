"""Turns raw events into a plain-language story: what came first, from where, what it wanted, what we gave it, what it did next.
Pure functions: no database, no network. Every sentence states only what the stored data supports."""
from __future__ import annotations

from datetime import datetime

# vector -> (what the attacker was after, what HOOK served instead, phase)
VECTOR_TEXT = {
    "env_file": ("read the application's .env file, which normally holds database passwords and API keys", "a fake .env with invented credentials", "secrets"),
    "git_config": ("read the Git configuration to find the repository and its credentials", "a fake Git config pointing to an invented repository", "secrets"),
    "git_log": ("read the Git history to look for committed secrets", "an invented commit history", "secrets"),
    "aws_credentials": ("looked for cloud (AWS) access keys", "fake AWS keys that work nowhere", "secrets"),
    "ssh_key": ("looked for a private SSH key", "a fake private key", "secrets"),
    "htpasswd": ("looked for password hashes of web users", "invented password hashes", "secrets"),
    "wp_config": ("read the WordPress configuration with database credentials", "a fake wp-config.php", "secrets"),
    "config_json": ("looked for a configuration file with credentials", "a fake configuration file", "secrets"),
    "actuator_env": ("read the Spring Boot environment endpoint (often leaks secrets)", "a fake environment dump", "secrets"),
    "actuator_health": ("probed the Spring Boot health endpoint to identify the technology", "a harmless health answer", "recon"),
    "sql_dump": ("tried to download a database backup", "a fake SQL dump of invented customers", "data"),
    "backup_listing": ("looked for backup files", "a listing of invented backups", "data"),
    "s3_listing": ("listed a storage bucket", "an invented bucket listing", "data"),
    "s3_object": ("downloaded a stored object", "an invented file", "data"),
    "app_log": ("read an application log looking for tokens and errors", "a fake log with invented tokens", "data"),
    "admin_users": ("listed administrator accounts", "invented user accounts", "data"),
    "tokens": ("looked for API tokens", "invented tokens that are tracked if used", "secrets"),
    "login": ("tried to log in to an admin area", "a fake login that accepts and loops the attempt", "access"),
    "admin_panel": ("opened an administration panel", "a fake admin panel", "access"),
    "wordpress": ("probed WordPress login/admin pages", "a fake WordPress site", "access"),
    "pma": ("looked for phpMyAdmin (database administration)", "a fake phpMyAdmin", "access"),
    "db_browser": ("looked for a web database browser", "a fake database browser", "access"),
    "jenkins": ("looked for a Jenkins build server", "a fake Jenkins", "access"),
    "gitlab": ("looked for a GitLab server", "a fake GitLab", "access"),
    "grafana": ("looked for a Grafana dashboard", "a fake Grafana", "access"),
    "vault": ("looked for a secrets vault", "a fake vault with invented secrets", "secrets"),
    "consul": ("looked for a Consul service registry (often holds secrets)", "a fake Consul", "recon"),
    "k8s_api": ("probed the Kubernetes API", "a fake cluster API", "access"),
    "docker_api": ("probed the Docker API (remote control of containers)", "a fake Docker API", "access"),
    "docker_compose": ("read docker-compose.yml with service passwords", "a fake compose file", "secrets"),
    "ci_file": ("read a CI/CD pipeline file with deployment secrets", "a fake pipeline file", "secrets"),
    "elastic": ("probed an Elasticsearch database", "a fake Elasticsearch", "data"),
    "couchdb": ("probed a CouchDB database", "a fake CouchDB", "data"),
    "exec_shell": ("tried to execute a command on the server", "a fake command result (nothing was executed)", "exploit"),
    "debug_info": ("looked for debug pages that reveal the server's internals", "an invented debug page", "recon"),
    "diagnostics": ("probed diagnostics endpoints", "invented diagnostics", "recon"),
    "server_status": ("opened the web-server status page", "an invented status page", "recon"),
    "swagger": ("read the API documentation to map the interface", "an invented API description that leads deeper into the fake world", "recon"),
    "graphql": ("probed a GraphQL interface", "an invented schema", "recon"),
    "mcp_server": ("connected to what looks like an internal AI-agent (MCP) server", "a fake MCP server with a bait token and tools", "ai"),
    "agent_card": ("read an AI-agent discovery card", "a fake agent card with a bait token", "ai"),
    "robots_txt": ("read robots.txt to find hidden paths", "a robots.txt that lists inviting traps", "recon"),
    "sitemap_xml": ("read the sitemap to enumerate pages", "an invented sitemap", "recon"),
    "world_home": ("opened the home page of the fake site", "a convincing fake home page", "recon"),
    "world_page": ("browsed pages of the fake site", "invented pages that link only to each other", "recon"),
    "api_generic": ("called an API endpoint", "invented data", "recon"),
    "paged_items": ("paged through a list of records", "endless invented records (it never ends)", "data"),
    "job_poll": ("waited for an export job", "a job that never finishes", "data"),
    "static_stub": ("fetched a static file", "a harmless stub", "recon"),
    "fallback": ("requested an unknown path", "a generic decoy answer", "recon"),
}

PHASE_TITLE = {"recon": "Reconnaissance", "secrets": "Hunting for secrets", "data": "Going for data", "access": "Trying to get in",
               "exploit": "Trying to run code", "ai": "AI-agent probing", "credential": "Using a leaked credential"}

TYPE_TEXT = {
    "probe": "a one-off probe", "scraper": "a content scraper", "automation": "an automated script posing as a browser",
    "bruteforce": "a password-guessing tool", "scanner": "a vulnerability scanner", "ai_agent": "an AI agent",
    "cred_reuse": "an attacker who used a credential we had planted",
}


def explain_vector(vector: str) -> tuple[str, str, str]:
    return VECTOR_TEXT.get(vector, ("requested a path", "a decoy answer", "recon"))


def _dur(seconds: float) -> str:
    s = int(max(0, seconds))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min {s % 60} s"
    return f"{s // 3600} h {(s % 3600) // 60} min"


def _place(intel: dict | None) -> str:
    if not intel or intel.get("private"):
        return "a private/internal address" if intel and intel.get("private") else "an unknown location"
    bits = [x for x in (intel.get("city"), intel.get("region"), intel.get("country")) if x]
    where = ", ".join(dict.fromkeys(bits)) if bits else "an unknown location"
    net = intel.get("org") or intel.get("isp")
    if net:
        where += f", network {net}" + (f" (AS{intel['asn']})" if intel.get("asn") else "")
    if intel.get("hosting"):
        where += " - a data-centre/cloud network, not a home or office"
    return where


def build_story(session: dict, events: list[dict], intel: dict | None) -> dict:
    """session: ip, agent, type, risk, stage, quarantined, reused, first_seen(iso), last_seen(iso).
    events: chronological dicts with ts(iso), method, path, vector, atype, risk, status, quarantined, reused."""
    steps, phases = [], []
    for e in events:
        what, served, phase = explain_vector(e["vector"])
        if e.get("reused"):
            phase, what = "credential", "presented a secret that exists only in the fake world"
            served = "this proves the secret was taken from our decoy and used"
        steps.append({"ts": e["ts"], "method": e["method"], "path": e["path"], "vector": e["vector"], "risk": e["risk"],
                      "phase": phase, "action": what, "served": served, "quarantined": bool(e.get("quarantined")),
                      "reused": e.get("reused"), "status": e.get("http_status", 200)})
        if not phases or phases[-1]["phase"] != phase:
            phases.append({"phase": phase, "title": PHASE_TITLE.get(phase, phase.title()), "from": e["ts"], "count": 0, "examples": []})
        phases[-1]["count"] += 1
        if len(phases[-1]["examples"]) < 4 and e["path"] not in phases[-1]["examples"]:
            phases[-1]["examples"].append(e["path"])

    first = session.get("first_seen")
    try:
        first = datetime.fromisoformat(first).strftime("%d %b %Y, %H:%M:%S UTC") if first else None
    except ValueError:
        pass
    span = 0.0
    if steps:
        try:
            span = (datetime.fromisoformat(steps[-1]["ts"]) - datetime.fromisoformat(steps[0]["ts"])).total_seconds()
        except ValueError:
            pass
    stype = TYPE_TEXT.get(session.get("type") or "probe", "an unclassified client")
    ua = session.get("agent") or "no User-Agent"
    n = len(events)
    para = [f"{first or 'At an unknown time'}: a client at {session['ip']} ({_place(intel)}) first touched this site. It identified itself as \"{ua[:120]}\"."]
    if n:
        f0 = steps[0]
        para.append(f"It started by trying to {f0['action']} ({f0['method']} {f0['path']}). We answered with {f0['served']}.")
    if n > 1:
        para.append(f"Over {_dur(span)} it made {n} recorded request{'s' if n != 1 else ''}: " +
                    "; ".join(f"{p['title'].lower()} ({p['count']})" for p in phases[:6]) + ".")
    if session.get("reused"):
        para.append(f"It then used a secret that only exists in the fake world ({session['reused']}). This is proof of a real attack attempt, not a guess.")
    para.append(f"HOOK classifies it as {stype}, risk {session.get('risk', 0)}/100.")
    if intel and intel.get("hosting"):
        para.append("The address belongs to a hosting/cloud provider, which is typical for automated tooling.")
    if session.get("quarantined"):
        para.append(f"{session['quarantined']} of its requests were answered in quarantine (kept away from your real application).")
    para.append("Nothing real was exposed: every answer came from an invented world.")

    verdict = ("critical" if session.get("reused") or session.get("risk", 0) >= 90 else "high" if session.get("risk", 0) >= 70
               else "medium" if session.get("risk", 0) >= 40 else "low")
    advice = {"critical": "Treat as a real attack. Block the address, and check whether the planted secret appears anywhere else.",
              "high": "Block the address at your firewall or WAF and watch for follow-ups.",
              "medium": "Probably automated noise. Consider blocking if it returns.",
              "low": "Background noise. No action needed."}[verdict]
    return {"summary": " ".join(para), "verdict": verdict, "advice": advice, "phases": phases, "steps": steps, "duration_s": span,
            "requests": n}
