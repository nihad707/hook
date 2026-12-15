"""Event formatters for SIEM / log pipelines. Pure functions over plain dicts (see routers/integrations.siem_export)."""
from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone

VERSION = "8.0"
FORMATS = {
    "jsonl": ("JSON Lines", "application/x-ndjson", "One JSON object per line. Works with almost everything: Datadog, Loki, Vector, Fluent Bit, Logstash, Sumo Logic."),
    "cef": ("CEF", "text/plain", "ArcSight Common Event Format. Microsoft Sentinel, ArcSight, Splunk (CEF add-on), Graylog, Sumo Logic, most SIEMs."),
    "leef": ("LEEF 2.0", "text/plain", "IBM QRadar Log Event Extended Format."),
    "ecs": ("Elastic ECS", "application/x-ndjson", "Elastic Common Schema documents for Elasticsearch, Elastic Security and OpenSearch."),
    "splunk": ("Splunk HEC", "application/json", "Events in the Splunk HTTP Event Collector envelope (sourcetype hook:deception)."),
    "syslog": ("Syslog RFC 5424", "text/plain", "Standard syslog lines with structured data. Forward to rsyslog, syslog-ng, Graylog, any collector."),
    "stix": ("STIX 2.1", "application/json", "A bundle of indicators (attacker IPs with confidence = risk) for OpenCTI, MISP, ThreatConnect and other threat-intel platforms."),
    "csv": ("CSV", "text/csv", "Spreadsheet-friendly. Cells that could be read as formulas are neutralised."),
}


def _iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _ms(ts: datetime) -> int:
    return int(ts.timestamp() * 1000)


def _flat(e: dict) -> dict:
    return {"time": _iso(e["ts"]), "project": e["project"], "project_id": e["project_id"], "src_ip": e["ip"], "method": e["method"],
            "path": e["path"], "vector": e["vector"], "attack_type": e["atype"] or "probe", "stage": e["stage"], "risk": e["risk"],
            "http_status": e["status"], "quarantined": bool(e["quarantined"]), "reused_secret": e["reused"], "user_agent": e["ua"],
            "country": e.get("country"), "city": e.get("city"), "asn": e.get("asn"), "network": e.get("org"), "event_id": e["id"]}


def _name(e: dict) -> str:
    return "Planted credential replayed" if e["reused"] else f"Deception trap hit: {e['vector']}"


# ---- CEF --------------------------------------------------------------------------------------------------------------
def _cef_h(v) -> str:
    return str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _cef_e(v) -> str:
    return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\n", "\\n").replace("\r", "\\n")


def to_cef(e: dict) -> str:
    f = _flat(e)
    ext = [f"rt={_ms(e['ts'])}", f"src={f['src_ip']}", f"requestMethod={_cef_e(f['method'])}", f"request={_cef_e(f['path'])}",
           f"requestClientApplication={_cef_e(f['user_agent'])}", f"outcome={f['http_status']}",
           f"cs1Label=attackType cs1={_cef_e(f['attack_type'])}", f"cs2Label=project cs2={_cef_e(f['project'])}",
           f"cn1Label=riskScore cn1={f['risk']}", f"cn2Label=loopStage cn2={f['stage']}"]
    if f["reused_secret"]:
        ext.append(f"cs3Label=reusedSecret cs3={_cef_e(f['reused_secret'])}")
    if f["country"]:
        ext.append(f"cs4Label=country cs4={_cef_e(f['country'])}")
    return f"CEF:0|HOOK|Deception|{VERSION}|{_cef_h(e['vector'] or 'trap')}|{_cef_h(_name(e))}|{min(10, e['risk'] // 10)}|" + " ".join(ext)


# ---- LEEF 2.0 ---------------------------------------------------------------------------------------------------------
def _leef_v(v) -> str:
    return str(v).replace("^", " ").replace("\n", " ").replace("\r", " ").replace("\t", " ")


def to_leef(e: dict) -> str:
    f = _flat(e)
    kv = {"devTime": _iso(e["ts"]), "devTimeFormat": "yyyy-MM-dd'T'HH:mm:ss.SSSX", "src": f["src_ip"], "sev": min(10, e["risk"] // 10),
          "httpMethod": f["method"], "url": f["path"], "userAgent": f["user_agent"], "attackType": f["attack_type"],
          "riskScore": f["risk"], "stage": f["stage"], "project": f["project"], "status": f["http_status"]}
    if f["reused_secret"]:
        kv["reusedSecret"] = f["reused_secret"]
    if f["country"]:
        kv["country"] = f["country"]
    return f"LEEF:2.0|HOOK|Deception|{VERSION}|{_leef_v(e['vector'] or 'trap')}|^|" + "^".join(f"{k}={_leef_v(v)}" for k, v in kv.items())


# ---- ECS / Splunk / JSONL ---------------------------------------------------------------------------------------------
def to_ecs(e: dict) -> dict:
    f = _flat(e)
    src: dict = {"ip": f["src_ip"]}
    if f["country"] or f["city"]:
        src["geo"] = {k: v for k, v in (("country_name", f["country"]), ("city_name", f["city"])) if v}
    if f["asn"] or f["network"]:
        src["as"] = {"number": f["asn"], "organization": {"name": f["network"]}}
    return {"@timestamp": f["time"], "ecs": {"version": "8.11.0"}, "tags": ["hook", "deception"],
            "event": {"kind": "alert", "category": ["intrusion_detection"], "type": ["info"], "action": f["vector"], "dataset": "hook.deception",
                      "module": "hook", "severity": f["risk"], "risk_score": f["risk"], "id": str(f["event_id"]), "reason": _name(e)},
            "source": src, "user_agent": {"original": f["user_agent"]},
            "http": {"request": {"method": f["method"]}, "response": {"status_code": f["http_status"]}},
            "url": {"path": f["path"]}, "observer": {"vendor": "HOOK", "product": "Deception", "version": VERSION},
            "labels": {"project": f["project"], "attack_type": f["attack_type"], "stage": str(f["stage"]),
                       "quarantined": str(f["quarantined"]).lower(), "reused_secret": f["reused_secret"] or ""}}


def to_splunk(e: dict) -> dict:
    return {"time": round(e["ts"].timestamp(), 3), "host": "hook", "source": "hook", "sourcetype": "hook:deception", "event": _flat(e)}


# ---- syslog RFC 5424 --------------------------------------------------------------------------------------------------
def _sd(v) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]").replace("\n", " ")


def to_syslog(e: dict) -> str:
    f = _flat(e)
    sev = 2 if e["risk"] >= 90 else 3 if e["risk"] >= 70 else 4 if e["risk"] >= 40 else 6
    sd = " ".join(f'{k}="{_sd(v)}"' for k, v in (("src", f["src_ip"]), ("method", f["method"]), ("path", f["path"]), ("vector", f["vector"]),
                                                  ("type", f["attack_type"]), ("risk", f["risk"]), ("stage", f["stage"]),
                                                  ("project", f["project"]), ("ua", f["user_agent"]), ("reused", f["reused_secret"] or "")))
    return f"<{16 * 8 + sev}>1 {_iso(e['ts'])} hook hook - {e['vector'] or 'trap'} [hook@32473 {sd}] {_name(e)} from {f['src_ip']}"


# ---- STIX 2.1 ---------------------------------------------------------------------------------------------------------
def to_stix(events: list[dict]) -> dict:
    best: dict[str, dict] = {}
    for e in events:
        b = best.get(e["ip"])
        if b is None:
            best[e["ip"]] = {"first": e["ts"], "last": e["ts"], "risk": e["risk"], "type": e["atype"] or "probe", "reused": e["reused"], "n": 1}
        else:
            b["last"], b["risk"], b["n"] = e["ts"], max(b["risk"], e["risk"]), b["n"] + 1
            b["type"], b["reused"] = e["atype"] or b["type"], e["reused"] or b["reused"]
    ns = uuid.UUID("5d5a9f40-0000-4000-8000-000000000008")
    now = _iso(datetime.now(timezone.utc))
    objs = [{"type": "identity", "spec_version": "2.1", "id": "identity--" + str(uuid.uuid5(ns, "hook")), "created": now, "modified": now,
             "name": "HOOK Deception", "identity_class": "system"}]
    for ip, b in best.items():
        kind = "ipv6-addr" if ":" in ip else "ipv4-addr"
        objs.append({"type": "indicator", "spec_version": "2.1", "id": "indicator--" + str(uuid.uuid5(ns, ip)), "created": now, "modified": now,
                     "name": f"Hostile client {ip}", "description": f"Touched deception traps {b['n']} time(s); classified {b['type']}; risk {b['risk']}/100"
                     + ("; replayed a planted credential" if b["reused"] else ""), "indicator_types": ["malicious-activity"],
                     "pattern": f"[{kind}:value = '{ip}']", "pattern_type": "stix", "valid_from": _iso(b["first"]),
                     "confidence": min(100, max(1, b["risk"])), "labels": ["hook", b["type"]]})
    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid4()), "objects": objs}


# ---- CSV --------------------------------------------------------------------------------------------------------------
_COLS = ["time", "project", "src_ip", "country", "city", "asn", "network", "method", "path", "vector", "attack_type", "stage", "risk",
         "http_status", "quarantined", "reused_secret", "user_agent"]


def _csv_safe(v) -> str:
    t = "" if v is None else str(v)
    return "'" + t if t[:1] in ("=", "+", "-", "@", "\t", "\r") else t


def to_csv(events: list[dict]) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(_COLS)
    for e in events:
        f = _flat(e)
        w.writerow([_csv_safe(f.get(c)) for c in _COLS])
    return out.getvalue()


def render(fmt: str, events: list[dict]) -> tuple[str, str]:
    """-> (body, content_type)"""
    ctype = FORMATS[fmt][1]
    if fmt == "jsonl":
        return "".join(json.dumps(_flat(e), separators=(",", ":")) + "\n" for e in events), ctype
    if fmt == "ecs":
        return "".join(json.dumps(to_ecs(e), separators=(",", ":")) + "\n" for e in events), ctype
    if fmt == "splunk":
        return "".join(json.dumps(to_splunk(e), separators=(",", ":")) + "\n" for e in events), ctype
    if fmt == "cef":
        return "".join(to_cef(e) + "\n" for e in events), ctype
    if fmt == "leef":
        return "".join(to_leef(e) + "\n" for e in events), ctype
    if fmt == "syslog":
        return "".join(to_syslog(e) + "\n" for e in events), ctype
    if fmt == "stix":
        return json.dumps(to_stix(events)), ctype
    return to_csv(events), ctype
