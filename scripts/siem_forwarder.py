#!/usr/bin/env python3
"""Pull HOOK events and push them to your SIEM. Standard library only.

  python scripts/siem_forwarder.py --url https://api.example.com --project 12 --format cef --to syslog://collector:514
  targets: syslog://host:port (UDP; tcp://host:port for TCP) | splunk://https://host:8088 (--splunk-token)
           elastic://https://host:9200/index (--es-token) | file:///path/events.log | stdout:
Token: env HOOK_READ_TOKEN (a read-only token from the Integrations page). The cursor is kept in --state so restarts neither lose nor repeat events.
"""
import argparse
import json
import os
import socket
import sys
import time
import urllib.request


def fetch(a, after):
    url = f"{a.url.rstrip('/')}/v1/projects/{a.project}/siem?format={a.format}&after_id={after}&limit={a.batch}&min_risk={a.min_risk}"
    if not after:
        url += "&since=" + (a.since or "1970-01-02T00:00:00Z")
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + a.token})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode(), int(r.headers.get("X-Hook-Next-Id", after)), int(r.headers.get("X-Hook-Count", 0))


def post(url, data, headers):
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    urllib.request.urlopen(req, timeout=30).read()


def sender(a):
    t = a.to
    if t.startswith(("syslog://", "tcp://")):
        host, port = t.split("://", 1)[1].rsplit(":", 1)
        tcp = t.startswith("tcp://")

        def send(body):
            for line in body.splitlines():
                if tcp:
                    with socket.create_connection((host, int(port)), timeout=10) as s:
                        s.sendall(line.encode() + b"\n")
                else:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                        s.sendto(line.encode(), (host, int(port)))
        return send
    if t.startswith("splunk://"):
        base = t[len("splunk://"):].rstrip("/")
        return lambda body: post(base + "/services/collector/event", body.encode(), {"Authorization": "Splunk " + a.splunk_token})
    if t.startswith("elastic://"):
        base, _, index = t[len("elastic://"):].rpartition("/")

        def send(body):
            lines = []
            for ln in body.splitlines():
                lines += [json.dumps({"index": {"_index": index}}), ln]
            post(base + "/_bulk", ("\n".join(lines) + "\n").encode(), {"Content-Type": "application/x-ndjson", "Authorization": "ApiKey " + a.es_token})
        return send
    if t.startswith("file://"):
        path = t[len("file://"):]

        def send(body):
            with open(path, "a", encoding="utf-8") as f:
                f.write(body)
        return send
    return lambda body: sys.stdout.write(body)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", required=True); p.add_argument("--project", required=True, type=int)
    p.add_argument("--format", default="jsonl", choices=["jsonl", "cef", "leef", "ecs", "splunk", "syslog"])
    p.add_argument("--to", default="stdout:"); p.add_argument("--min-risk", type=int, default=0); p.add_argument("--since")
    p.add_argument("--interval", type=int, default=30, help="seconds between polls; 0 = run once")
    p.add_argument("--batch", type=int, default=1000); p.add_argument("--state", default=".hook_siem_cursor")
    p.add_argument("--splunk-token", default=os.getenv("HEC_TOKEN", "")); p.add_argument("--es-token", default=os.getenv("ES_TOKEN", ""))
    a = p.parse_args()
    a.token = os.getenv("HOOK_READ_TOKEN", "")
    if not a.token:
        sys.exit("Set HOOK_READ_TOKEN to a read-only token.")
    try:
        after = int(open(a.state).read().strip() or 0)
    except (OSError, ValueError):
        after = 0
    send = sender(a)
    while True:
        try:
            while True:
                body, nxt, n = fetch(a, after)
                if n:
                    send(body)
                    after = nxt
                    with open(a.state, "w") as f:
                        f.write(str(after))
                if n < a.batch:
                    break
        except Exception as exc:                       # keep running: the next poll resumes from the saved cursor
            print("forwarder:", type(exc).__name__, exc, file=sys.stderr)
        if a.interval <= 0:
            return
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
