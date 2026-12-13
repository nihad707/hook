"""Tiny Prometheus text exposition (no dependency). Counters are per process: scrape every replica, then sum()."""
from __future__ import annotations

import threading

_lock = threading.Lock()
_counters: dict[tuple[str, tuple], int] = {}
_HELP = {
    "hook_trap_requests_total": "Requests answered by the trap engine, by attacker type and vector.",
    "hook_alerts_total": "Alert deliveries, by result (sent|failed).",
    "hook_quarantine_orders_total": "Times the cloud asked an SDK to quarantine an address.",
    "hook_event_write_failures_total": "Session batches that failed to reach the database.",
    "hook_trap_engine_errors_total": "Trap requests that fell back to the generic decoy.",
}


def inc(name: str, n: int = 1, **labels: str) -> None:
    key = (name, tuple(sorted((k, str(v)[:40]) for k, v in labels.items())))
    with _lock:
        if len(_counters) > 2000 and key not in _counters:      # label explosion guard
            return
        _counters[key] = _counters.get(key, 0) + n


def _esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render(extra_gauges: dict[str, float] | None = None) -> str:
    out: list[str] = []
    with _lock:
        items = sorted(_counters.items())
    seen = set()
    for (name, labels), val in items:
        if name not in seen:
            seen.add(name)
            out += [f"# HELP {name} {_HELP.get(name, name)}", f"# TYPE {name} counter"]
        lab = "{" + ",".join(f'{k}="{_esc(v)}"' for k, v in labels + ()) + "}" if labels else ""
        out.append(f"{name}{lab} {val}")
    for name, val in sorted((extra_gauges or {}).items()):
        out += [f"# TYPE {name} gauge", f"{name} {val}"]
    return "\n".join(out) + "\n"


def reset() -> None:
    with _lock:
        _counters.clear()
