import os

os.environ.setdefault("HOOK_HEARTBEAT", "0")     # SDK tests count cloud calls; the heartbeat has its own test
