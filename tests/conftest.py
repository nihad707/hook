import os

os.environ.setdefault("HOOK_HEARTBEAT", "0")     # SDK tests count cloud calls; the heartbeat has its own test
os.environ.setdefault("HOOK_GEOIP", "off")     # no real lookups from tests; ipintel has its own tests with a fake fetcher
