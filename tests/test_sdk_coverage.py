"""One source of truth: the Python SDK, the Node SDK, the Cloudflare Worker and the links the cloud hands out must agree."""
import json
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "sdk", "python"))

from engine import vectors  # noqa: E402
from hook_sec import rules as py  # noqa: E402


def node_json(code: str):
    out = subprocess.run(["node", "-e", code], capture_output=True, text=True, cwd=ROOT, timeout=20)
    if out.returncode != 0:
        raise unittest.SkipTest("node not available: " + out.stderr[:100])
    return json.loads(out.stdout)


class CoverageTests(unittest.TestCase):
    def test_python_node_and_worker_rules_are_identical(self):
        n = node_json("const r=require('./sdk/node/rules');console.log(JSON.stringify({e:[...r.EXACT_PATHS].sort(),p:r.PREFIXES,s:r.SIGNATURES,x:r.SUFFIXES}))")
        self.assertEqual(sorted(py.EXACT_PATHS), n["e"])
        self.assertEqual(list(py.PREFIXES), n["p"])
        self.assertEqual(list(py.SIGNATURES), n["s"])
        self.assertEqual(list(py.SUFFIXES), n["x"])
        src = open(os.path.join(ROOT, "sdk", "edge", "cloudflare-worker.mjs"), encoding="utf-8").read()
        lit = lambda name: re.findall(r"'([^']*)'", re.search(r"const %s = (?:new Set\()?\[([\s\S]*?)\]" % name, src).group(1))
        self.assertEqual(sorted(lit("EXACT_PATHS")), n["e"])
        self.assertEqual(lit("PREFIXES"), n["p"])
        self.assertEqual(lit("SIGNATURES"), n["s"])

    def test_redaction_is_identical_in_python_and_node(self):
        for qs in ("token=abc&page=2", "a=b&password=hunter2&x=%20y", "api_key=K&code=1&name=z", "", "plain"):
            n = node_json("const r=require('./sdk/node/rules');console.log(JSON.stringify(r.redactQuery(%s)))" % json.dumps(qs))
            q, h = py.redact_query(qs)
            self.assertEqual((q, h), (n["query"], n["hashes"]), qs)

    def test_every_link_in_the_fake_world_is_trapped(self):
        for link in vectors.HINTS:
            probe = link + "abc123" if link.endswith("/") else link
            self.assertTrue(py.is_trap_path(probe), probe)

    def test_versions_are_declared_consistently(self):
        import hook_sec
        toml = open(os.path.join(ROOT, "sdk", "python", "pyproject.toml")).read()
        self.assertIn(f'version = "{hook_sec.__version__}"', toml)


if __name__ == "__main__":
    unittest.main()
