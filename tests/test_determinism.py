"""Permission merging must not leak Python's randomized set iteration into reports."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import unittest

from wta.analyzer import restrict_permissions

ROOT = Path(__file__).resolve().parents[1]


class Determinism(unittest.TestCase):
    def test_permission_ceiling_orders_the_union_and_keeps_effective_levels(self):
        result = restrict_permissions(
            {"contents": "write", "issues": "read", "actions": "write"},
            {"*": "read", "issues": "none", "actions": "write"},
        )
        self.assertEqual(list(result.items()), [
            ("*", "none"), ("actions", "write"), ("contents", "read"), ("issues", "none")
        ])

    def test_sample_report_bytes_are_stable_across_processes(self):
        for fmt in ("json", "html"):
            with self.subTest(fmt=fmt):
                digests = set()
                for seed in ("3", "17", "42"):
                    data = subprocess.check_output(
                        [sys.executable, "-m", "wta", "examples/risky", "--format", fmt],
                        cwd=ROOT, env={**os.environ, "PYTHONHASHSEED": seed},
                    )
                    digests.add(hashlib.sha256(data).hexdigest())
                self.assertEqual(len(digests), 1)
