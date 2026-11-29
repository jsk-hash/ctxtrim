"""Tests for ctxtrim.budget and ctxtrim.journal."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ctxtrim.budget import allocate, allocate_pairs  # noqa: E402
from ctxtrim.journal import Journal, verify  # noqa: E402


class TestBudget(unittest.TestCase):
    def test_everything_fits(self):
        self.assertEqual(allocate([100, 200, 300], 1000), [100, 200, 300])

    def test_needs_exceed_total_proportional(self):
        out = allocate([1000, 1000, 1000], 600)
        self.assertEqual(sum(out), 600)
        for x in out:
            self.assertGreaterEqual(x, 200)  # MIN_FLOOR=200 when possible

    def test_floors_respected_when_possible(self):
        # every item whose need >= floor gets at least the floor first
        out = allocate([5000, 300, 300], 1500)
        self.assertEqual(sum(out), 1500)
        self.assertGreaterEqual(out[1], 200)
        self.assertGreaterEqual(out[2], 200)
        self.assertGreater(out[0], out[1])  # bigger need still wins

    def test_need_below_floor_gets_its_full_need(self):
        out = allocate([5000, 100, 100], 1500)
        self.assertEqual(out[1], 100)       # want < floor -> full need
        self.assertEqual(out[2], 100)

    def test_deterministic(self):
        a = allocate([9000, 500, 300, 700], 2000)
        b = allocate([9000, 500, 300, 700], 2000)
        self.assertEqual(a, b)

    def test_tiny_total_clamps_floor(self):
        out = allocate([1000, 1000], 100)
        self.assertEqual(sum(out), 100)
        self.assertTrue(all(x >= 0 for x in out))

    def test_zero_needs(self):
        self.assertEqual(allocate([0, 0], 500), [0, 0])

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            allocate([1, -2], 100)
        with self.assertRaises(ValueError):
            allocate([1], -1)
        with self.assertRaises(ValueError):
            allocate_pairs(["a", "a"], [1, 2], 10)

    def test_pairs_named(self):
        self.assertEqual(allocate_pairs(["a", "b"], [10, 20], 100), {"a": 10, "b": 20})


class TestJournal(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "journal.jsonl")

    def tearDown(self):
        self.dir.cleanup()

    def test_append_and_verify_ok(self):
        j = Journal(self.path)
        for i in range(5):
            j.append(kind="shrink", params={"i": i},
                     input_sha256="a" * 64, output_sha256="b" * 64)
        res = verify(self.path)
        self.assertTrue(res["ok"])
        self.assertEqual(res["records"], 5)

    def test_edit_detected(self):
        j = Journal(self.path)
        j.append(kind="shrink")
        j.append(kind="audit")
        with open(self.path, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
        rec = json.loads(lines[0])
        rec["kind"] = "TAMPERED"          # edit first record
        lines[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        res = verify(self.path)
        self.assertFalse(res["ok"])
        self.assertEqual(res["records"], 1)

    def test_deletion_detected(self):
        j = Journal(self.path)
        j.append(kind="a")
        j.append(kind="b")
        j.append(kind="c")
        with open(self.path, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
        del lines[1]                       # drop middle record
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        res = verify(self.path)
        self.assertFalse(res["ok"])

    def test_append_is_idempotent_across_instances(self):
        Journal(self.path).append(kind="a")
        Journal(self.path).append(kind="b")   # fresh instance continues chain
        res = verify(self.path)
        self.assertTrue(res["ok"])
        self.assertEqual(res["records"], 2)

    def test_record_shape(self):
        rec = Journal(self.path).append(kind="shrink", params={"profile": "safe"})
        self.assertIn("hash", rec)
        self.assertIn("prev_hash", rec)
        self.assertIn("ts", rec)
        self.assertEqual(rec["seq"], 1)


if __name__ == "__main__":
    unittest.main()
