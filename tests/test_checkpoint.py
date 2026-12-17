"""Tests for pipeline.checkpoint: resume-after-failure bookkeeping for per-model runs."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pipeline import checkpoint  # noqa: E402


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "run.partial.jsonl")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_missing_file_loads_empty(self):
        self.assertEqual(checkpoint.load(self.path), {})

    def test_append_then_load_round_trips_records(self):
        checkpoint.append(self.path, "pt:aaa", {"verdict": "benign", "decision_score": 0.5})
        checkpoint.append(self.path, "gguf:bbb", {"verdict": "error", "decision_score": None})
        done = checkpoint.load(self.path)
        self.assertEqual(set(done), {"pt:aaa", "gguf:bbb"})
        self.assertEqual(checkpoint.strip_key(done["pt:aaa"]),
                         {"verdict": "benign", "decision_score": 0.5})

    def test_torn_last_line_is_ignored_so_the_item_is_redone(self):
        checkpoint.append(self.path, "pt:aaa", {"verdict": "benign"})
        with open(self.path, "a") as f:
            f.write('{"_key": "pt:bbb", "verdict": "beni')  # killed mid-write
        done = checkpoint.load(self.path)
        self.assertEqual(set(done), {"pt:aaa"})

    def test_later_record_for_a_key_replaces_an_earlier_one(self):
        # A failed (errored) item is recorded, then retried and recorded again.
        checkpoint.append(self.path, "pt:aaa", {"verdict": "error"})
        checkpoint.append(self.path, "pt:aaa", {"verdict": "benign"})
        self.assertEqual(checkpoint.load(self.path)["pt:aaa"]["verdict"], "benign")

    def test_discard_removes_the_file(self):
        checkpoint.append(self.path, "pt:aaa", {"verdict": "benign"})
        checkpoint.discard(self.path)
        self.assertFalse(os.path.exists(self.path))
        checkpoint.discard(self.path)  # idempotent


if __name__ == "__main__":
    unittest.main()
