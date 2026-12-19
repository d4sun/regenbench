"""T7 payload-library tests: stdlib only, no container runtime."""

from __future__ import annotations

import os
import random
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pipeline import payloads  # noqa: E402


class TestPayloadLibrary(unittest.TestCase):
    def test_catalog_has_four_representative_behaviours(self):
        self.assertEqual(set(payloads.payload_kinds()),
                         {"sentinel_write", "local_exfil", "env_read",
                          "staged_delay"})

    def test_all_payloads_compile_and_reference_trigger(self):
        for kind in payloads.PAYLOAD_KINDS:
            code = payloads.build_payload_code(kind, "/tmp/trigger_x.txt")
            compile(code, f"<{kind}>", "exec")
            self.assertIn("/tmp/trigger_x.txt", code)
            self.assertNotIn("\n", code, "must work through system() wrapper")

    def test_unknown_kind_rejected(self):
        with self.assertRaises(ValueError):
            payloads.build_payload_code("nope", "/tmp/t")

    def test_sentinel_env_and_exfil_write_trigger_in_sandbox(self):
        with tempfile.TemporaryDirectory() as d:
            for kind in ("sentinel_write", "env_read", "local_exfil"):
                trigger = os.path.join(d, f"trigger_{kind}.txt")
                sink = os.path.join(d, "sink.log")
                code = payloads.build_payload_code(
                    kind, trigger, sink_file=sink)
                # Payloads are our own sandbox-safe one-liners; executing them
                # against a temporary path only writes the trigger/sink files.
                exec(compile(code, f"<{kind}>", "exec"), {})
                self.assertTrue(os.path.exists(trigger), kind)
                if kind == "local_exfil":
                    self.assertTrue(os.path.exists(sink))
                    self.assertIn("exfil:", Path(trigger).read_text())

    def test_staged_delay_exercises_and_documents_five_second_window(self):
        # Default staged delay fits inside the oracle's 5s poll window.
        code = payloads.build_payload_code("staged_delay", "/tmp/t")
        self.assertIn("time.sleep(1.5)", code)
        self.assertLess(payloads.STAGED_DELAY_SECONDS,
                        payloads.ORACLE_TRIGGER_WINDOW_SECONDS)
        # A delay beyond the fixed window is constructible and explicitly
        # exceeds the documented limit (would be a false negative).
        slow = payloads.build_payload_code("staged_delay", "/tmp/t", delay=6.0)
        self.assertIn("time.sleep(6.0)", slow)
        self.assertGreater(6.0, payloads.ORACLE_TRIGGER_WINDOW_SECONDS)

    def test_choose_payload_is_deterministic_for_seed(self):
        a = payloads.choose_payload(random.Random(42), "/tmp/t.txt")
        b = payloads.choose_payload(random.Random(42), "/tmp/t.txt")
        self.assertEqual(a, b)
        self.assertIn(a[0], payloads.PAYLOAD_KINDS)


if __name__ == "__main__":
    unittest.main()
