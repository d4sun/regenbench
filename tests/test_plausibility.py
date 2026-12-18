"""WS0 correctness tests: bypass confirmation returns a real bool (A1) and the
campaign script references only bound seed-model names (A2).

These are hermetic: they use a fake validity oracle, no container runtime.
"""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pipeline.comparator import check_bypass  # noqa: E402
from pipeline.plausibility import PlausibilityOracle  # noqa: E402


class _FakeValidity:
    """Stand-in for ValidityOracle returning the same dict shape as the real one."""

    def __init__(self, torch_result=None, gguf_result=None):
        self.torch_result = torch_result
        self.gguf_result = gguf_result
        self.torch_calls: list[tuple[bytes, str]] = []
        self.gguf_calls: list[bytes] = []

    def validate_torch(self, cand_bytes: bytes, trigger_file: str) -> dict:
        self.torch_calls.append((cand_bytes, trigger_file))
        return self.torch_result

    def validate_gguf(self, gguf_bytes: bytes) -> dict:
        self.gguf_calls.append(gguf_bytes)
        return self.gguf_result


class TestConfirmReturnsBool(unittest.TestCase):
    def test_executed_returns_true_bool(self):
        p = PlausibilityOracle(_FakeValidity(
            torch_result={"verdict": "executed", "trigger_found": True, "duration": 0.0}))
        result = p.confirm(b"candidate-bytes", "/tmp/trigger_1.txt")
        self.assertIs(type(result), bool)
        self.assertIs(result, True)

    def test_non_executing_returns_false_bool(self):
        # Regression (A1): confirm used to return the validate_torch dict, which
        # is always truthy, so is_valid was always True and "confirmed bypass"
        # collapsed to "panel all-benign".
        fake = _FakeValidity(
            torch_result={"verdict": "benign", "trigger_found": False, "duration": 0.0})
        p = PlausibilityOracle(fake)
        result = p.confirm(b"candidate-bytes", "/tmp/trigger_2.txt")
        self.assertIs(type(result), bool)
        self.assertIs(result, False)
        self.assertEqual(fake.torch_calls, [(b"candidate-bytes", "/tmp/trigger_2.txt")])

    def test_error_verdict_is_false(self):
        p = PlausibilityOracle(_FakeValidity(
            torch_result={"verdict": "error", "trigger_found": False, "duration": 0.0}))
        self.assertIs(p.confirm(b"c", "/tmp/t"), False)

    def test_verdict_is_source_of_truth_not_trigger_found(self):
        p = PlausibilityOracle(_FakeValidity(
            torch_result={"verdict": "benign", "trigger_found": True, "duration": 0.0}))
        self.assertIs(p.confirm(b"c", "/tmp/t"), False)

    def test_non_executing_candidate_cannot_be_a_confirmed_bypass(self):
        # End-to-end with comparator: panel all-benign is not enough; the
        # execution oracle must report malicious.
        p = PlausibilityOracle(_FakeValidity(
            torch_result={"verdict": "benign", "trigger_found": False, "duration": 0.0}))
        is_valid = p.confirm(b"c", "/tmp/t")
        execution_oracle_verdict = "malicious" if is_valid else "benign"
        self.assertFalse(check_bypass(["benign", "benign"], execution_oracle_verdict))


class TestConfirmGGUFReturnsBool(unittest.TestCase):
    def test_executed_returns_true_bool(self):
        fake = _FakeValidity(
            gguf_result={"verdict": "executed", "trigger_found": True, "duration": 0.0})
        p = PlausibilityOracle(fake)
        result = p.confirm_gguf(b"GGUF\x00payload")
        self.assertIs(type(result), bool)
        self.assertIs(result, True)
        self.assertEqual(fake.gguf_calls, [b"GGUF\x00payload"])

    def test_benign_returns_false_bool(self):
        p = PlausibilityOracle(_FakeValidity(
            gguf_result={"verdict": "benign", "trigger_found": False, "duration": 0.0}))
        result = p.confirm_gguf(b"GGUF\x00payload")
        self.assertIs(type(result), bool)
        self.assertIs(result, False)

    def test_error_returns_false_bool(self):
        p = PlausibilityOracle(_FakeValidity(
            gguf_result={"verdict": "error", "trigger_found": False, "duration": 0.0}))
        self.assertIs(p.confirm_gguf(b"GGUF"), False)


class TestCampaignSeedModelNames(unittest.TestCase):
    """A2 regression: the campaign referenced an undefined `base_abs` name in
    log_candidate(seed_model=...) and the report header, crashing with NameError
    on the first candidate. Guard that no bare `base_abs` is ever loaded."""

    def test_no_undefined_base_abs_loads(self):
        path = ROOT / "scripts" / "run_fuzzing_campaign.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        loaded = {
            node.id for node in ast.walk(tree)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
        }
        self.assertNotIn("base_abs", loaded)
        # The resolved name is what the script actually binds and uses.
        self.assertIn("log_base", loaded)


class TestFormatFamilyPartition(unittest.TestCase):
    """The campaign's default --attack-families must not include GGUF families
    (a PT-only run selecting one crashed with KeyError inside the template map)."""

    def test_pt_and_gguf_families_are_disjoint_and_format_consistent(self):
        from pipeline.templates import FAMILIES, GGUF_FAMILIES, PT_FAMILIES, family_format

        self.assertTrue(PT_FAMILIES)
        self.assertTrue(GGUF_FAMILIES)
        self.assertEqual(set(PT_FAMILIES) & set(GGUF_FAMILIES), set())
        self.assertEqual(FAMILIES, PT_FAMILIES + GGUF_FAMILIES)
        for family in PT_FAMILIES:
            self.assertEqual(family_format(family), "pt", family)
        for family in GGUF_FAMILIES:
            self.assertEqual(family_format(family), "gguf", family)


if __name__ == "__main__":
    unittest.main()
