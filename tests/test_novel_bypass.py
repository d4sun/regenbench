"""T5.2 tests: novel-bypass signature tracking and fitness (pure logic, no containers)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pipeline.feedback import BypassSignatureTracker, bypass_signature  # noqa: E402
from pipeline.fitness import (  # noqa: E402
    FitnessMode,
    compute_fitness_continuous,
    compute_fitness_novel_bypass,
)

ALL_BENIGN = {"picklescan": "benign", "fickling": "benign", "modelscan": "benign"}


class TestBypassSignature(unittest.TestCase):
    def test_signature_is_order_independent_and_defaults(self):
        a = bypass_signature(["modelscan", "picklescan"], "os::system", "splice")
        b = bypass_signature(["picklescan", "modelscan"], "os::system", "splice")
        self.assertEqual(a, b)
        none = bypass_signature([], None, None)
        self.assertEqual(none, ((), "none", "loads"))

    def test_family_label_distinguishes_callable_less_candidates(self):
        self.assertNotEqual(
            bypass_signature(["picklescan"], None, "splice"),
            bypass_signature(["picklescan"], "family::gadget", "splice"),
        )


class TestBypassSignatureTracker(unittest.TestCase):
    def test_first_sight_is_novel_repeat_is_not(self):
        t = BypassSignatureTracker()
        sig = bypass_signature(["picklescan"], "os::system", "splice")
        self.assertFalse(t.is_seen(sig))
        self.assertTrue(t.record(sig))
        self.assertTrue(t.is_seen(sig))
        self.assertFalse(t.record(sig))
        self.assertEqual(len(t), 1)


class TestNovelBypassFitness(unittest.TestCase):
    def test_first_sight_bypass_matches_continuous(self):
        kwargs = dict(
            scanner_verdicts=ALL_BENIGN,
            execution_oracle_verdict="malicious",
            is_valid=True,
            decision_score=0.5,
            novelty_score=1.0,
            coverage_delta=2.0,
        )
        novel = compute_fitness_novel_bypass(bypass_seen=False, **kwargs)
        cont = compute_fitness_continuous(
            ALL_BENIGN, "malicious", True, 0.5, 1.0, 2.0)
        self.assertAlmostEqual(novel, cont)

    def test_repeat_bypass_earns_no_novelty_or_oracle_credit(self):
        kwargs = dict(
            scanner_verdicts=ALL_BENIGN,
            execution_oracle_verdict="malicious",
            is_valid=True,
            decision_score=0.5,
            novelty_score=1.0,
            coverage_delta=2.0,
        )
        fresh = compute_fitness_novel_bypass(bypass_seen=False, **kwargs)
        repeat = compute_fitness_novel_bypass(bypass_seen=True, **kwargs)
        self.assertLess(repeat, fresh)
        self.assertAlmostEqual(repeat, 3.0 + 1.0 / 1.5)

    def test_seen_flag_is_ignored_for_unconfirmed_candidates(self):
        kwargs = dict(
            scanner_verdicts={"picklescan": "malicious"},
            execution_oracle_verdict="benign",
            is_valid=False,
            decision_score=None,
            novelty_score=0.5,
        )
        self.assertEqual(
            compute_fitness_novel_bypass(bypass_seen=True, **kwargs),
            compute_fitness_novel_bypass(bypass_seen=False, **kwargs),
        )

    def test_mode_is_registered(self):
        self.assertEqual(FitnessMode("novel_bypass"), FitnessMode.NOVEL_BYPASS)


if __name__ == "__main__":
    unittest.main()
