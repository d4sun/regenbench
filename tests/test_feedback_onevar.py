"""T5.1 one-variable ablation script tests (pure stdlib, no Docker)."""

from __future__ import annotations

import argparse
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import run_feedback_onevar_ablation as ab  # noqa: E402


def _args(tmp_db: str) -> argparse.Namespace:
    return argparse.Namespace(
        db=tmp_db, backend="docker", rounds=2, candidates_per_round=5,
        seed_corpus_dir="real_benign_corpus/all", seed_cluster="text-generation",
        base_checkpoint="ci/corpus/torch/benign/benign.pt",
        attack_families="gadget,external",
        fitness_mode="oracle_aware", family_quota_min_pct=0.15,
        family_quota_max_frac=0.40, entropy_target=1.5, timeout=120,
        validity_timeout=20, workers=4,
    )


class TestFeedbackOneVarAblation(unittest.TestCase):
    def test_arms_differ_only_in_mode_and_replicate(self):
        common = ab.build_common_args(_args("/tmp/ignored.db"))
        guided = ab.campaign_command(common, "guided", 1)
        unguided = ab.campaign_command(common, "unguided", 1)
        self.assertEqual(len(guided), len(unguided))
        diffs = [(a, b) for a, b in zip(guided, unguided) if a != b]
        self.assertEqual(diffs, [("guided", "unguided")])

        # Exact single-variable ablation flag present in both arms.
        self.assertIn("--ablation", common)
        self.assertEqual(common[common.index("--ablation") + 1], "feedback_only")

    def test_seed_corpus_and_base_checkpoint_are_mutually_exclusive_paths(self):
        common = ab.build_common_args(_args("/tmp/ignored.db"))
        self.assertIn("--seed-corpus-dir", common)
        self.assertNotIn("--base-checkpoint", common)

        args = _args("/tmp/ignored.db")
        args.seed_corpus_dir = ""
        common = ab.build_common_args(args)
        self.assertIn("--base-checkpoint", common)
        self.assertNotIn("--seed-corpus-dir", common)

    def test_report_writes_arm_medians_and_test(self):
        args = argparse.Namespace(replicates=3, rounds=5,
                                  candidates_per_round=10, base_seed=7000)
        runs = [
            {"run_id": "guided-pt-r1", "campaign_type": "guided",
             "replicate_num": 1, "total_candidates": 50,
             "valid_candidates": 40, "confirmed": 12},
            {"run_id": "guided-pt-r2", "campaign_type": "guided",
             "replicate_num": 2, "total_candidates": 50,
             "valid_candidates": 40, "confirmed": 10},
            {"run_id": "unguided-pt-r1", "campaign_type": "unguided",
             "replicate_num": 1, "total_candidates": 50,
             "valid_candidates": 40, "confirmed": 4},
            {"run_id": "unguided-pt-r2", "campaign_type": "unguided",
             "replicate_num": 2, "total_candidates": 50,
             "valid_candidates": 40, "confirmed": 5},
        ]
        comp = {
            "guided": {"runs": [r for r in runs if r["campaign_type"] == "guided"],
                       "n_runs": 2, "median": 27.5, "q1": 25.0, "q3": 30.0,
                       "iqr": 5.0},
            "unguided": {"runs": [r for r in runs if r["campaign_type"] == "unguided"],
                         "n_runs": 2, "median": 11.25, "q1": 10.0, "q3": 12.5,
                         "iqr": 2.5},
            "test": {"u_a": 4.0, "u_b": 0.0, "u_min": 0.0, "p_value": 0.333,
                     "method": "exact Mann-Whitney U"},
        }
        with tempfile.TemporaryDirectory() as d:
            out = str(Path(d) / "report.md")
            ab.write_report(out, "/tmp/x.db", args, runs, comp)
            text = Path(out).read_text()
        self.assertIn("guided-pt-r1", text)
        self.assertIn("unguided-pt-r2", text)
        self.assertIn("27.5%", text)
        self.assertIn("Mann-Whitney", text)
        self.assertIn("feedback_only", text)


if __name__ == "__main__":
    unittest.main()
