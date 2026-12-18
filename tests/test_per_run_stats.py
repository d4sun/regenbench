"""T4/WS2 regression tests: per-run statistics (Klees et al. unit of analysis).

The campaign replicate (run_id) is the unit of analysis, not the candidate.
Guided-vs-unguided claims use Mann-Whitney U over per-run confirmed-bypass
yields with n_runs, median and IQR; pooled candidate-level z/Fisher is kept
only as a descriptive side note. Q_first also uses Mann-Whitney over per-run
values. A box plot is emitted from the same per-run data.
"""

from __future__ import annotations

import math
import sqlite3
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pipeline import db  # noqa: E402
from scripts import generate_evaluation_report  # noqa: E402
from scripts.run_evaluation_suite import (  # noqa: E402
    compare_per_run_yield,
    format_median_iqr,
    mann_whitney_u,
    median_iqr,
    query_bypass_queries,
    query_run_evasion,
    render_per_run_boxplot_svg,
    summarize_per_run_yield,
    summarize_q_first,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_campaign_db(path: Path, specs: list[dict]) -> None:
    """Create a campaign DB with one row per listed replicate.

    Each spec: {"run_id", "type", "rep", "valid", "confirmed"} where the
    remaining valid candidates are deterministic benign non-bypasses.
    """
    db.init_db(str(path))
    for spec in specs:
        run_id = spec["run_id"]
        ctype = spec["type"]
        rep = spec["rep"]
        valid = spec["valid"]
        confirmed = spec["confirmed"]
        db.log_campaign_run(
            str(path), run_id, ctype, rep, "/tmp/base.pt",
            max(valid, 1), 2,
        )
        for i in range(max(valid, 1)):
            cid = f"{run_id}-c{i}"
            filepath = str(path.parent / f"{cid}.pt")
            db.log_candidate(
                str(path), cid, filepath, "mutant",
                round_num=1, run_id=run_id, campaign_type=ctype,
                mutation_template="pypi_injected",
            )
            # First `confirmed` candidates execute and evade the whole panel;
            # the rest are valid but detected by the panel (so not bypasses).
            if valid > 0 and i < confirmed:
                verdict = "benign"
            else:
                verdict = "malicious"
            for scanner in ("picklescan", "modelscan"):
                db.log_panel_result(
                    str(path), cid, scanner, verdict, 0, [], 0.0
                )
            db.log_fitness(str(path), cid, 1.0, True)


class TestMedianIQR(unittest.TestCase):
    def test_percentiles_match_inclusive_linear_interpolation(self):
        summary = median_iqr([1, 2, 3, 4])
        self.assertAlmostEqual(summary["median"], 2.5)
        self.assertAlmostEqual(summary["q1"], 1.75)
        self.assertAlmostEqual(summary["q3"], 3.25)
        self.assertAlmostEqual(summary["iqr"], 1.5)

    def test_single_and_empty_samples(self):
        one = median_iqr([42.0])
        self.assertEqual(one["median"], 42.0)
        self.assertEqual(one["iqr"], 0.0)
        empty = median_iqr([])
        self.assertIsNone(empty["median"])
        self.assertIsNone(empty["iqr"])


class TestMannWhitneyU(unittest.TestCase):
    def test_exact_small_sample_separated_groups(self):
        # U=0 with n=3 vs 3: only two of C(6,3)=20 allocations are as extreme.
        res = mann_whitney_u([1, 2, 3], [4, 5, 6])
        self.assertAlmostEqual(res["u_a"], 0.0)
        self.assertAlmostEqual(res["u_b"], 9.0)
        self.assertAlmostEqual(res["p_value"], 0.1)
        self.assertIsNotNone(res["method"])

    def test_symmetry_and_tie_fallback(self):
        a = [10, 20, 20, 30, 40]
        b = [20, 30, 30, 40, 50]
        ab = mann_whitney_u(a, b)
        ba = mann_whitney_u(b, a)
        self.assertAlmostEqual(ab["p_value"], ba["p_value"])
        self.assertAlmostEqual(ab["u_a"], ba["u_b"])
        self.assertTrue(0.0 <= ab["p_value"] <= 1.0)
        self.assertIsNotNone(ab["method"])

    def test_identical_values_and_missing_group_are_not_fabricated(self):
        same = mann_whitney_u([5, 5, 5], [5, 5, 5])
        self.assertIsNone(same["p_value"])
        self.assertIn("not computed", same["note"])
        empty = mann_whitney_u([], [1, 2])
        self.assertIsNone(empty["p_value"])
        self.assertIn("not computed", empty["note"])


class TestPerRunYield(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.db_path = self.tmp / "campaign.db"

    def test_unit_is_run_not_candidate(self):
        # Guided replicates are heterogeneous (0%, 50%, 100%); unguided are
        # all 0%. The pooled candidate yield (30/70=42.9%) differs from the
        # median per-run yield (50%); the report must use the latter.
        specs = [
            {"run_id": "guided-r1", "type": "guided", "rep": 1,
             "valid": 20, "confirmed": 0},
            {"run_id": "guided-r2", "type": "guided", "rep": 2,
             "valid": 20, "confirmed": 10},
            {"run_id": "guided-r3", "type": "guided", "rep": 3,
             "valid": 20, "confirmed": 20},
            {"run_id": "unguided-r1", "type": "unguided", "rep": 1,
             "valid": 10, "confirmed": 0},
            {"run_id": "unguided-r2", "type": "unguided", "rep": 2,
             "valid": 10, "confirmed": 0},
            {"run_id": "unguided-r3", "type": "unguided", "rep": 3,
             "valid": 10, "confirmed": 0},
        ]
        _make_campaign_db(self.db_path, specs)
        run_rows = query_run_evasion(str(self.db_path))
        self.assertEqual(len(run_rows), 6)

        guided = summarize_per_run_yield(run_rows, "guided")
        self.assertEqual(guided["n_runs"], 3)
        self.assertEqual(guided["rates_pct"], [0.0, 50.0, 100.0])
        self.assertEqual(guided["median"], 50.0)
        self.assertAlmostEqual(guided["iqr"], 50.0)

        comp = compare_per_run_yield(run_rows)
        self.assertEqual(comp["guided"]["n_runs"], 3)
        self.assertEqual(comp["unguided"]["n_runs"], 3)
        self.assertEqual(comp["test"]["n_a"], 3)
        self.assertEqual(comp["test"]["n_b"], 3)
        self.assertIsNotNone(comp["test"]["p_value"])
        self.assertIn("mann", comp["test"]["method"].lower())
        text = format_median_iqr(comp["guided"])
        self.assertIn("n_runs=3", text)
        self.assertIn("median=50.0%", text)
        self.assertIn("IQR", text)

    def test_q_first_summary_uses_per_run_values(self):
        bypass_q = query_bypass_queries(str(self.db_path))
        # The DB has no campaign_runs rows yet -> empty summaries are explicit.
        summary = summarize_q_first(bypass_q, "guided")
        self.assertEqual(summary["n_runs"], 0)
        self.assertIsNone(summary["median"])
        self.assertIn("no valid per-run", format_median_iqr(summary))

    def test_boxplot_is_valid_svg_with_both_arms(self):
        comp = {
            "guided": {"n_runs": 3, "rates_pct": [0.0, 50.0, 100.0],
                       "median": 50.0, "q1": 25.0, "q3": 75.0, "iqr": 50.0},
            "unguided": {"n_runs": 3, "rates_pct": [0.0, 0.0, 0.0],
                         "median": 0.0, "q1": 0.0, "q3": 0.0, "iqr": 0.0},
        }
        out = self.tmp / "images" / "per-run-yield.svg"
        render_per_run_boxplot_svg(comp, str(out))
        self.assertTrue(out.exists())
        root = ET.parse(out).getroot()
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
        text = out.read_text()
        self.assertIn("Guided", text)
        self.assertIn("Unguided", text)
        self.assertIn("n_runs=3", text)
        self.assertIn("median=50.0%", text)


class TestConfigReplicates(unittest.TestCase):
    def test_main_tier_has_at_least_five_distinct_seed_replicates_per_arm(self):
        import yaml

        cfg = yaml.safe_load(
            (REPO_ROOT / "config" / "campaign_config.yaml").read_text()
        )
        main = cfg["tiers"]["main"]
        self.assertGreaterEqual(main["campaign_replicates"], 5)
        guided = main["guided_seeds"]
        unguided = main["unguided_seeds"]
        self.assertGreaterEqual(len(guided), main["campaign_replicates"])
        self.assertGreaterEqual(len(unguided), main["campaign_replicates"])
        self.assertEqual(len(guided), len(set(guided)))
        self.assertEqual(len(unguided), len(set(unguided)))
        self.assertTrue(set(guided).isdisjoint(set(unguided)))


class TestReportUsesPerRunStats(unittest.TestCase):
    def test_generated_report_headlines_per_run_median_iqr_and_plot(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            campaign = tmp_path / "campaign.db"
            specs = []
            for i, confirmed in enumerate((2, 4, 6), start=1):
                specs.append(
                    {"run_id": f"guided-r{i}", "type": "guided", "rep": i,
                     "valid": 10, "confirmed": confirmed}
                )
            for i in range(1, 4):
                specs.append(
                    {"run_id": f"unguided-r{i}", "type": "unguided", "rep": i,
                     "valid": 10, "confirmed": 0}
                )
            _make_campaign_db(campaign, specs)
            feedback = tmp_path / "feedback.db"
            _make_campaign_db(feedback, [])
            fixed = tmp_path / "fixed.db"
            _make_campaign_db(fixed, [])

            out = tmp_path / "evaluation-report.md"
            generate_evaluation_report.main([
                "--db", str(campaign),
                "--feedback-off-db", str(feedback),
                "--shadowpickle-db", str(fixed),
                "--out", str(out),
            ])
            text = out.read_text()
            self.assertIn("unit = run", text)
            self.assertIn("n_runs=3", text)
            self.assertIn("IQR", text)
            self.assertIn("Mann-Whitney", text)
            self.assertIn("median=40.0%", text)  # guided 20/40/60 -> 40
            self.assertIn("median=0.0%", text)   # unguided 0/0/0 -> 0
            # Pooled z/Fisher must not be the headline; only a descriptive note.
            self.assertIn("descriptive only", text)
            self.assertIn("not used for inference", text)
            self.assertNotIn("Fisher's exact p =", text)
            plot = tmp_path / "images" / "per-run-yield.svg"
            self.assertTrue(plot.exists())
            self.assertEqual(
                ET.parse(plot).getroot().tag,
                "{http://www.w3.org/2000/svg}svg",
            )
            self.assertIn("per-run-yield.svg", text)


if __name__ == "__main__":
    unittest.main()
