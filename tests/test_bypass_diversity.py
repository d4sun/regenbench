"""T5.3 regression tests: bypass-diversity headline (entropy + distinct families).

RQ1 leads with how diverse the confirmed bypasses are (distinct families,
callables, signatures and family Shannon entropy) alongside generation family
entropy, not only with a single pooled evasion rate.
"""

from __future__ import annotations

import math
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pipeline import db  # noqa: E402
from scripts import generate_evaluation_report  # noqa: E402


def _add_candidate(path: Path, cid: str, *, family: str, callable_name: str,
                   transport: str, is_valid: bool, panel_verdict: str) -> None:
    db.log_candidate(
        str(path), cid, str(path.parent / f"{cid}.pt"), "mutant",
        round_num=1, run_id="guided-r1", campaign_type="guided",
        mutation_template=family, callables_used=callable_name,
    )
    for scanner in ("picklescan", "modelscan"):
        db.log_panel_result(str(path), cid, scanner, panel_verdict, 0, [], 0.0)
    db.log_fitness(str(path), cid, 1.0, is_valid, transport=transport)


def _make_db(path: Path) -> None:
    db.init_db(str(path))
    # Confirmed bypasses: A x2 (same signature), B x1 (different family+callable).
    _add_candidate(path, "c1", family="shadowpickle_pypi_injected",
                   callable_name="family::pypi_injected", transport="splice",
                   is_valid=True, panel_verdict="benign")
    _add_candidate(path, "c2", family="shadowpickle_pypi_injected",
                   callable_name="family::pypi_injected", transport="splice",
                   is_valid=True, panel_verdict="benign")
    _add_candidate(path, "c3", family="inject_payload_into_torch",
                   callable_name="IPython.utils.process::system", transport="splice",
                   is_valid=True, panel_verdict="benign")
    # Valid but detected by the panel: not a bypass, still generation diversity.
    _add_candidate(path, "c4", family="shadowpickle_external",
                   callable_name="subprocess::run", transport="loads",
                   is_valid=True, panel_verdict="malicious")
    # Panel all-benign but execution not confirmed: not a bypass, not valid.
    _add_candidate(path, "c5", family="shadowpickle_overwritten",
                   callable_name="os::system", transport="splice",
                   is_valid=False, panel_verdict="benign")


class TestBypassDiversity(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.db_path = self.tmp / "campaign.db"
        _make_db(self.db_path)

    def test_query_counts_distinct_families_callables_signatures_and_entropy(self):
        d = generate_evaluation_report.query_bypass_diversity(str(self.db_path))
        self.assertEqual(d["total"], 3)
        self.assertEqual(d["distinct_families"], 2)
        self.assertEqual(d["distinct_callables"], 2)
        self.assertEqual(d["distinct_signatures"], 2)
        expected = -(2 / 3 * math.log(2 / 3) + 1 / 3 * math.log(1 / 3))
        self.assertAlmostEqual(d["entropy"], expected, places=6)
        self.assertEqual(d["family_counts"], {
            "shadowpickle_pypi_injected": 2,
            "inject_payload_into_torch": 1,
        })

    def test_generation_entropy_is_reported_alongside_bypass_entropy(self):
        d = generate_evaluation_report.query_bypass_diversity(str(self.db_path))
        gen = d["generation"]
        self.assertEqual(gen["total"], 4)  # valid candidates only
        self.assertEqual(gen["distinct_families"], 3)
        expected = -(0.5 * math.log(0.5) + 0.25 * math.log(0.25) * 2)
        self.assertAlmostEqual(gen["entropy"], expected, places=6)

    def test_report_leads_rq1_with_bypass_diversity(self):
        feedback = self.tmp / "feedback.db"
        fixed = self.tmp / "fixed.db"
        db.init_db(str(feedback))
        db.init_db(str(fixed))
        out = self.tmp / "evaluation-report.md"
        generate_evaluation_report.main([
            "--db", str(self.db_path),
            "--feedback-off-db", str(feedback),
            "--shadowpickle-db", str(fixed),
            "--out", str(out),
        ])
        text = out.read_text()
        self.assertIn("### Bypass Diversity (lead RQ1 metric)", text)
        self.assertIn("2 distinct families", text)
        self.assertIn("2 distinct evading callables", text)
        self.assertIn("2 distinct (family, callable, transport) signatures", text)
        self.assertIn("Bypass family Shannon entropy:", text)
        self.assertIn("generation family entropy:", text)

    def test_missing_db_returns_empty(self):
        d = generate_evaluation_report.query_bypass_diversity(str(self.tmp / "nope.db"))
        self.assertEqual(d["total"], 0)
        self.assertEqual(d["distinct_families"], 0)
        self.assertEqual(d["entropy"], 0.0)


if __name__ == "__main__":
    unittest.main()
