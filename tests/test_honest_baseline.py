"""T3/WS1 regression tests: honest baseline naming + fixed-artifact ShadowPickle.

Three distinct, correctly-labelled quantities must never be conflated:

* ReGenBench fuzzing (coverage-guided generation, campaign DB)
* Feedback-off ablation (RQ2 control: ReGenBench's own generator with feedback
  disabled; NOT ShadowPickle)
* Real ShadowPickle (published evasion rate 63%, cited explicitly) plus the
  deterministic fixed-artifact reproduction of its three published attacks.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pipeline import db  # noqa: E402
from pipeline.shadowpickle_baseline import (  # noqa: E402
    DEFAULT_ARTIFACTS_DIR,
    DEFAULT_BASE_CHECKPOINT,
    SHADOWPICKLE_FIXED_FAMILIES,
    SHADOWPICKLE_FIXED_SPECS,
    build_fixed_artifacts,
    load_fixed_artifacts,
    load_manifest,
    write_fixed_artifacts,
)
from scripts import build_shadowpickle_fixed, generate_evaluation_report  # noqa: E402
from scripts import run_feedback_off_ablation, run_shadowpickle_baseline  # noqa: E402
from scripts.run_evaluation_suite import (  # noqa: E402
    PUBLISHED_SHADOWPICKLE_EVASION_PCT,
    baseline_three_number_lines,
    query_baseline_stats,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
COMMITTED_ARTIFACTS = REPO_ROOT / DEFAULT_ARTIFACTS_DIR
BENIGN_SEED = REPO_ROOT / DEFAULT_BASE_CHECKPOINT


class TestFixedShadowPickleArtifacts(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.benign = BENIGN_SEED.read_bytes()

    def test_exactly_the_three_published_attacks(self):
        self.assertEqual(
            SHADOWPICKLE_FIXED_FAMILIES,
            ("pypi_injected", "external", "overwritten"),
        )
        self.assertEqual(
            [s["published_attack"] for s in SHADOWPICKLE_FIXED_SPECS],
            ["PyPI Injected", "External Module", "Overwritten Module"],
        )
        self.assertNotIn("gadget", SHADOWPICKLE_FIXED_FAMILIES)
        self.assertNotIn("indirect_chain", SHADOWPICKLE_FIXED_FAMILIES)

    def test_committed_artifacts_match_deterministic_rebuild(self):
        manifest, entries = load_fixed_artifacts(str(COMMITTED_ARTIFACTS), verify=True)
        self.assertEqual(len(entries), 3)
        self.assertEqual(
            tuple(e["family"] for e in entries),
            SHADOWPICKLE_FIXED_FAMILIES,
        )
        rebuilt = build_fixed_artifacts(self.benign)
        for entry in entries:
            self.assertEqual(entry["bytes"], rebuilt[entry["filename"]])
        self.assertEqual(build_shadowpickle_fixed.main(["--check"]), 0)
        self.assertEqual(manifest["schema_version"], 1)

    def test_write_twice_is_byte_identical_and_manifest_stable(self):
        first = self.tmp / "first"
        second = self.tmp / "second"
        m1 = write_fixed_artifacts(str(first), self.benign)
        m2 = write_fixed_artifacts(str(second), self.benign)
        self.assertEqual(m1, m2)
        for item in m1["artifacts"]:
            self.assertEqual(
                (first / item["filename"]).read_bytes(),
                (second / item["filename"]).read_bytes(),
            )
        self.assertEqual(
            (first / "manifest.json").read_bytes(),
            (second / "manifest.json").read_bytes(),
        )

    def test_loader_rejects_hash_mismatch_and_wrong_family_set(self):
        work = self.tmp / "fixed"
        write_fixed_artifacts(str(work), self.benign)
        manifest = load_manifest(str(work))

        tampered_hash = json.loads(json.dumps(manifest))
        tampered_hash["artifacts"][0]["sha256"] = "0" * 64
        (work / "manifest.json").write_text(json.dumps(tampered_hash))
        with self.assertRaises(ValueError):
            load_fixed_artifacts(str(work), verify=True)

        # Restore a valid manifest, then drop a family: only the 3 published
        # attacks are allowed in the fixed baseline.
        (work / "manifest.json").write_text(json.dumps(manifest))
        missing_family = json.loads(json.dumps(manifest))
        missing_family["artifacts"] = missing_family["artifacts"][:-1]
        (work / "manifest.json").write_text(json.dumps(missing_family))
        with self.assertRaises(ValueError):
            load_fixed_artifacts(str(work), verify=True)


class TestBaselineNamingAndCampaignTypes(unittest.TestCase):
    def test_feedback_off_ablation_is_rq2_control_not_shadowpickle(self):
        self.assertEqual(
            run_feedback_off_ablation.CAMPAIGN_TYPE,
            "feedback_off_ablation",
        )
        self.assertEqual(
            run_feedback_off_ablation.DEFAULT_DB,
            "data/regenbench_feedback_off.db",
        )
        self.assertEqual(
            run_feedback_off_ablation.FEEDBACK_OFF_FAMILIES,
            ("overwritten", "external", "indirect_chain", "pypi_injected"),
        )
        doc = (run_feedback_off_ablation.__doc__ or "").lower()
        self.assertIn("is **not** the shadowpickle baseline", doc)
        self.assertNotEqual(
            run_feedback_off_ablation.DEFAULT_DB,
            run_shadowpickle_baseline.DEFAULT_DB,
        )

    def test_fixed_shadowpickle_baseline_is_distinct_and_cites_63(self):
        self.assertEqual(
            run_shadowpickle_baseline.CAMPAIGN_TYPE,
            "shadowpickle_fixed_baseline",
        )
        self.assertEqual(
            run_shadowpickle_baseline.DEFAULT_DB,
            "data/regenbench_shadowpickle_fixed.db",
        )
        self.assertEqual(PUBLISHED_SHADOWPICKLE_EVASION_PCT, 63.0)
        self.assertEqual(
            run_shadowpickle_baseline.PUBLISHED_SHADOWPICKLE_EVASION_PCT,
            63.0,
        )
        doc = (run_shadowpickle_baseline.__doc__ or "").lower()
        self.assertIn("feedback-off ablation", doc)
        self.assertIn("63%", doc)


class TestReportBaselineLabels(unittest.TestCase):
    def _feedback_off(self) -> dict:
        return {
            "has_data": True,
            "confirmed_bypasses": 20,
            "valid_candidates": 80,
            "total_candidates": 80,
            "bypass_rate": 25.0,
            "scanner_stats": {
                "picklescan": {"scanned": 80, "evaded": 20, "rate": 25.0},
                "modelscan": {"scanned": 80, "evaded": 20, "rate": 25.0},
                "fickling": {"scanned": 0, "evaded": 0, "rate": 0.0},
            },
        }

    def _fixed_shadowpickle(self) -> dict:
        return {
            "has_data": True,
            "confirmed_bypasses": 1,
            "valid_candidates": 3,
            "total_candidates": 3,
            "bypass_rate": 100.0 / 3.0,
            "scanner_stats": {
                "picklescan": {"scanned": 3, "evaded": 1, "rate": 100.0 / 3.0},
                "modelscan": {"scanned": 3, "evaded": 1, "rate": 100.0 / 3.0},
                "fickling": {"scanned": 0, "evaded": 0, "rate": 0.0},
            },
        }

    def test_three_distinct_labelled_numbers(self):
        lines = baseline_three_number_lines(
            34, 100, self._feedback_off(), self._fixed_shadowpickle()
        )
        text = "\n".join(lines)
        # 1) ReGenBench fuzzing
        self.assertIn("ReGenBench fuzzing", text)
        self.assertIn("34.0% (34/100 valid)", text)
        # 2) feedback-off ablation, clearly NOT ShadowPickle
        self.assertIn("Feedback-off ablation", text)
        self.assertIn("25.0% (20/80 valid)", text)
        self.assertIn("NOT ShadowPickle", text)
        # 3) real published ShadowPickle 63%, explicitly cited
        self.assertIn("Real ShadowPickle", text)
        self.assertIn("**63%**", text)
        self.assertIn("shadowpickle paper", text.lower())
        # 4) deterministic fixed-artifact reproduction, separately labelled
        self.assertIn("ShadowPickle fixed-artifact reproduction", text)
        self.assertIn("33.3% (1/3 executed of 3 artifacts)", text)
        # Never present ReGenBench as beating ShadowPickle or old +36% claim.
        self.assertNotIn("beats", text.lower())
        self.assertNotIn("+36%", text)
        self.assertNotIn("relative improvement", text.lower())

    def test_missing_baselines_are_marked_not_run_not_fabricated(self):
        lines = baseline_three_number_lines(
            0, 0,
            {"has_data": False},
            {"has_data": False},
        )
        text = "\n".join(lines)
        self.assertIn("not run", text)
        self.assertIn("**63%**", text)
        self.assertNotIn("25.0%", text)
        self.assertNotIn("33.3%", text)

    def test_generated_report_keeps_labels_distinct(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            def make_db(path: Path, rows: list[tuple[str, dict[str, str], bool]]) -> None:
                db.init_db(str(path))
                for cid, scanners, valid in rows:
                    filepath = str(tmp_path / f"{path.stem}_{cid}.pt")
                    db.log_candidate(
                        str(path), cid, filepath, "mutant",
                        run_id="r1", campaign_type="guided",
                    )
                    for scanner, verdict in scanners.items():
                        db.log_panel_result(
                            str(path), cid, scanner, verdict, 0, [], 0.0
                        )
                    db.log_fitness(str(path), cid, 1.0, valid)

            campaign = tmp_path / "campaign.db"
            make_db(campaign, [
                ("c1", {"picklescan": "benign", "modelscan": "benign"}, True),
                ("c2", {"picklescan": "malicious", "modelscan": "benign"}, True),
                ("c3", {"picklescan": "benign", "modelscan": "malicious"}, False),
            ])
            feedback = tmp_path / "feedback.db"
            make_db(feedback, [
                ("f1", {"picklescan": "benign", "modelscan": "benign"}, True),
                ("f2", {"picklescan": "malicious", "modelscan": "malicious"}, True),
            ])
            fixed = tmp_path / "fixed.db"
            make_db(fixed, [
                ("x1", {"picklescan": "benign", "modelscan": "benign"}, True),
                ("x2", {"picklescan": "malicious", "modelscan": "benign"}, True),
                ("x3", {"picklescan": "malicious", "modelscan": "malicious"}, True),
            ])
            out = tmp_path / "evaluation-report.md"
            rc = generate_evaluation_report.main([
                "--db", str(campaign),
                "--feedback-off-db", str(feedback),
                "--shadowpickle-db", str(fixed),
                "--out", str(out),
            ])
            self.assertEqual(rc, None)
            text = out.read_text()
            self.assertIn("ReGenBench fuzzing", text)
            self.assertIn("Feedback-off ablation", text)
            self.assertIn("NOT ShadowPickle", text)
            self.assertIn("Real ShadowPickle", text)
            self.assertIn("**63%**", text)
            self.assertIn("ShadowPickle fixed-artifact reproduction", text)
            self.assertIn("33.3% (1/3 executed of 3 artifacts)", text)
            self.assertNotIn("beats", text.lower())
            self.assertNotIn("+36%", text)
            self.assertNotIn("relative improvement", text.lower())
            self.assertIn("Not assessed: no empirical shelf-life rescans", text)
            self.assertFalse((tmp_path / "shelf_life.db").exists())

            # query_baseline_stats returns the canonical confirmed-bypass count
            # for each separate DB (execution confirmed + panel all benign).
            fo = query_baseline_stats(str(feedback))
            fx = query_baseline_stats(str(fixed))
            self.assertEqual(fo["confirmed_bypasses"], 1)
            self.assertEqual(fo["bypass_rate"], 50.0)
            self.assertEqual(fx["confirmed_bypasses"], 1)
            self.assertAlmostEqual(fx["bypass_rate"], 100.0 / 3.0)

    def test_stale_relative_improvement_claims_removed(self):
        forbidden = (
            "fuzzing beats the handcrafted ShadowPickle baseline",
            "+36%",
            "relative improvement over handcrafted ShadowPickle",
            "ShadowPickle baseline (reproduced by",
        )
        for rel in ("README.md", "scripts/generate_evaluation_report.py",
                    "scripts/run_evaluation_suite.py", "scripts/demo_task3.py"):
            content = (REPO_ROOT / rel).read_text(errors="ignore")
            for phrase in forbidden:
                self.assertNotIn(phrase, content, f"{phrase!r} still in {rel}")


if __name__ == "__main__":
    unittest.main()
