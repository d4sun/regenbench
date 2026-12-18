"""T2 regression tests: canonical confirmed-bypass metric contract.

The canonical predicate is execution-confirmed (``campaign_fitness.is_valid``
== 1) AND all static panel verdicts benign (at least one benign row, no
malicious/error row). DynaHug's supplementary ``oracle_results`` signal must
never gate confirmation. SQL helpers and Python helpers must agree, and the H2
"uncorroborated" count must not collapse into a copy of "confirmed".
"""

from __future__ import annotations

import itertools
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pipeline import db  # noqa: E402
from pipeline.comparator import (  # noqa: E402
    check_bypass,
    confirmed_bypass_sql,
    is_confirmed_bypass,
    panel_all_benign_sql,
    uncorroborated_evasion_sql,
)
from pipeline.corpus_manager import export_bypasses  # noqa: E402
from pipeline.shelf_life import register_bypasses_from_campaign_db  # noqa: E402
from scripts.run_evaluation_suite import (  # noqa: E402
    query_bypass_queries,
    query_campaign_stats,
    query_run_evasion,
    query_strategy_effectiveness,
)


class MetricContractTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.db_path = str(self.tmp / "campaign.db")
        db.init_db(self.db_path)

    def add_candidate(
        self,
        cid: str,
        scanners: dict[str, str] | None = None,
        is_valid: bool | None = None,
        *,
        run_id: str | None = None,
        strategy: str | None = None,
        template: str | None = None,
        round_num: int | None = None,
        oracle_verdict: str | None = None,
        dynahug_verdict: str | None = None,
        dynahug_prefiltered: bool = False,
        filepath: str | None = None,
        fmt: str = "pt",
        panel_verdict: str | None = None,
        attack_primitives: str | None = None,
    ) -> None:
        filepath = filepath or str(self.tmp / f"{cid}.pt")
        db.log_candidate(
            self.db_path,
            cid,
            filepath,
            source="mutant",
            round_num=round_num,
            run_id=run_id,
            mutation_strategy=strategy,
            mutation_template=template,
            oracle_verdict=oracle_verdict,
            panel_verdict=panel_verdict,
        )
        if fmt != "pt":
            conn = sqlite3.connect(self.db_path)
            conn.execute(
                "UPDATE candidates SET format = ?, attack_primitives = ? "
                "WHERE candidate_id = ?",
                (fmt, attack_primitives, cid),
            )
            conn.commit()
            conn.close()
        for scanner, verdict in (scanners or {}).items():
            db.log_panel_result(self.db_path, cid, scanner, verdict, 0, [], 0.0)
        if is_valid is not None:
            db.log_fitness(self.db_path, cid, 1.0, is_valid)
        if dynahug_verdict is not None:
            db.log_oracle_result(
                self.db_path, cid, dynahug_verdict,
                0.5, 0.0, dynahug_prefiltered,
            )

    def query_ids(self, predicate: str) -> set[str]:
        join = (
            "candidates c LEFT JOIN campaign_fitness f "
            "ON f.candidate_id = c.candidate_id"
            if "f." in predicate
            else "candidates c"
        )
        conn = sqlite3.connect(self.db_path)
        try:
            rows = conn.execute(
                f"SELECT c.candidate_id FROM {join} WHERE {predicate}"
            ).fetchall()
            return {row[0] for row in rows}
        finally:
            conn.close()


class TestPythonCanonicalPredicate(unittest.TestCase):
    def test_truth_table_matches_check_bypass_and_requires_bool_valid(self):
        for size in (1, 2, 3):
            for panel in itertools.product(("benign", "malicious", "error"),
                                            repeat=size):
                for is_valid in (True, False, 1, 0, None):
                    expected = bool(is_valid) and check_bypass(
                        list(panel), "malicious"
                    )
                    self.assertEqual(
                        is_confirmed_bypass(list(panel), is_valid),
                        expected,
                        (panel, is_valid),
                    )
                    self.assertIsInstance(
                        is_confirmed_bypass(list(panel), is_valid), bool
                    )

    def test_empty_panel_is_never_confirmed(self):
        for is_valid in (True, False, 1, 0):
            self.assertFalse(is_confirmed_bypass([], is_valid))

    def test_error_or_malicious_blocks_confirmation(self):
        self.assertFalse(is_confirmed_bypass(["benign", "error"], True))
        self.assertFalse(is_confirmed_bypass(["benign", "malicious"], True))
        self.assertTrue(is_confirmed_bypass(["benign", "benign"], True))


class TestSqlCanonicalPredicate(MetricContractTestBase):
    def test_sql_predicates_match_python_and_ignore_dynahug(self):
        specs = {
            "ok": ({"picklescan": "benign", "modelscan": "benign"}, True),
            "unconf": ({"picklescan": "benign", "modelscan": "benign"}, False),
            "missing_fit": ({"picklescan": "benign", "modelscan": "benign"}, None),
            "error_panel": ({"picklescan": "benign", "modelscan": "error"}, True),
            "malicious_panel": (
                {"picklescan": "benign", "modelscan": "malicious"}, True
            ),
            "empty_panel": ({}, True),
        }
        for cid, (panel, valid) in specs.items():
            self.add_candidate(cid, panel, valid)

        # DynaHug says malicious but execution was not confirmed.
        self.add_candidate(
            "oracle_lie_unconf",
            {"picklescan": "benign", "modelscan": "benign"},
            False,
            dynahug_verdict="malicious",
        )
        # DynaHug says benign/pre-filtered but execution was confirmed.
        self.add_candidate(
            "oracle_says_benign",
            {"picklescan": "benign", "modelscan": "benign"},
            True,
            dynahug_verdict="benign",
            dynahug_prefiltered=True,
        )

        all_ids = set(specs) | {"oracle_lie_unconf", "oracle_says_benign"}
        expected_panel = {
            cid for cid in all_ids
            if cid in specs and specs[cid][0] and all(
                v == "benign" for v in specs[cid][0].values()
            )
        } | {"oracle_lie_unconf", "oracle_says_benign"}
        expected_confirmed = {"ok", "oracle_says_benign"}
        expected_uncorroborated = {
            "unconf", "missing_fit", "oracle_lie_unconf"
        }

        self.assertEqual(
            self.query_ids(panel_all_benign_sql("c.candidate_id")),
            expected_panel,
        )
        self.assertEqual(
            self.query_ids(confirmed_bypass_sql("c.candidate_id", "f.is_valid")),
            expected_confirmed,
        )
        self.assertEqual(
            self.query_ids(
                uncorroborated_evasion_sql("c.candidate_id", "f.is_valid")
            ),
            expected_uncorroborated,
        )
        # Independently validate each candidate against the Python predicate.
        for cid, (panel, valid) in specs.items():
            self.assertEqual(
                cid in expected_confirmed,
                is_confirmed_bypass(list(panel.values()), bool(valid)),
            )

    def test_scanner_scoped_predicate_only_judges_named_scanners(self):
        self.add_candidate(
            "native_ok_other_flagged",
            {"picklescan": "benign", "modelscan": "benign",
             "fickling": "malicious"},
            True,
        )
        self.add_candidate(
            "native_error",
            {"picklescan": "benign", "modelscan": "error",
             "fickling": "benign"},
            True,
        )
        self.add_candidate(
            "missing_native",
            {"picklescan": "benign", "fickling": "benign"},
            True,
        )
        native = confirmed_bypass_sql(
            "c.candidate_id", "f.is_valid",
            scanners=("picklescan", "modelscan"),
        )
        self.assertEqual(self.query_ids(native), {"native_ok_other_flagged"})
        # Generic all-panel predicate rejects the extra flagged scanner; an
        # unnamed scanner is not visible to the generic predicate, so the
        # candidate with one benign row and no malicious/error row remains.
        generic = confirmed_bypass_sql("c.candidate_id", "f.is_valid")
        self.assertEqual(self.query_ids(generic), {"missing_native"})


class TestCampaignStatsH2(MetricContractTestBase):
    def test_uncorroborated_is_complement_of_confirmed(self):
        self.add_candidate("confirmed", {"picklescan": "benign",
                                         "modelscan": "benign"}, True)
        self.add_candidate(
            "invalid_evasion",
            {"picklescan": "benign", "modelscan": "benign"},
            False,
            dynahug_verdict="malicious",
        )
        self.add_candidate(
            "no_fitness_evasion",
            {"picklescan": "benign", "modelscan": "benign"},
            None,
        )
        self.add_candidate(
            "valid_detected",
            {"picklescan": "malicious", "modelscan": "benign"},
            True,
        )
        self.add_candidate(
            "valid_error",
            {"picklescan": "benign", "modelscan": "error"},
            True,
        )

        stats = query_campaign_stats(self.db_path)
        self.assertEqual(stats["total_candidates"], 5)
        self.assertEqual(stats["valid_candidates"], 3)
        self.assertEqual(stats["confirmed_bypasses"], 1)
        self.assertEqual(stats["uncorroborated_bypasses"], 2)
        self.assertEqual(stats["panel_evasions"], 3)
        self.assertEqual(
            stats["panel_evasions"],
            stats["confirmed_bypasses"] + stats["uncorroborated_bypasses"],
        )

    def test_query_strategy_effectiveness_ignores_dynahug(self):
        self.add_candidate(
            "s_confirmed", {"picklescan": "benign", "modelscan": "benign"},
            True, strategy="alpha", dynahug_verdict="benign",
            dynahug_prefiltered=True,
        )
        self.add_candidate(
            "s_dynahug_only", {"picklescan": "benign", "modelscan": "benign"},
            False, strategy="beta", dynahug_verdict="malicious",
        )
        rows = {r["mutation_strategy"]: r
                for r in query_strategy_effectiveness(self.db_path)}
        self.assertEqual(rows["alpha"]["confirmed_bypass"], 1)
        self.assertEqual(rows["alpha"]["panel_evasion"], 1)
        self.assertEqual(rows["beta"]["confirmed_bypass"], 0)
        self.assertEqual(rows["beta"]["panel_evasion"], 1)

    def test_run_evasion_partitions_and_bypass_queries_use_canonical(self):
        db.log_campaign_run(
            self.db_path, "guided-pt-r1", "guided", 1, "/tmp/base", 4, 2
        )
        db.log_campaign_run(
            self.db_path, "unguided-pt-r1", "unguided", 1, "/tmp/base", 1, 1
        )
        self.add_candidate(
            "g_detected_r1", {"picklescan": "malicious"}, True,
            run_id="guided-pt-r1", round_num=1,
        )
        self.add_candidate(
            "g_confirmed_r2", {"picklescan": "benign", "modelscan": "benign"},
            True, run_id="guided-pt-r1", round_num=2,
        )
        self.add_candidate(
            "g_invalid_evasion", {"picklescan": "benign", "modelscan": "benign"},
            False, run_id="guided-pt-r1", round_num=3,
        )
        self.add_candidate(
            "g_missing_fit_evasion",
            {"picklescan": "benign", "modelscan": "benign"},
            None, run_id="guided-pt-r1", round_num=4,
        )
        self.add_candidate(
            "u_detected", {"picklescan": "malicious", "modelscan": "malicious"},
            True, run_id="unguided-pt-r1", round_num=1,
        )

        runs = {r["run_id"]: r for r in query_run_evasion(self.db_path)}
        guided = runs["guided-pt-r1"]
        self.assertEqual(guided["valid_candidates"], 2)
        self.assertEqual(guided["evaded"], 3)
        self.assertEqual(guided["confirmed"], 1)
        self.assertEqual(guided["uncorroborated"], 2)
        self.assertEqual(
            guided["evaded"], guided["confirmed"] + guided["uncorroborated"]
        )
        unguided = runs["unguided-pt-r1"]
        self.assertEqual(unguided["evaded"], 0)
        self.assertEqual(unguided["confirmed"], 0)
        self.assertEqual(unguided["uncorroborated"], 0)

        queries = query_bypass_queries(self.db_path)
        self.assertEqual(queries["guided"]["first_bypasses"], [2])
        # No confirmed bypass in unguided: right-censored at total + 1.
        self.assertEqual(queries["unguided"]["first_bypasses"], [2])
        self.assertEqual(queries["unguided"]["censored"], 1)


class TestConsumersUseCanonicalPredicate(MetricContractTestBase):
    def test_export_bypasses_uses_panel_results_and_execution(self):
        artifact = self.tmp / "exported.pt"
        artifact.write_bytes(b"pickle-bytes")
        self.add_candidate(
            "export_ok", {"picklescan": "benign", "modelscan": "benign"},
            True, filepath=str(artifact), dynahug_verdict="benign",
            dynahug_prefiltered=True,
        )
        self.add_candidate(
            "export_dynahug_only",
            {"picklescan": "benign", "modelscan": "benign"},
            False, dynahug_verdict="malicious",
        )
        out_dir = self.tmp / "out"
        self.assertEqual(export_bypasses(self.db_path, str(out_dir)), 1)
        exported = list(out_dir.glob("*.pt"))
        self.assertEqual(len(exported), 1)
        self.assertEqual(exported[0].read_bytes(), b"pickle-bytes")

    def test_shelf_life_bulk_registration_uses_panel_results(self):
        artifact = self.tmp / "shelf.pt"
        artifact.write_bytes(b"pickle-bytes")
        # Stale cached summary says flagged, but actual panel is all-benign +
        # execution confirmed -> canonical bypass.
        self.add_candidate(
            "shelf_ok", {"picklescan": "benign", "modelscan": "benign"},
            True, run_id="guided-pt-r1", template="gadget",
            strategy="alpha", filepath=str(artifact),
            panel_verdict="flagged",
        )
        # Stale cached summary says all_benign, but an actual scanner flagged it.
        self.add_candidate(
            "shelf_stale", {"picklescan": "benign", "modelscan": "malicious"},
            True, run_id="guided-pt-r1", template="gadget",
            strategy="alpha", panel_verdict="all_benign",
        )
        shelf_db = str(self.tmp / "shelf_life.db")
        registered = register_bypasses_from_campaign_db(
            self.db_path, shelf_db_path=shelf_db
        )
        self.assertEqual(registered, 1)
        conn = sqlite3.connect(shelf_db)
        try:
            ids = [r[0] for r in conn.execute(
                "SELECT candidate_id FROM bypass_records"
            ).fetchall()]
        finally:
            conn.close()
        self.assertEqual(ids, ["shelf_ok"])


if __name__ == "__main__":
    unittest.main()
