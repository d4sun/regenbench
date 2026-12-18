"""T6 closed-loop tests: translating a learned top rule into a generator seed.

Pure-stdlib tests (no sklearn, no containers): only the rule parsing and
translation used by ``scripts/closed_loop_check.py`` before generation starts.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.closed_loop_check import (  # noqa: E402
    _candidate_seed,
    parse_rule_literals,
    rule_to_seed_config,
)


class TestRuleToSeedConfig(unittest.TestCase):
    def test_callable_rule_maps_to_registry_sink(self):
        cfg = rule_to_seed_config([
            "!callable=family::pypi_injected",
            "callable=IPython.utils.process::system",
        ])
        self.assertEqual(cfg["attack_family"], "gadget")
        self.assertEqual(cfg["dangerous_callable"], ("IPython.utils.process", "system"))
        self.assertEqual(cfg["injection_transport"], "splice")
        self.assertEqual(cfg["evasion_strategies"], [])

    def test_template_family_rule_maps_to_family_id(self):
        cfg = rule_to_seed_config([
            "!callable=family::pypi_injected",
            "callable=family::external",
            "!strategy=none",
        ])
        self.assertEqual(cfg["attack_family"], "external")
        self.assertIsNone(cfg["dangerous_callable"])

    def test_template_label_and_transport_and_strategy(self):
        cfg = rule_to_seed_config([
            "family=shadowpickle_overwritten",
            "transport=loads",
            "strategy=opcode_reordering",
        ])
        self.assertEqual(cfg["attack_family"], "overwritten")
        self.assertEqual(cfg["injection_transport"], "loads")
        self.assertEqual(cfg["evasion_strategies"], ["opcode_reordering"])

    def test_present_callable_family_literal_sets_family(self):
        cfg = rule_to_seed_config(["callable=family::indirect_chain"])
        self.assertEqual(cfg["attack_family"], "indirect_chain")
        self.assertIsNone(cfg["dangerous_callable"])

    def test_empty_rule_is_rejected(self):
        with self.assertRaises(ValueError):
            rule_to_seed_config([])

    def test_contradictory_negative_family_is_rejected(self):
        with self.assertRaises(ValueError):
            rule_to_seed_config([
                "callable=family::external",
                "!callable=family::external",
            ])

    def test_parse_splits_present_and_absent(self):
        present, absent = parse_rule_literals(["a=1", "!b=2"])
        self.assertEqual(present, {"a": ["1"]})
        self.assertEqual(absent, {"b": ["2"]})

    def test_candidate_seed_is_deterministic_per_slot(self):
        self.assertEqual(_candidate_seed(1, 0), _candidate_seed(1, 0))
        self.assertNotEqual(_candidate_seed(1, 0), _candidate_seed(1, 1))
        self.assertNotEqual(_candidate_seed(1, 0), _candidate_seed(2, 0))


if __name__ == "__main__":
    unittest.main()
