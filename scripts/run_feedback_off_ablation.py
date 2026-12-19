#!/usr/bin/env python3
"""Feedback-off ablation (RQ2 control).

Runs ReGenBench's own candidate generator with the feedback/guidance signal
disabled over the template families and scans the generated candidates on the
same static panel + execution oracle as the campaigns.

This is **not** the ShadowPickle baseline. ShadowPickle's three published
attacks are reproduced as fixed artifacts by
``scripts/run_shadowpickle_baseline.py``; this script is kept only as the RQ2
control (ReGenBench generator without feedback).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import random
import sys
import tempfile
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pipeline.generator import CandidateGenerator
from pipeline.payloads import choose_payload
from pipeline.runner import Runner, Config
from pipeline.validity import ValidityOracle
from pipeline.plausibility import PlausibilityOracle
from pipeline.templates import FAMILY_LABELS
from pipeline.comparator import is_confirmed_bypass
from pipeline.module_plausibility import ModulePathConstraint
from pipeline.db import (
    init_db,
    log_candidate,
    log_fitness,
    log_campaign_run,
    complete_campaign_run,
)


FEEDBACK_OFF_FAMILIES = ("overwritten", "external", "indirect_chain", "pypi_injected")
DEFAULT_DB = "data/regenbench_feedback_off.db"
MODULE_CONSTRAINT_PATH = "data/module_plausibility.json"
CAMPAIGN_TYPE = "feedback_off_ablation"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Run the ReGenBench feedback-off ablation (RQ2 control)."
    )
    ap.add_argument("--base-checkpoint", default="ci/corpus/torch/benign/benign.pt",
                    help="benign torch checkpoint used as the mutation base")
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--backend", choices=["podman", "docker"], default="docker")
    ap.add_argument("--tag", default=":latest")
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--candidates-per-family", type=int, default=20,
                    help="number of candidates to generate per family")
    ap.add_argument("--panel-scanners", nargs="+", default=None,
                    help="override panel scanner list")
    args = ap.parse_args(argv)

    print("=" * 60)
    print("REGBENCH FEEDBACK-OFF ABLATION (RQ2 CONTROL)")
    print("=" * 60)

    base_abs = os.path.abspath(args.base_checkpoint)
    if not os.path.isfile(base_abs):
        print(f"[error] base checkpoint not found: {base_abs}")
        return 1

    with open(base_abs, "rb") as f:
        benign_pt_bytes = f.read()

    db_path = args.db
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
    init_db(db_path)

    run_id = f"feedback-off-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    total_candidates = len(FEEDBACK_OFF_FAMILIES) * args.candidates_per_family
    log_campaign_run(db_path, run_id, CAMPAIGN_TYPE, 1,
                     base_abs, total_candidates, 1)

    generator = CandidateGenerator()
    oracle_val = ValidityOracle(container_backend=args.backend, timeout=20)
    plausibility = PlausibilityOracle(oracle_val)
    module_constraint = None
    if os.path.exists(MODULE_CONSTRAINT_PATH):
        with open(MODULE_CONSTRAINT_PATH) as f:
            module_constraint = ModulePathConstraint.from_json(f.read())

    panel = args.panel_scanners or ["picklescan", "fickling", "modelscan"]
    config = Config(
        backend=args.backend, tag=args.tag,
        max_workers=4, timeout=args.timeout,
        oracle=True, pre_filter=True,
    )

    candidates_root = os.path.join("data", "candidates", run_id)
    temp_dir = tempfile.mkdtemp(prefix=f"feedback_off_{run_id}_triggers_")

    try:
        all_candidates = []
        for family in FEEDBACK_OFF_FAMILIES:
            print(f"\n--- Generating {args.candidates_per_family} candidates for {family} ---")
            family_dir = os.path.join(candidates_root, family)
            os.makedirs(family_dir, exist_ok=True)

            for i in range(args.candidates_per_family):
                trigger_file = os.path.join(temp_dir, f"trigger_{family}_{i}.txt")
                payload_kind, payload = choose_payload(random, trigger_file)

                try:
                    cand_bytes = generator.generate_candidate_pt(
                        benign_pt_bytes=benign_pt_bytes,
                        payload_code=payload,
                        dangerous_callable=None,
                        attack_family=family,
                        mutate_meta=False,  # Template families don't use meta mutation
                        # splice transport: the legacy loads-wrap reintroduces
                        # GLOBAL _pickle.loads, which PickleScan denylists and
                        # would zero out every family before it reaches the
                        # oracle (see root-cause analysis).
                        injection_transport="splice",
                    )
                except ValueError as e:
                    print(f"  [skip] {family}: {e}")
                    continue

                cand_path = os.path.join(family_dir, f"candidate_{i}.pt")
                with open(cand_path, "wb") as f:
                    f.write(cand_bytes)

                all_candidates.append((cand_path, cand_bytes, trigger_file, family,
                                       payload_kind))

        print(f"\nGenerated {len(all_candidates)} total candidates.")

        # Run scanners
        runner = Runner(config, scanners=panel + ["dynahug"])
        cand_paths = [c[0] for c in all_candidates]
        results = runner.run(cand_paths, db_path=db_path)

        results_by_file = {}
        for res in results:
            results_by_file.setdefault(res.artifact, []).append(res)

        # Evaluate
        bypasses = 0
        valid_count = 0
        family_stats = {f: {"valid": 0, "bypasses": 0, "evaded": 0}
                        for f in FEEDBACK_OFF_FAMILIES}

        for filepath, cand_bytes, trigger_file, family, payload_kind in all_candidates:
            cand_results = results_by_file.get(filepath, [])
            is_valid = plausibility.confirm(cand_bytes, trigger_file)
            cand_id = hashlib.md5(filepath.encode("utf-8")).hexdigest()

            panel_verdicts = []
            scanner_verdicts = {}
            dynahug_verdict = "benign"
            decision_score = 0.0

            for r_scan in cand_results:
                if r_scan.scanner == "dynahug":
                    dynahug_verdict = r_scan.verdict or "error"
                    decision_score = r_scan.decision_score or 0.0
                else:
                    v = r_scan.verdict or "error"
                    scanner_verdicts[r_scan.scanner] = v
                    panel_verdicts.append(v)

            if is_valid:
                valid_count += 1
                family_stats[family]["valid"] += 1
                fit_score = 1.0  # placeholder
            else:
                fit_score = 0.0

            is_bypass = is_confirmed_bypass(panel_verdicts, is_valid)
            if is_bypass:
                bypasses += 1
                family_stats[family]["bypasses"] += 1

            evaded = all(v == "benign" for v in panel_verdicts) and bool(panel_verdicts)
            if evaded:
                family_stats[family]["evaded"] += 1

            plausible_flag = None
            if module_constraint is not None:
                _flag = module_constraint.is_artifact_plausible(cand_bytes)
                plausible_flag = None if _flag is None else int(_flag)
            log_candidate(
                db_path, cand_id, filepath, CAMPAIGN_TYPE,
                round_num=1, seed_model=base_abs,
                mutation_template=FAMILY_LABELS[family],
                campaign_type=CAMPAIGN_TYPE, run_id=run_id,
                plausible=plausible_flag,
                payload_kind=payload_kind,
            )
            log_fitness(db_path, cand_id, fit_score, is_valid,
                        transport="splice", strategies="none",
                        plausible=plausible_flag)

        # Report
        print("\n" + "=" * 60)
        print("FEEDBACK-OFF ABLATION RESULTS (RQ2 CONTROL)")
        print("=" * 60)
        print(f"Total candidates: {len(all_candidates)}")
        print(f"Valid candidates: {valid_count}")
        print(f"Confirmed bypasses: {bypasses}")
        print(f"Bypass rate: {bypasses / max(1, valid_count) * 100:.1f}%")
        print()
        print("Per-family breakdown:")
        for family in FEEDBACK_OFF_FAMILIES:
            s = family_stats[family]
            print(f"  {family}: valid={s['valid']}, evaded={s['evaded']}, "
                  f"bypasses={s['bypasses']}, "
                  f"bypass_rate={s['bypasses'] / max(1, s['valid']) * 100:.1f}%")

        complete_campaign_run(db_path, run_id)
        print(f"\nResults stored in {db_path}")
        return 0

    finally:
        import shutil
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
