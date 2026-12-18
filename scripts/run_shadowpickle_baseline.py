#!/usr/bin/env python3
"""ShadowPickle fixed-artifact baseline (T3 / WS1).

Scans the three published ShadowPickle attacks (PyPI Injected, External
Module, Overwritten Module) reproduced as deterministic fixed `.pt` artifacts
under ``reference/shadowpickle_fixed/``. This is the genuine ShadowPickle
baseline on the same static panel and execution oracle as the ReGenBench
campaigns — *not* the feedback-off ablation of ReGenBench's own generator
(``scripts/run_feedback_off_ablation.py``).

The published ShadowPickle evasion rate is 63%; the baseline reproduction is
reported alongside it, never used to claim fuzzing is superior to ShadowPickle.

Usage:
    python3 scripts/run_shadowpickle_baseline.py [--backend docker]
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pipeline.comparator import is_confirmed_bypass  # noqa: E402
from pipeline.db import (  # noqa: E402
    complete_campaign_run,
    init_db,
    log_campaign_run,
    log_candidate,
    log_fitness,
)
from pipeline.plausibility import PlausibilityOracle  # noqa: E402
from pipeline.runner import Config, Runner  # noqa: E402
from pipeline.shadowpickle_baseline import (  # noqa: E402
    DEFAULT_ARTIFACTS_DIR,
    load_fixed_artifacts,
)
from pipeline.validity import ValidityOracle  # noqa: E402

PANEL_SCANNERS = ["picklescan", "fickling", "modelscan"]
DEFAULT_DB = "data/regenbench_shadowpickle_fixed.db"
CAMPAIGN_TYPE = "shadowpickle_fixed_baseline"
# Published ShadowPickle evasion rate (paper) — context, not a measured output.
PUBLISHED_SHADOWPICKLE_EVASION_PCT = 63.0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Run the genuine ShadowPickle fixed-artifact baseline."
    )
    ap.add_argument("--artifacts-dir", default=DEFAULT_ARTIFACTS_DIR,
                    help="directory with fixed artifacts + manifest.json")
    ap.add_argument("--db", default=DEFAULT_DB,
                    help="SQLite database for the fixed-artifact baseline")
    ap.add_argument("--backend", choices=["podman", "docker"], default="docker")
    ap.add_argument("--tag", default=":latest")
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--panel-scanners", nargs="+", default=None,
                    help="override static panel scanners")
    args = ap.parse_args(argv)

    print("=" * 60)
    print("SHADOWPICKLE FIXED-ARTIFACT BASELINE (THREE PUBLISHED ATTACKS)")
    print("=" * 60)

    try:
        manifest, entries = load_fixed_artifacts(args.artifacts_dir, verify=True)
    except (OSError, ValueError, KeyError) as exc:
        print(f"[error] cannot load fixed ShadowPickle artifacts: {exc}")
        print("        Build them with scripts/build_shadowpickle_fixed.py")
        return 1

    db_path = args.db
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
    init_db(db_path)

    run_id = f"shadowpickle-fixed-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    log_campaign_run(
        db_path, run_id, CAMPAIGN_TYPE, 1,
        os.path.join(args.artifacts_dir, "manifest.json"),
        len(entries), 1,
    )

    panel = args.panel_scanners or PANEL_SCANNERS
    config = Config(
        backend=args.backend,
        tag=args.tag,
        max_workers=4,
        timeout=args.timeout,
        oracle=True,
        pre_filter=True,
    )
    runner = Runner(config, scanners=panel + ["dynahug"])
    paths = [entry["path"] for entry in entries]
    results = runner.run(paths, db_path=db_path)

    results_by_file: dict[str, list] = {}
    for res in results:
        results_by_file.setdefault(os.path.abspath(res.artifact), []).append(res)

    plausibility = PlausibilityOracle(
        ValidityOracle(container_backend=args.backend, timeout=20)
    )

    rows = []
    confirmed = 0
    for entry in entries:
        path = os.path.abspath(entry["path"])
        cand_bytes = entry["bytes"]
        trigger_file = entry["trigger"]
        is_valid = plausibility.confirm(cand_bytes, trigger_file)

        panel_verdicts: list[str] = []
        scanner_verdicts: dict[str, str] = {}
        for res in results_by_file.get(path, []):
            if res.scanner == "dynahug":
                continue
            verdict = res.verdict or "error"
            scanner_verdicts[res.scanner] = verdict
            panel_verdicts.append(verdict)

        is_bypass = is_confirmed_bypass(panel_verdicts, is_valid)
        if is_bypass:
            confirmed += 1

        candidate_id = hashlib.md5(path.encode("utf-8")).hexdigest()
        log_candidate(
            db_path, candidate_id, path, CAMPAIGN_TYPE,
            round_num=1,
            seed_model=manifest.get("base_checkpoint"),
            mutation_template=entry["template_label"],
            campaign_type=CAMPAIGN_TYPE,
            run_id=run_id,
            oracle_verdict="executed" if is_valid else "not_executed",
            panel_verdict="all_benign" if panel_verdicts and all(
                v == "benign" for v in panel_verdicts) else "detected",
        )
        log_fitness(
            db_path, candidate_id, 1.0 if is_bypass else 0.0, is_valid,
            transport=manifest.get("transport", "splice"), strategies="none",
            consensus_tier=1 if is_bypass else None,
        )
        rows.append({
            "family": entry["family"],
            "published_attack": entry["published_attack"],
            "filename": entry["filename"],
            "valid": is_valid,
            "panel": scanner_verdicts,
            "confirmed": is_bypass,
        })

    valid_count = sum(1 for row in rows if row["valid"])
    complete_campaign_run(db_path, run_id)

    print("\nPer-attack results (fixed artifacts, same panel + execution oracle):")
    for row in rows:
        panel_txt = ", ".join(f"{k}={v}" for k, v in sorted(row["panel"].items()))
        print(f"  {row['published_attack']} ({row['filename']}): "
              f"executed={row['valid']}, {panel_txt}, "
              f"confirmed_bypass={row['confirmed']}")
    print(f"\nFixed-artifact reproduction: {confirmed}/{len(rows)} confirmed bypasses "
          f"({confirmed / max(1, len(rows)) * 100:.1f}% of fixed artifacts; "
          f"{valid_count} executed)")
    print(f"Published ShadowPickle evasion rate (for citation, not this run): "
          f"{PUBLISHED_SHADOWPICKLE_EVASION_PCT:.0f}%")
    print(f"Results stored in {db_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
