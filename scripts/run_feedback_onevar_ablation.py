#!/usr/bin/env python3
"""T5.1 — one-variable-at-a-time feedback ablation.

Runs matched guided / unguided campaigns with ``--ablation feedback_only`` so
that every sampling knob is held fixed between the two arms:

* family / quota sampling: identical uniform draw + quota enforcement
* evasion strategies: identical uniform single-strategy draw
* transport: ``splice`` in both arms
* mutation probabilities: fixed 0.15 in both arms
* novelty tracking/scoring: identical in both arms

The only toggled variable is the **fitness weighting** of dangerous callables:
the guided arm draws callables with weights learned by
``FeedbackController.update()`` from prior-round fitness, while the unguided
arm draws uniformly from the same armable registry population.

Each replicate uses the same base seed in both arms so the two runs are
paired on every random draw that does not depend on the toggled weighting.
Results are written as a per-run table (unit = replicate) with Mann-Whitney U
evidence to ``docs/feedback-ablation-report.md``.

Usage:
    python3 scripts/run_feedback_onevar_ablation.py \
        --db data/regenbench_feedback_ablation.db \
        --replicates 3 --rounds 5 --candidates-per-round 10 --backend docker
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scripts.run_evaluation_suite import (  # noqa: E402
    compare_per_run_yield,
    format_median_iqr,
    format_mann_whitney,
    query_run_evasion,
)

DEFAULT_DB = "data/regenbench_feedback_ablation.db"
DEFAULT_OUT = os.path.join("docs", "feedback-ablation-report.md")
CAMPAIGN_SCRIPT = os.path.join("scripts", "run_fuzzing_campaign.py")


def campaign_command(common: list[str], mode: str, replicate: int) -> list[str]:
    """Build the campaign CLI for one arm.

    All flags come from ``common`` verbatim; only ``--mode`` differs. Keeping
    construction in one helper makes the single-variable contract explicit and
    unit-testable without Docker.
    """
    return [sys.executable, CAMPAIGN_SCRIPT, *common, "--mode", mode,
            "--replicate", str(replicate)]


def build_common_args(args: argparse.Namespace) -> list[str]:
    """Flags shared by both arms (everything except --mode/--replicate)."""
    common = [
        "--db", args.db,
        "--backend", args.backend,
        "--rounds", str(args.rounds),
        "--candidates-per-round", str(args.candidates_per_round),
        "--format", "pt",
        "--attack-families", args.attack_families,
        "--fitness-mode", args.fitness_mode,
        "--evasion-mode", "random",
        "--ablation", "feedback_only",
        "--family-quota-min-pct", str(args.family_quota_min_pct),
        "--family-quota-max-frac", str(args.family_quota_max_frac),
        "--entropy-target", str(args.entropy_target),
        "--timeout", str(args.timeout),
        "--validity-timeout", str(args.validity_timeout),
        "--workers", str(args.workers),
    ]
    if args.seed_corpus_dir:
        common += ["--seed-corpus-dir", args.seed_corpus_dir,
                   "--seed-cluster", args.seed_cluster]
    else:
        common += ["--base-checkpoint", args.base_checkpoint]
    return common


def write_report(path: str, db: str, args: argparse.Namespace,
                 runs: list[dict], comp: dict) -> None:
    guided, unguided, test = comp["guided"], comp["unguided"], comp["test"]
    lines = [
        "# T5.1 — Feedback-Only One-Variable Ablation",
        "",
        f"Source DB: `{db}`; generated "
        f"{datetime.now(timezone.utc).isoformat()}.",
        "",
        "Both arms use `--ablation feedback_only`: family/quota sampling, "
        "strategy sampling, transport (`splice`), mutation probabilities and "
        "novelty scoring are held identical. The only toggled variable is the "
        "fitness-derived callable weighting in guided mode (uniform callable "
        "draw in unguided mode).",
        "",
        f"Design: {args.replicates} paired replicate(s) x {args.rounds} rounds x "
        f"{args.candidates_per_round} candidates/round; base seed "
        f"`{args.base_seed}` shared by each replicate's two arms.",
        "",
        "## Per-run results (unit = run/replicate)",
        "",
        "| run_id | arm | replicate | total | valid | confirmed bypasses | confirmed yield (of valid) |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    by_run = {r["run_id"]: r for r in runs}
    for rep in range(1, args.replicates + 1):
        for arm in ("guided", "unguided"):
            rid = f"{arm}-pt-r{rep}"
            r = by_run.get(rid)
            if not r:
                continue
            valid = r.get("valid_candidates", 0) or 0
            confirmed = r.get("confirmed", 0) or 0
            rate = (confirmed / valid * 100.0) if valid else float("nan")
            lines.append(
                f"| {rid} | {arm} | {rep} | {r.get('total_candidates', 0)} | "
                f"{valid} | {confirmed} | {rate:.1f}% |")
    lines += [
        "",
        "## Arm summaries",
        "",
        "| Arm | Per-run yield (median, IQR) | Total confirmed / total valid |",
        "|---|---|---|",
    ]
    for name, arm in (("guided (fitness weighting ON)", guided),
                      ("unguided (uniform callable)", unguided)):
        total_valid = sum(r.get("valid_candidates", 0) or 0 for r in arm["runs"])
        total_confirmed = sum(r.get("confirmed", 0) or 0 for r in arm["runs"])
        lines.append(
            f"| {name} | {format_median_iqr(arm)} | "
            f"{total_confirmed}/{total_valid} = "
            f"{(total_confirmed / total_valid * 100.0 if total_valid else 0.0):.1f}% |")
    lines += [
        "",
        "## Test",
        "",
        f"- Per-run confirmed-bypass yield: {format_mann_whitney(test)}",
        f"- `u_a` (guided) = {test.get('u_a')}, `u_b` (unguided) = {test.get('u_b')}",
        "",
        "The test is descriptive for a small number of paired replicates; no "
        "claim is made beyond the measured per-run yields.",
        "",
    ]
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as f:
        f.write("\n".join(lines).rstrip("\n") + "\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--replicates", type=int, default=3)
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--candidates-per-round", type=int, default=10)
    ap.add_argument("--backend", choices=["podman", "docker"], default="docker")
    ap.add_argument("--seed-corpus-dir", default="real_benign_corpus/all_pt")
    ap.add_argument("--seed-cluster", default="text-generation")
    ap.add_argument("--base-checkpoint", default="ci/corpus/torch/benign/benign.pt")
    ap.add_argument("--attack-families",
                    default="gadget,overwritten,pypi_injected,external,indirect_chain")
    ap.add_argument("--fitness-mode", default="oracle_aware")
    ap.add_argument("--family-quota-min-pct", type=float, default=0.15)
    ap.add_argument("--family-quota-max-frac", type=float, default=0.40)
    ap.add_argument("--entropy-target", type=float, default=1.5)
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--validity-timeout", type=int, default=20)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--base-seed", type=int, default=7000)
    ap.add_argument("--report-only", action="store_true",
                    help="skip running campaigns and only analyze the existing DB")
    args = ap.parse_args(argv)

    if args.seed_corpus_dir and not os.path.isdir(args.seed_corpus_dir):
        print(f"[t5.1] error: seed corpus dir not found: {args.seed_corpus_dir}")
        return 1
    if not args.report_only and not os.path.isfile(args.base_checkpoint):
        print(f"[t5.1] error: base checkpoint not found: {args.base_checkpoint}")
        return 1

    common = build_common_args(args)
    if not args.report_only:
        os.makedirs(os.path.dirname(args.db) or ".", exist_ok=True)
        for rep in range(1, args.replicates + 1):
            seed = args.base_seed + rep - 1
            for arm in ("guided", "unguided"):
                cmd = campaign_command(common, arm, rep)
                cmd += ["--seed", str(seed)]
                print(f"[t5.1] running {arm} replicate {rep} (seed={seed})")
                rc = subprocess.call(cmd)
                if rc != 0:
                    print(f"[t5.1] error: {arm} replicate {rep} failed (rc={rc})")
                    return rc

    if not os.path.exists(args.db):
        print(f"[t5.1] error: DB not found: {args.db}")
        return 1
    runs = query_run_evasion(args.db)
    comp = compare_per_run_yield(runs, seed=args.base_seed)
    write_report(args.out, args.db, args, runs, comp)
    print(f"[t5.1] wrote {args.out}")
    print(f"[t5.1] guided:   {format_median_iqr(comp['guided'])}")
    print(f"[t5.1] unguided: {format_median_iqr(comp['unguided'])}")
    print(f"[t5.1] {format_mann_whitney(comp['test'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
