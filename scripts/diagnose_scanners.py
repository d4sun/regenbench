#!/usr/bin/env python3
"""Diagnose WHY each pickle-panel scanner misses candidates (Contribution B).

Reads the campaign DB, fits a shallow decision tree per scanner (bypass vs
caught, valid candidates only), and writes ``docs/diagnosis-report.md`` with:
  * per-scanner held-out (stratified k-fold) F1 against the >= 0.9 target,
  * the learned rules as text, and the top bypass conjunction,
  * a fault-localisation table: which (family, callable, transport) cluster
    carries each scanner's bypasses.

Requires scikit-learn (fitting only). Run it in the lab container/venv:
    python3 scripts/diagnose_scanners.py --db data/regenbench_campaign.db
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from pipeline.diagnosis import (  # noqa: E402
    PT_SCANNERS, SklearnUnavailable, cluster_table, diagnose, load_rows,
)

F1_TARGET = 0.9


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default="data/regenbench_campaign.db")
    ap.add_argument("--out", default="docs/diagnosis-report.md")
    ap.add_argument("--max-depth", type=int, default=3)
    ap.add_argument("--folds", type=int, default=5)
    args = ap.parse_args()

    if not os.path.exists(args.db):
        print(f"[diagnose] error: campaign DB not found: {args.db}")
        return 1
    rows = load_rows(args.db, PT_SCANNERS)
    now = datetime.now(timezone.utc).isoformat()
    lines = [
        "# Scanner-Failure Diagnosis (Contribution B)",
        "",
        f"Source DB: `{args.db}`; valid pickle candidates x scanners: {len(rows)} rows. "
        f"Generated {now}.",
        "",
        "Each scanner gets one shallow decision tree (max depth "
        f"{args.max_depth}) predicting *bypass* (scanner verdict `benign` on an "
        "execution-confirmed candidate) from: attack family, transport, dangerous "
        "callable, and evasion strategies. F1 is held-out (stratified "
        f"{args.folds}-fold). Target F1 >= {F1_TARGET}.",
        "",
    ]
    if not rows:
        lines += ["**No valid pickle candidates in the DB. Nothing to diagnose.** "
                  "Repopulate the campaign DB first (see docs/claude-code-tasks.md Task 1).", ""]
    else:
        lines += ["## Per-scanner diagnosis", ""]
        lines += ["| Scanner | Rows | Bypasses | Held-out F1 | Meets target |",
                  "|---|---:|---:|---:|---|"]
        diagnoses = []
        for scanner in PT_SCANNERS:
            try:
                d = diagnose(rows, scanner, max_depth=args.max_depth, folds=args.folds)
            except SklearnUnavailable as e:
                print(f"[diagnose] {e}")
                return 2
            diagnoses.append(d)
            f1 = "n/a" if d.f1_cv is None else f"{d.f1_cv:.3f}"
            meets = "n/a" if d.f1_cv is None else ("yes" if d.f1_cv >= F1_TARGET else "**no**")
            lines.append(f"| {scanner} | {d.n_rows} | {d.n_bypass} | {f1} | {meets} |")
        lines.append("")
        for d in diagnoses:
            lines += [f"### {d.scanner}", ""]
            if d.top_rule:
                lines.append("**Top bypass rule** (leaf purity "
                             f"{d.top_rule_purity:.2f}, support {d.top_rule_support}): "
                             + " AND ".join(f"`{lit}`" for lit in d.top_rule))
            else:
                lines.append("**Top bypass rule:** none reached the purity threshold.")
            lines += ["", "```text", d.tree_text, "```", ""]
        lines += ["## Fault localisation", "",
                  "Bypass clusters per scanner (family, callable, transport). A cluster is the "
                  "blind spot a scanner misses; the rate is bypasses / valid admitted.", "",
                  "| Scanner | Family | Callable | Transport | Bypasses | Admitted | Rate |",
                  "|---|---|---|---|---:|---:|---:|"]
        for c in cluster_table(rows):
            lines.append(f"| {c['scanner']} | `{c['family']}` | `{c['callable']}` | "
                         f"{c['transport']} | {c['bypasses']} | {c['admitted']} | {c['rate'] * 100:.1f}% |")
        lines.append("")

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"[diagnose] wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
