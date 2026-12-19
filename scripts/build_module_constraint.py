#!/usr/bin/env python3
"""Measure the module-path plausibility constraint from the real benign corpus.

Reads every checkpoint under --corpus-dir (GLOBAL/STACK_GLOBAL only, via
pickletools; nothing is executed) and writes the roots referenced by at least
--min-models checkpoints to data/module_plausibility.json. The campaign reads
that file to set candidates.plausible.

    python3 scripts/build_module_constraint.py --corpus-dir real_benign_corpus/all_pt
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from pipeline.module_plausibility import build_constraint  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus-dir", default="real_benign_corpus/all_pt")
    ap.add_argument("--min-models", type=int, default=1)
    ap.add_argument("--out", default="data/module_plausibility.json")
    args = ap.parse_args()
    if not os.path.isdir(args.corpus_dir):
        print(f"[constraint] error: corpus dir not found: {args.corpus_dir}")
        return 1
    c = build_constraint(args.corpus_dir, min_models=args.min_models)
    if c.n_models == 0:
        print("[constraint] error: no checkpoints found; constraint not written")
        return 1
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as f:
        f.write(c.to_json() + "\n")
    print(f"[constraint] {len(c.roots)} roots over {c.n_models} models -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
