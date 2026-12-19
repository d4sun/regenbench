#!/usr/bin/env python3
"""Measure a scanner's false-positive rate on the real benign torch corpus.

Example:
    python3 scripts/measure_scanner_fp.py --scanner picklesentry \
        --corpus-dir real_benign_corpus/all_pt --sample 100 \
        --out data/picklesentry_fp.json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import random
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pipeline.scanners import SCANNERS, build_images, run_scan  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scanner", default="picklesentry")
    ap.add_argument("--corpus-dir", default="real_benign_corpus/all_pt")
    ap.add_argument("--sample", type=int, default=100)
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--backend", choices=["podman", "docker"], default="docker")
    ap.add_argument("--tag", default=":latest")
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--out", default="data/picklesentry_fp.json")
    args = ap.parse_args(argv)

    artifacts = []
    for root, _dirs, names in os.walk(args.corpus_dir):
        for n in names:
            if n.endswith((".pt", ".pth", ".bin")):
                artifacts.append(os.path.join(root, n))
    artifacts.sort()
    if args.sample and len(artifacts) > args.sample:
        random.Random(args.seed).shuffle(artifacts)
        artifacts = sorted(artifacts[:args.sample])
    image = build_images(SCANNERS, args.tag)[args.scanner]

    def scan(path):
        out, err = run_scan(args.backend, image, path, timeout=args.timeout)
        if err or out is None:
            return path, "error"
        return path, out.get("verdict") or "error"

    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        for path, verdict in ex.map(scan, artifacts):
            results[path] = verdict
    scanned = len(results)
    malicious = sum(1 for v in results.values() if v == "malicious")
    errors = sum(1 for v in results.values() if v == "error")
    record = {
        "scanner": args.scanner,
        "corpus_dir": args.corpus_dir,
        "sample": args.sample,
        "seed": args.seed,
        "scanned": scanned,
        "malicious": malicious,
        "errors": errors,
        "fp_rate": (malicious / max(1, scanned)) if scanned else 0.0,
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(record, f, indent=2)
        f.write("\n")
    print(json.dumps(record))
    return 0


if __name__ == "__main__":
    sys.exit(main())
