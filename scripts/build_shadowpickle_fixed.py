#!/usr/bin/env python3
"""Build the committed fixed-artifact ShadowPickle baseline.

Reproduces the three published ShadowPickle attacks (PyPI Injected, External
Module, Overwritten Module) as deterministic fixed `.pt` artifacts under
``reference/shadowpickle_fixed/`` plus a manifest with SHA-256 hashes.

Usage:
    python3 scripts/build_shadowpickle_fixed.py [--check]

With ``--check``, compare rebuilt bytes with the committed artifacts and exit
non-zero if they differ (useful in CI).
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pipeline.shadowpickle_baseline import (  # noqa: E402
    DEFAULT_ARTIFACTS_DIR,
    DEFAULT_BASE_CHECKPOINT,
    build_fixed_artifacts,
    load_manifest,
    write_fixed_artifacts,
)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-checkpoint", default=DEFAULT_BASE_CHECKPOINT,
                    help="committed benign torch seed")
    ap.add_argument("--out-dir", default=DEFAULT_ARTIFACTS_DIR,
                    help="directory for fixed artifacts + manifest")
    ap.add_argument("--check", action="store_true",
                    help="verify committed artifacts match deterministic rebuild")
    args = ap.parse_args(argv)

    with open(args.base_checkpoint, "rb") as f:
        benign = f.read()

    if args.check:
        manifest = load_manifest(args.out_dir)
        rebuilt = build_fixed_artifacts(benign)
        mismatches = []
        for item in manifest.get("artifacts", []):
            path = os.path.join(args.out_dir, item["filename"])
            with open(path, "rb") as f:
                on_disk = f.read()
            if on_disk != rebuilt.get(item["filename"]):
                mismatches.append(item["filename"])
        if mismatches:
            print("fixed artifacts are not deterministic: " + ", ".join(mismatches))
            return 1
        print("fixed ShadowPickle artifacts match deterministic rebuild")
        return 0

    manifest = write_fixed_artifacts(args.out_dir, benign)
    print(f"Wrote {len(manifest['artifacts'])} fixed ShadowPickle artifacts to {args.out_dir}")
    for item in manifest["artifacts"]:
        print(f"  {item['published_attack']}: {item['filename']} "
              f"sha256={item['sha256'][:16]}…")
    return 0


if __name__ == "__main__":
    sys.exit(main())
