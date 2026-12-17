#!/usr/bin/env python3
"""Build the flat corpus views the pipeline reads, from the crawl manifest.

For every manifest entry, creates a hard link named ``<cluster>__<owner>_<repo>.<ext>``
in ``real_benign_corpus/all_pt`` (PT) or ``real_benign_corpus/all_gguf`` (GGUF).
Before linking, it verifies that each file exists and that its SHA-256 matches
the manifest, and it stops if any entry is broken.

Usage:
    uv run python scripts/link_corpus_views.py
    uv run python scripts/link_corpus_views.py --manifest data/crawled/seed_manifest.json \
        --corpus-root data/crawled --out real_benign_corpus
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest", default="data/crawled/seed_manifest.json")
    ap.add_argument("--corpus-root", default="data/crawled",
                    help="directory the manifest's local_path values are relative to (its parent)")
    ap.add_argument("--out", default="real_benign_corpus")
    args = ap.parse_args()

    with open(args.manifest) as f:
        models = json.load(f)["models"]
    base = os.path.dirname(os.path.abspath(args.corpus_root))

    problems = []
    for m in models:
        src = os.path.join(base, m["local_path"])
        if not os.path.exists(src):
            problems.append(f"missing: {m['local_path']}")
        elif sha256_file(src) != m["sha256"]:
            problems.append(f"hash mismatch: {m['local_path']}")
    if problems:
        print(f"[views] {len(problems)} problem(s); nothing linked:")
        for p in problems[:20]:
            print("  " + p)
        return 1

    counts = {"pt": 0, "gguf": 0}
    for m in models:
        fmt = m.get("format", "pt")
        ext = "bin" if fmt == "pt" else "gguf"
        dst_dir = os.path.join(args.out, f"all_{fmt}")
        os.makedirs(dst_dir, exist_ok=True)
        name = f"{m['cluster']}__{m['repo_id'].replace('/', '_')}.{ext}"
        dst = os.path.join(dst_dir, name)
        if os.path.lexists(dst):
            os.remove(dst)
        os.link(os.path.join(base, m["local_path"]), dst)
        counts[fmt] += 1

    print(f"[views] linked {counts['pt']} PT -> {args.out}/all_pt, "
          f"{counts['gguf']} GGUF -> {args.out}/all_gguf")
    return 0


if __name__ == "__main__":
    sys.exit(main())
