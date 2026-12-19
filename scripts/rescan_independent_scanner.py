#!/usr/bin/env python3
"""Rescan campaign candidates with the independent held-out scanner (T8).

Adds PickleSentry panel verdicts to an existing campaign database without
rerunning the generator or execution oracle. This lets already-generated
candidates be evaluated against the independent scanner that was not part of
the panel used for attack selection.

Usage:
    python3 scripts/rescan_independent_scanner.py \
        --db data/regenbench_campaign.db --backend docker
"""

from __future__ import annotations

import argparse
import concurrent.futures
import os
import sqlite3
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pipeline.db import init_db, log_panel_result  # noqa: E402
from pipeline.scanners import SCANNERS, build_images, run_scan  # noqa: E402

DEFAULT_SCANNER = "picklesentry"


def list_candidates(db_path: str) -> list[tuple[str, str]]:
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(
            "SELECT candidate_id, filepath FROM candidates "
            "WHERE COALESCE(format, 'pt') = 'pt' ORDER BY candidate_id"
        ).fetchall()
    finally:
        conn.close()
    return rows


def rescan(db_path: str, scanner: str = DEFAULT_SCANNER,
           backend: str = "docker", tag: str = ":latest",
           timeout: int = 120, workers: int = 8) -> dict:
    init_db(db_path)
    image = build_images(SCANNERS, tag)[scanner]
    rows = list_candidates(db_path)
    missing = [cid for cid, fp in rows if not fp or not os.path.exists(fp)]
    jobs = [(cid, fp) for cid, fp in rows if fp and os.path.exists(fp)]

    def _one(job):
        cid, fp = job
        t0 = time.time()
        out, err = run_scan(backend, image, fp, timeout=timeout)
        dur = time.time() - t0
        if err or out is None:
            return cid, "error", None, [], err or "no output", dur
        return (cid, out.get("verdict") or "error", out.get("exit_code"),
                out.get("findings") or [], err, dur)

    counts = {"scanned": 0, "benign": 0, "malicious": 0, "error": 0,
              "missing_file": len(missing)}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        for cid, verdict, exit_code, findings, err, dur in ex.map(_one, jobs):
            log_panel_result(db_path, cid, scanner, verdict, exit_code,
                             findings if verdict != "error" else [err], dur)
            counts["scanned"] += 1
            counts[verdict if verdict in ("benign", "malicious", "error") else "error"] += 1
    return counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default="data/regenbench_campaign.db")
    ap.add_argument("--scanner", default=DEFAULT_SCANNER, choices=[DEFAULT_SCANNER])
    ap.add_argument("--backend", choices=["podman", "docker"], default="docker")
    ap.add_argument("--tag", default=":latest")
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args(argv)
    if not os.path.exists(args.db):
        print(f"[t8] error: DB not found: {args.db}")
        return 1
    counts = rescan(args.db, args.scanner, args.backend, args.tag,
                    args.timeout, args.workers)
    print(f"[t8] {args.scanner} rescan of {args.db}: {counts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
