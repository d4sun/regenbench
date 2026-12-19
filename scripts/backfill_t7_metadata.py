#!/usr/bin/env python3
"""Backfill T7 metadata for campaign rows generated before the payload library.

The T7 payload-library and module-path plausibility wiring is applied by the
campaign drivers when candidates are generated. Campaign databases produced
before that wiring (or by an older driver) still have ``NULL`` in
``candidates.plausible`` / ``campaign_fitness.plausible`` and an empty
``candidates.payload_kind``. This script fills those columns **from the
artifacts already on disk** without regenerating or re-executing anything:

* ``plausible``: every module root referenced by the artifact's pickle
  GLOBAL/STACK_GLOBAL stream must appear in the measured benign-corpus root
  distribution (``data/module_plausibility.json``). ``NULL`` when the stream
  references no modules (nothing assessable).
* ``payload_kind``: classified from the payload string embedded in the pickle
  (legacy candidates used the single ``sentinel_write`` payload). New rows
  already carry their recorded kind and are left untouched.

Nothing is ever unpickled. The script is idempotent and safe to run on a live
campaign database.

Usage:
    python3 scripts/backfill_t7_metadata.py --db data/regenbench_campaign.db
"""

from __future__ import annotations

import argparse
import io
import os
import pickletools
import sqlite3
import sys
import zipfile

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pipeline.db import init_db  # noqa: E402
from pipeline.module_plausibility import (  # noqa: E402
    ModulePathConstraint,
    build_constraint,
)

DEFAULT_CONSTRAINT = "data/module_plausibility.json"
DEFAULT_CORPUS = "real_benign_corpus/all_pt"
_STRING_OPS = {
    "SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8",
    "SHORT_BINSTRING", "BINSTRING", "STRING",
}


def _pickle_stream(blob: bytes) -> bytes:
    """Return the pickle stream from a torch zip or a raw pickle blob."""
    if blob[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                for name in zf.namelist():
                    if name.endswith("data.pkl"):
                        return zf.read(name)
        except zipfile.BadZipFile:
            return b""
    return blob


def payload_strings(blob: bytes) -> list[str]:
    """Collect the string operands embedded in the artifact's pickle stream."""
    out: list[str] = []
    try:
        for _op, arg, _pos in pickletools.genops(_pickle_stream(blob)):
            if isinstance(arg, str):
                out.append(arg)
            elif isinstance(arg, bytes):
                out.append(arg.decode("utf-8", "replace"))
    except Exception:
        pass
    return out


def classify_payload(blob: bytes) -> str:
    """Best-effort classification of a legacy candidate's payload library kind."""
    text = "\n".join(payload_strings(blob))
    if "regenbench_exfil" in text or "exfil:" in text:
        return "local_exfil"
    if "time.sleep(" in text and ("staged" in text or "trigger" in text):
        return "staged_delay"
    if "os.environ" in text and ("env:" in text or "environ" in text):
        return "env_read"
    if "write('1')" in text or 'write("1")' in text or "f.write('1')" in text:
        return "sentinel_write"
    return "unrecorded"


def load_constraint(path: str, corpus_dir: str) -> ModulePathConstraint:
    if os.path.exists(path):
        with open(path) as f:
            return ModulePathConstraint.from_json(f.read())
    if not os.path.isdir(corpus_dir):
        raise FileNotFoundError(
            f"neither {path} nor corpus dir {corpus_dir} exists; "
            "run scripts/build_module_constraint.py first")
    constraint = build_constraint(corpus_dir)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as f:
        f.write(constraint.to_json() + "\n")
    return constraint


def backfill(db_path: str, constraint_path: str = DEFAULT_CONSTRAINT,
             corpus_dir: str = DEFAULT_CORPUS,
             dry_run: bool = False) -> dict:
    """Fill T7 columns from artifacts; returns a count summary."""
    init_db(db_path)
    constraint = load_constraint(constraint_path, corpus_dir)
    conn = sqlite3.connect(db_path)
    counts = {"rows": 0, "plausible": 0, "implausible": 0, "unassessed": 0,
              "payload_kind_filled": 0, "missing_file": 0}
    try:
        rows = conn.execute(
            "SELECT candidate_id, filepath, payload_kind "
            "FROM candidates WHERE COALESCE(format, 'pt') = 'pt'"
        ).fetchall()
        updates = []
        for cid, filepath, payload_kind in rows:
            counts["rows"] += 1
            if not filepath or not os.path.exists(filepath):
                counts["missing_file"] += 1
                continue
            with open(filepath, "rb") as f:
                blob = f.read()
            flag = constraint.is_artifact_plausible(blob)
            plausible = None if flag is None else int(flag)
            if plausible is None:
                counts["unassessed"] += 1
            elif plausible:
                counts["plausible"] += 1
            else:
                counts["implausible"] += 1
            kind = payload_kind or classify_payload(blob)
            if not payload_kind:
                counts["payload_kind_filled"] += 1
            updates.append((plausible, kind, cid))
        if not dry_run:
            conn.executemany(
                "UPDATE candidates SET plausible = ?, payload_kind = ? "
                "WHERE candidate_id = ?", updates)
            # campaign_fitness mirrors the candidate flag for report queries.
            conn.executemany(
                "UPDATE campaign_fitness SET plausible = ? WHERE candidate_id = ?",
                [(u[0], u[2]) for u in updates if u[0] is not None])
            conn.commit()
    finally:
        conn.close()
    return counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default="data/regenbench_campaign.db")
    ap.add_argument("--constraint", default=DEFAULT_CONSTRAINT)
    ap.add_argument("--corpus-dir", default=DEFAULT_CORPUS)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    if not os.path.exists(args.db):
        print(f"[t7-backfill] error: DB not found: {args.db}")
        return 1
    counts = backfill(args.db, args.constraint, args.corpus_dir, args.dry_run)
    prefix = "dry-run " if args.dry_run else ""
    print(f"[t7-backfill] {prefix}{args.db}: {counts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
