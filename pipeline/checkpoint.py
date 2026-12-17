"""Append-only JSONL checkpoints so long per-model runs can resume after a failure.

Each finished item is appended as one JSON line keyed by a stable id (for
example ``pt:<sha256>``). A rerun loads the file, skips every key already
present, and appends only the rest. A torn last line (from a kill mid-write)
is ignored, so the item it belonged to is simply processed again.
"""

from __future__ import annotations

import json
import os


def load(path: str) -> dict[str, dict]:
    """Return {key: record} for every complete line in the checkpoint file."""
    done: dict[str, dict] = {}
    if not os.path.exists(path):
        return done
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue  # torn write: process this item again
            key = rec.get("_key")
            if key:
                done[key] = rec
    return done


def append(path: str, key: str, record: dict) -> None:
    """Durably append one record. The key is stored so load() can find it."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    line = json.dumps({"_key": key, **record}, sort_keys=True)
    with open(path, "a") as f:
        f.write(line + "\n")
        f.flush()
        os.fsync(f.fileno())


def strip_key(record: dict) -> dict:
    """Return the record without the checkpoint key, as it appeared originally."""
    return {k: v for k, v in record.items() if k != "_key"}


def discard(path: str) -> None:
    """Remove the checkpoint once the final report has been written."""
    if os.path.exists(path):
        os.remove(path)
