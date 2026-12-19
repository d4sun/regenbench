#!/usr/bin/env python3
"""T9 — write the artifact-evaluation manifest (seeds, images, outputs).

Produces ``docs/artifact-manifest.md`` with the fixed master seeds from
``config/campaign_config.yaml``, container image IDs/digests, the SHA-256 of
the databases and reports that back the paper numbers, and a compact expected-
outputs table read from the live databases. Every value is measured from the
working tree; unavailable optional tools are recorded as such rather than
invented.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


def sha256(path: str) -> str:
    if not os.path.isfile(path):
        return "(missing)"
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def scalar(db: str, sql: str, default: str = "n/a") -> str:
    if not os.path.exists(db):
        return default
    try:
        conn = sqlite3.connect(db)
        row = conn.execute(sql).fetchone()
        conn.close()
        return str(row[0]) if row and row[0] is not None else default
    except sqlite3.Error:
        return default


def image_info(image: str) -> tuple[str, str]:
    try:
        out = subprocess.run(
            ["docker", "image", "inspect", image, "--format",
             "{{.Id}}|{{json .RepoDigests}}"],
            capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return "(docker unavailable)", "(docker unavailable)"
    if out.returncode != 0:
        return "(image not built)", "(image not built)"
    parts = (out.stdout.strip().split("|", 1) + [""])[:2]
    return parts[0] or "(unknown)", parts[1] or "[]"


def seeds_from_config(path: str) -> dict:
    try:
        import yaml
        with open(path) as f:
            cfg = yaml.safe_load(f) or {}
        main = (cfg.get("tiers") or {}).get("main", {})
        return {
            "master_seed": (cfg.get("campaign") or {}).get("master_seed"),
            "guided_seeds": main.get("guided_seeds", []),
            "unguided_seeds": main.get("unguided_seeds", []),
            "campaign_replicates": main.get("campaign_replicates"),
            "base_checkpoint": (cfg.get("campaign") or {}).get("base_checkpoint"),
        }
    except Exception as exc:  # pragma: no cover - optional dependency
        return {"error": str(exc)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="docs/artifact-manifest.md")
    ap.add_argument("--config", default="config/campaign_config.yaml")
    args = ap.parse_args(argv)

    seeds = seeds_from_config(args.config)
    images = [
        "regenbench/base:latest", "regenbench/picklescan:latest",
        "regenbench/modelscan:latest", "regenbench/fickling:latest",
        "regenbench/modeltracer:latest", "regenbench/dynahug:latest",
        "regenbench/gguf:latest", "regenbench/picklesentry:latest",
    ]
    dbs = [
        "data/regenbench_campaign.db", "data/regenbench_feedback_off.db",
        "data/regenbench_shadowpickle_fixed.db", "data/shelf_life.db",
        "data/regenbench_feedback_ablation.db", "data/regenbench_novel_bypass.db",
    ]
    reports = [
        "docs/evaluation-report.md", "docs/diagnosis-report.md",
        "docs/closed-loop-report.md", "docs/feedback-ablation-report.md",
        "docs/payload-library.md", "docs/reproducibility.md",
        "data/module_plausibility.json",
        "data/picklesentry_fp.json",
    ]
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"],
                                capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:
        commit = "(unknown)"

    lines = [
        "# Artifact Evaluation Manifest (T9)",
        "",
        f"Generated {datetime.now(timezone.utc).isoformat()}.",
        f"- Git commit: `{commit}`",
        f"- Host Python: {platform.python_version()} / {platform.platform()}",
        f"- Master seeds config: `{args.config}`",
        "",
        "## Fixed seeds",
        "",
        f"- master seed (`scripts/run_full_process.sh`): `{seeds.get('master_seed')}`",
        f"- guided seeds: `{seeds.get('guided_seeds', [])}`",
        f"- unguided seeds: `{seeds.get('unguided_seeds', [])}`",
        f"- campaign replicates: `{seeds.get('campaign_replicates')}`",
        f"- base checkpoint: `{seeds.get('base_checkpoint')}`",
        "",
        "## Container images",
        "",
        "| Image | Image ID | RepoDigests |",
        "|---|---|---|",
    ]
    for image in images:
        image_id, digests = image_info(image)
        lines.append(f"| `{image}` | `{image_id}` | `{digests}` |")
    lines += [
        "",
        "## Data and reports (SHA-256)",
        "",
        "| Path | SHA-256 |",
        "|---|---|",
    ]
    for path in dbs + reports:
        lines.append(f"| `{path}` | `{sha256(path)}` |")
    lines += [
        "",
        "## Expected outputs (measured from the DBs)",
        "",
        "| Quantity | Value | Source |",
        "|---|---:|---|",
        f"| Campaign candidates | {scalar('data/regenbench_campaign.db', 'SELECT COUNT(*) FROM candidates')} | `data/regenbench_campaign.db` |",
        f"| Campaign runs | {scalar('data/regenbench_campaign.db', 'SELECT COUNT(DISTINCT run_id) FROM candidates')} | `data/regenbench_campaign.db` |",
        f"| Execution-valid candidates | {scalar('data/regenbench_campaign.db', 'SELECT COUNT(*) FROM campaign_fitness WHERE is_valid=1')} | `data/regenbench_campaign.db` |",
        f"| Shelf-life rescans | {scalar('data/shelf_life.db', 'SELECT COUNT(*) FROM rescans')} | `data/shelf_life.db` |",
        f"| Feedback-only ablation runs | {scalar('data/regenbench_feedback_ablation.db', 'SELECT COUNT(DISTINCT run_id) FROM candidates', 'not run')} | `data/regenbench_feedback_ablation.db` |",
        f"| NOVEL_BYPASS campaign runs | {scalar('data/regenbench_novel_bypass.db', 'SELECT COUNT(DISTINCT run_id) FROM candidates', 'not run')} | `data/regenbench_novel_bypass.db` |",
        "",
        "## Regeneration",
        "",
        "```sh",
        "uv run bash scripts/run_full_process.sh",
        "# or a documented subset, e.g.:",
        "SKIP_STEPS=crawl,oracle,calibrate,gguf,differential,disclosure uv run bash scripts/run_full_process.sh",
        "```",
        "",
        "The full process writes reports to `docs/` and snapshots artifacts under",
        "`results/<timestamp>/`. Optional ablations are gated by `RUN_ABLATIONS=1`.",
        "",
    ]
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as f:
        f.write("\n".join(lines).rstrip("\n") + "\n")
    print(f"[artifact-manifest] wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
