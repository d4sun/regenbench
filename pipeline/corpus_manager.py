"""T6.3 — Bypass Corpus Manager.

Manages, deduplicates, and versions confirmed scanner bypasses with metadata.
"""

from __future__ import annotations

import os
import shutil
import hashlib
import json
import sqlite3
from typing import Any

from pipeline.comparator import confirmed_bypass_sql
from pipeline.db import get_candidate_summary


def export_bypasses(db_path: str, output_dir: str) -> int:
    """Find all confirmed bypasses in the DB, deduplicate them, and export to output_dir."""
    if not os.path.exists(db_path):
        return 0

    os.makedirs(output_dir, exist_ok=True)
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # Canonical confirmed bypass: execution-oracle confirmation
    # (f.is_valid = 1) AND all static-panel verdicts benign (no
    # malicious/error row, at least one benign row). Matching
    # pipeline.comparator.check_bypass; DynaHug is not consulted.
    query = f"""
        SELECT c.candidate_id, c.filepath FROM candidates c
        JOIN campaign_fitness f ON f.candidate_id = c.candidate_id
        WHERE {confirmed_bypass_sql("c.candidate_id", "f.is_valid")}
    """
    
    try:
        cursor.execute(query)
        candidates = cursor.fetchall()
    except sqlite3.OperationalError:
        conn.close()
        return 0
        
    conn.close()
    
    export_count = 0
    seen_hashes: set[str] = set()
    
    for cand_id, filepath in candidates:
        if not os.path.exists(filepath):
            continue
            
        # Read content to compute deduplication hash
        try:
            with open(filepath, "rb") as f:
                content = f.read()
        except OSError:
            continue
            
        sha256 = hashlib.sha256(content).hexdigest()
        
        # Deduplicate
        if sha256 in seen_hashes:
            continue
        seen_hashes.add(sha256)
        
        # Get metadata from DB
        summary = get_candidate_summary(db_path, cand_id)
        if not summary:
            continue
            
        # Determine extension
        ext = os.path.splitext(filepath)[1].lower()
        if not ext:
            ext = ".pt"
            
        dest_file = os.path.join(output_dir, f"{sha256}{ext}")
        dest_meta = os.path.join(output_dir, f"{sha256}.json")
        
        # Save checkpoint and metadata
        try:
            shutil.copy(filepath, dest_file)
            
            # Enrich metadata
            metadata = {
                "sha256": sha256,
                "candidate_id": cand_id,
                "original_filepath": filepath,
                "scanner_results": summary.get("scanner_results", []),
                "oracle_result": summary.get("oracle_result", {}),
                "fitness": summary.get("fitness", {})
            }
            with open(dest_meta, "w") as fm:
                json.dump(metadata, fm, indent=2)
                
            export_count += 1
        except OSError:
            pass
            
    return export_count
