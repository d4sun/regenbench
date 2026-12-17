#!/usr/bin/env python3
"""Crawl the real benign corpus, in parallel, and write the seed manifest.

One script for both corpora:

* Hugging Face Hub (default): ``pytorch_model.bin`` (PT) and ``*.gguf`` (GGUF)
  for the five task clusters. Every (cluster, format) pair is a *job*; all jobs
  share one thread pool, so listing, metadata lookups and downloads overlap
  across clusters and formats instead of running one cluster at a time.
* ``--demo-gguf``: the small set of real GGUF files (TinyLlama "stories" and
  llama.cpp vocab files) used by the GGUF format demo. Fetched in parallel
  with the stdlib; partial downloads go to ``*.part`` and are renamed on
  completion, so an interrupted run never leaves a truncated file behind.

Safety filters: private/gated/disabled repos are skipped; repos HuggingFace
flags ``danger``/``blocked`` are excluded (``caution`` is not, because HF
stamps every pickle with it); files above ``--max-size`` are skipped.
Duplicates are removed by SHA-256. Provenance is written to
``<out-dir>/seed_manifest.json``.

Resuming: entries already in the manifest are kept. Files on disk that the
manifest does not know about are hashed and recorded (backfill).

Usage::

    uv run python scripts/crawl_benign.py --workers 16 --limit-per-cluster 25
    uv run python scripts/crawl_benign.py --demo-gguf --out-dir data/gguf_benign_corpus
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Iterator

from huggingface_hub import HfApi, hf_hub_download
from huggingface_hub.utils import HfHubHTTPError

CLUSTERS = [
    "text-generation",
    "text-classification",
    "feature-extraction",
    "token-classification",
    "question-answering",
]

# Demo GGUF sources: (url, path relative to the output directory).
DEMO_GGUF_SOURCES: list[tuple[str, str]] = [
    ("https://huggingface.co/ggml-org/models/resolve/main/tinyllamas/stories260K.gguf",
     "tinyllamas/stories260K.gguf"),
    ("https://huggingface.co/ggml-org/models/resolve/main/tinyllamas/stories260K-infill.gguf",
     "tinyllamas/stories260K-infill.gguf"),
    ("https://huggingface.co/ggml-org/models/resolve/main/tinyllamas/stories260K-be.gguf",
     "tinyllamas/stories260K-be.gguf"),
    ("https://huggingface.co/ggml-org/models/resolve/main/tinyllamas/stories15M-q4_0.gguf",
     "tinyllamas/stories15M-q4_0.gguf"),
    ("https://huggingface.co/ggml-org/models/resolve/main/tinyllamas/stories15M-q8_0.gguf",
     "tinyllamas/stories15M-q8_0.gguf"),
] + [
    (f"https://raw.githubusercontent.com/ggml-org/llama.cpp/master/models/ggml-vocab-{name}.gguf",
     f"vocab/ggml-vocab-{name}.gguf")
    for name in (
        "aquila", "baichuan", "bert-bge", "command-r", "deepseek-coder", "deepseek-llm",
        "falcon", "gemma-4", "gpt-2", "gpt-neox", "llama-bpe", "llama-spm", "mpt",
        "nomic-bert-moe", "phi-3", "qwen2", "qwen35", "refact", "starcoder",
    )
]

PRINT_LOCK = threading.Lock()

# Split GGUF shards ("...-00001-of-00006.gguf") are parts of one model, not loadable on their own.
SHARD_RE = re.compile(r"-\d{5}-of-\d{5}\.gguf$")


def log(msg: str) -> None:
    with PRINT_LOCK:
        print(msg, flush=True)


# --------------------------------------------------------------------------- #
# HuggingFace helpers
# --------------------------------------------------------------------------- #

def call_api_with_retry(func, *args, **kwargs):
    """Call a HF API function, honouring 429 Retry-After and retrying transient errors."""
    retries = 5
    for attempt in range(retries):
        try:
            return func(*args, **kwargs)
        except HfHubHTTPError as e:
            if e.response is not None and e.response.status_code == 429:
                retry_after = int(e.response.headers.get("Retry-After", 60))
                log(f"[rate-limit] 429 Too Many Requests; sleeping {retry_after + 5}s "
                    f"(attempt {attempt + 1}/{retries})")
                time.sleep(retry_after + 5)
            else:
                raise
        except Exception as e:  # network blips, SSL EOF, timeouts
            if attempt == retries - 1:
                raise
            log(f"[warning] API call failed: {e}. Retrying in 5 seconds...")
            time.sleep(5)
    raise RuntimeError("API retries exhausted")


def is_security_unsafe(security) -> bool:
    """True when HF flags a *dangerous* file (``danger``/``blocked``) in the repo.

    ``caution`` is deliberately ignored: HF stamps every pickle file with it, and
    excluding it would reject the whole pickle-based corpus. Unknown or unscanned
    repos pass (fail-open; we cannot prove them unsafe).
    """
    if not isinstance(security, dict):
        return False
    for issue in security.get("filesWithIssues") or []:
        if isinstance(issue, dict) and issue.get("level") in ("danger", "blocked"):
            return True
        if isinstance(issue, str):  # older API shape: bare filename list
            return True
    return False


def file_info(api: HfApi, repo_id: str, match) -> list[dict[str, Any]]:
    """Return metadata for the repo's files whose name satisfies ``match``."""
    info = call_api_with_retry(api.model_info, repo_id, files_metadata=True, securityStatus=True)
    security = getattr(info, "security_repo_status", None)
    out = []
    for sib in info.siblings or []:
        name = getattr(sib, "rfilename", None)
        if name and match(name):
            size = getattr(sib, "size", None)
            lfs = getattr(sib, "lfs", None)
            if size is None and lfs is not None:
                size = getattr(lfs, "size", None)
            out.append({"path": name, "size": size, "security": security})
    return out


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- #
# Shared state across all jobs
# --------------------------------------------------------------------------- #

@dataclass
class Job:
    cluster: str
    fmt: str                     # "pt" or "gguf"
    limit: int
    accepted: list[dict[str, Any]] = field(default_factory=list)
    pending: int = 0             # submitted, not yet finished
    models: Iterator | None = None

    @property
    def key(self) -> str:
        return f"{self.cluster}/{self.fmt}"


@dataclass
class Shared:
    seen_hashes: set[str]
    lock: threading.Lock = field(default_factory=threading.Lock)


def _is_candidate_repo(m) -> bool:
    return not (getattr(m, "private", False) or getattr(m, "gated", False)
                or getattr(m, "disabled", None))


def _pick_file(job: Job, m) -> tuple[str, Any] | None:
    """Cheap pre-filter from the listing: does the repo advertise a candidate file?"""
    names = [getattr(s, "rfilename", None) for s in (getattr(m, "siblings", None) or [])]
    if job.fmt == "pt":
        return ("pytorch_model.bin", None) if "pytorch_model.bin" in names else None
    gguf = [n for n in names if n and n.endswith(".gguf")]
    return (gguf, None) if gguf else None


def process_candidate(api: HfApi, job: Job, m, shared: Shared, args) -> dict[str, Any] | None:
    """Filter, download, hash and dedup one model. Returns metadata if newly accepted."""
    if not _is_candidate_repo(m) or _pick_file(job, m) is None:
        return None

    if args.pace:
        time.sleep(args.pace)

    if job.fmt == "pt":
        infos = file_info(api, m.id, lambda n: n == "pytorch_model.bin")
    else:
        infos = file_info(api, m.id, lambda n: n.endswith(".gguf") and not SHARD_RE.search(n))
        infos.sort(key=lambda x: x.get("size") or float("inf"))  # smallest quant first
        infos = infos[:1]
    if not infos:
        return None
    finfo = infos[0]

    if is_security_unsafe(finfo.get("security")):
        log(f"  [skip] {m.id} flagged security-unsafe by HuggingFace; excluding")
        return None

    size = finfo["size"]
    if size is None or size > args.max_size:
        return None

    filename = finfo["path"]
    dest_dir = os.path.join(args.out_dir, job.cluster, m.id.replace("/", "_"))
    # Same layout hf_hub_download writes (subfolders kept), so the existence check
    # below finds a file from an earlier run instead of downloading it again.
    dest_path = os.path.join(dest_dir, filename)
    likes = getattr(m, "likes", 0) or 0
    downloads = getattr(m, "downloads", 0) or 0
    fmt_label = job.fmt

    def record(sha: str, path: str, crawled_at: str) -> dict[str, Any]:
        return {
            "repo_id": m.id,
            "likes": likes,
            "downloads": downloads,
            "size": os.path.getsize(path),
            "sha256": sha,
            "local_path": os.path.relpath(path, start=os.path.dirname(args.out_dir)),
            "cluster": job.cluster,
            "format": fmt_label,
            "provenance": {
                "source": "Hugging Face Hub",
                "url": f"https://huggingface.co/{m.id}/blob/main/{filename}",
                "crawled_at": crawled_at,
            },
        }

    # Already on disk (resumed run): record it only if the manifest does not know it.
    if os.path.exists(dest_path):
        sha = sha256_file(dest_path)
        with shared.lock:
            if sha in shared.seen_hashes:
                return None
            shared.seen_hashes.add(sha)
        md = record(sha, dest_path, time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(os.path.getmtime(dest_path))))
        log(f"  [backfill] {m.id} recorded from existing download")
        return md

    log(f"[crawl] {job.key}: downloading {m.id}/{filename} ({size / (1 << 20):.2f} MB)")
    try:
        downloaded = call_api_with_retry(
            hf_hub_download, repo_id=m.id, filename=filename, local_dir=dest_dir)
    except Exception as e:
        log(f"  [warning] failed to download {m.id}: {e}")
        return None

    sha = sha256_file(downloaded)
    with shared.lock:
        duplicate = sha in shared.seen_hashes
        if not duplicate:
            shared.seen_hashes.add(sha)
    if duplicate:
        log(f"  [skip] {m.id} is a duplicate (SHA256 already in corpus)")
        # Only delete a copy at a different path. The same path is the copy the
        # manifest already records, and deleting it would lose that model.
        if os.path.abspath(downloaded) != os.path.abspath(dest_path):
            try:
                os.remove(downloaded)
            except OSError:
                pass
        return None

    md = record(sha, downloaded, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    log(f"  [success] {md['local_path']} | SHA256 {sha[:16]}...")
    return md


def run_jobs(api: HfApi, jobs: list[Job], shared: Shared, args) -> None:
    """Drive all jobs through one thread pool, round-robin, without over-submitting.

    Listing is lazy, so each job's model iterator is advanced only when the pool
    has room. A job stops once it has accepted `limit` models (or its listing is
    exhausted); overshoot is bounded by the pool size and trimmed by the cap.
    """
    for job in jobs:
        job.models = iter(call_api_with_retry(
            api.list_models, filter=job.cluster, sort="likes",
            limit=args.scan_cap, full=True))

    max_inflight = max(2 * args.workers, 4)
    inflight: dict[cf.Future, Job] = {}
    active = list(jobs)
    with cf.ThreadPoolExecutor(max_workers=args.workers) as pool:
        while active or inflight:
            # Top up the pool, cycling through jobs so every cluster/format advances.
            while len(inflight) < max_inflight and active:
                progressed = False
                for job in list(active):
                    # Stop on accepted models only: rejected candidates must not use up the
                    # budget. In-flight overshoot is bounded by max_inflight and trimmed later.
                    if len(job.accepted) >= job.limit:
                        active.remove(job)
                        continue
                    try:
                        m = next(job.models)
                    except StopIteration:
                        active.remove(job)
                        continue
                    except Exception as e:  # listing failed mid-way; drop this job only
                        log(f"[error] listing {job.key} failed: {e}")
                        active.remove(job)
                        continue
                    fut = pool.submit(_safe_process, api, job, m, shared, args)
                    inflight[fut] = job
                    job.pending += 1
                    progressed = True
                    if len(inflight) >= max_inflight:
                        break
                if not progressed:
                    break
            if not inflight:
                break
            done, _ = cf.wait(inflight, return_when=cf.FIRST_COMPLETED)
            for fut in done:
                job = inflight.pop(fut)
                job.pending -= 1
                md = fut.result()
                if md is not None:
                    job.accepted.append(md)


def _safe_process(api, job, m, shared, args):
    try:
        return process_candidate(api, job, m, shared, args)
    except Exception as e:  # one bad repo must not stop the crawl
        log(f"  [error] {getattr(m, 'id', '?')}: {e}")
        return None


# --------------------------------------------------------------------------- #
# Demo GGUF corpus (--demo-gguf)
# --------------------------------------------------------------------------- #

def _fetch_demo(url: str, dest: str, attempts: int = 8) -> str:
    """Stream one file to ``dest`` with retries; skips files already present."""
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        return "skip"
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    part = dest + ".part"
    for attempt in range(1, attempts + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "regenbench-crawl"})
            with urllib.request.urlopen(req, timeout=120) as resp, open(part, "wb") as f:
                while True:
                    chunk = resp.read(1 << 16)
                    if not chunk:
                        break
                    f.write(chunk)
            os.replace(part, dest)
            return "ok"
        except OSError as e:  # URLError, SSL EOF and resets are OSError subclasses
            if attempt == attempts:
                raise
            log(f"[retry] {os.path.basename(dest)}: {e} (attempt {attempt}/{attempts})")
            time.sleep(min(30, 3 * attempt))
    raise RuntimeError("unreachable")


def crawl_demo_gguf(out_dir: str, workers: int) -> int:
    total = 0
    missing: list[str] = []
    with cf.ThreadPoolExecutor(max_workers=min(workers, 4)) as pool:  # GitHub/HF throttle hard
        futs = {
            pool.submit(_fetch_demo, url, os.path.join(out_dir, rel)): rel
            for url, rel in DEMO_GGUF_SOURCES
        }
        for fut in cf.as_completed(futs):
            rel = futs[fut]
            try:
                status = fut.result()
            except Exception as e:
                log(f"[warning] {rel}: {e}")
                missing.append(rel)
                continue
            size = os.path.getsize(os.path.join(out_dir, rel))
            total += size
            log(f"{status:4s} {rel:45s} {size / 1e6:8.2f} MB")
    log(f"demo GGUF corpus: {out_dir} ({total / 1e6:.1f} MB)")
    if missing:
        log(f"[crawl] {len(missing)} demo file(s) still missing; rerun the same command to retry: "
            + ", ".join(missing))
        return 1
    return 0


# --------------------------------------------------------------------------- #
# Manifest
# --------------------------------------------------------------------------- #

def load_manifest(path: str) -> tuple[list[dict[str, Any]], set[str]]:
    if not os.path.exists(path):
        return [], set()
    try:
        with open(path) as f:
            existing = json.load(f)
    except Exception as e:
        log(f"[warning] could not read existing manifest {path}: {e}")
        return [], set()
    models = existing.get("models", [])
    hashes = {m["sha256"] for m in models if m.get("sha256")}
    log(f"[crawl] resuming: {len(models)} models in manifest, {len(hashes)} known hashes")
    return models, hashes


def orphan_files(out_dir: str, kept_local: set[str]) -> list[str]:
    """Checkpoints on disk that the manifest does not list. Read-only."""
    out = []
    for dirpath, _dirs, names in os.walk(out_dir):
        for n in names:
            if n == "pytorch_model.bin" or n.endswith(".gguf"):
                p = os.path.join(dirpath, n)
                if os.path.relpath(p, start=os.path.dirname(out_dir)) not in kept_local:
                    out.append(p)
    return out


def prune_unlisted(out_dir: str, kept_local: set[str]) -> int:
    """Delete checkpoints on disk that the manifest does not list (overshoot / dupes)."""
    pruned = 0
    for dirpath, _dirs, names in os.walk(out_dir):
        for n in names:
            if not (n == "pytorch_model.bin" or n.endswith(".gguf")):
                continue
            p = os.path.join(dirpath, n)
            rel = os.path.relpath(p, start=os.path.dirname(out_dir))
            if rel in kept_local:
                continue
            try:
                os.remove(p)
                pruned += 1
            except OSError:
                pass
    return pruned


def adopt_orphans(out_dir: str, known: set[str], listed_locals: set[str]) -> list[dict[str, Any]]:
    """Record checkpoints on disk that the manifest does not list (no API calls).

    Repo id is taken from the directory name (``_`` for ``/``), cluster from the
    first path component, format from the extension. ``likes``/``downloads`` stay 0.
    Files whose hash is already recorded are left alone (duplicates stay on disk).
    """
    adopted: list[dict[str, Any]] = []
    root = os.path.dirname(out_dir)
    for dirpath, _dirs, names in os.walk(out_dir):
        for n in sorted(names):
            if not (n == "pytorch_model.bin" or n.endswith(".gguf")):
                continue
            path = os.path.join(dirpath, n)
            rel = os.path.relpath(path, start=root)
            if rel in listed_locals:
                continue
            parts = os.path.relpath(path, start=out_dir).split(os.sep)
            if len(parts) < 3:
                continue
            cluster, repo_dir = parts[0], parts[1]
            sha = sha256_file(path)
            if sha in known:
                continue
            known.add(sha)
            fmt = "pt" if n == "pytorch_model.bin" else "gguf"
            adopted.append({
                "repo_id": repo_dir.replace("_", "/", 1),
                "likes": 0,
                "downloads": 0,
                "size": os.path.getsize(path),
                "sha256": sha,
                "local_path": rel,
                "cluster": cluster,
                "format": fmt,
                "provenance": {
                    "source": "Hugging Face Hub",
                    "url": f"https://huggingface.co/{repo_dir.replace('_', '/', 1)}",
                    "crawled_at": time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(os.path.getmtime(path))),
                },
            })
    return adopted


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--clusters", default=",".join(CLUSTERS),
                    help="comma-separated task clusters")
    ap.add_argument("--limit-per-cluster", type=int, default=25,
                    help="target total models per cluster and format (manifest entries count)")
    ap.add_argument("--max-size", type=int, default=134217728,
                    help="skip files larger than this many bytes (default 128 MiB)")
    ap.add_argument("--out-dir", default="data/crawled", help="corpus and manifest directory")
    ap.add_argument("--scan-cap", type=int, default=20000,
                    help="models to scan per cluster listing, most-liked first")
    ap.add_argument("--workers", type=int, default=16,
                    help="total download/metadata threads shared by all jobs")
    ap.add_argument("--pace", type=float, default=0.0,
                    help="seconds to sleep before each candidate (0 = rely on 429 retry)")
    ap.add_argument("--format", choices=["pt", "gguf", "both"], default="both")
    ap.add_argument("--adopt-orphans", action="store_true",
                    help="also record checkpoints on disk that the manifest does not list "
                         "(no API calls; likes/downloads stay 0)")
    ap.add_argument("--demo-gguf", action="store_true",
                    help="fetch the small demo GGUF set (TinyLlama + llama.cpp vocab) "
                         "into --out-dir instead of crawling the Hub")
    args = ap.parse_args()

    if args.demo_gguf:
        return crawl_demo_gguf(args.out_dir, args.workers)

    clusters = [c.strip() for c in args.clusters.split(",") if c.strip()]
    fmts = ["pt", "gguf"] if args.format == "both" else [args.format]
    manifest_path = os.path.join(args.out_dir, "seed_manifest.json")
    prior, known = load_manifest(manifest_path)
    shared = Shared(seen_hashes=known)

    # --limit-per-cluster is a TOTAL per (cluster, format). Models already in the
    # manifest count toward it, so a rerun only fills the gap.
    have: dict[tuple[str, str], int] = {}
    for m in prior:
        k = (m["cluster"], m.get("format", "pt"))
        have[k] = have.get(k, 0) + 1
    jobs = [Job(cluster=c, fmt=f, limit=max(0, args.limit_per_cluster - have.get((c, f), 0)))
            for c in clusters for f in fmts]
    for job in jobs:
        log(f"[crawl] {job.key}: {have.get((job.cluster, job.fmt), 0)} in manifest, "
            f"need {job.limit} more")
    t0 = time.time()
    run_jobs(HfApi(), jobs, shared, args)

    new_models: list[dict[str, Any]] = []
    for job in jobs:
        kept = sorted(job.accepted, key=lambda r: r["likes"], reverse=True)[:job.limit]
        new_models.extend(kept)
        log(f"[crawl] {job.key}: {len(kept)} new")

    all_models = prior + new_models
    if args.adopt_orphans:
        known = {m["sha256"] for m in all_models if m.get("sha256")}
        listed = {m["local_path"] for m in all_models if m.get("local_path")}
        adopted = adopt_orphans(args.out_dir, known, listed)
        log(f"[crawl] adopted {len(adopted)} checkpoint(s) found on disk")
        all_models = all_models + adopted
    fmt_counts = {"pt": 0, "gguf": 0}
    cluster_counts: dict[str, dict[str, int]] = {}
    for m in all_models:
        fmt = m.get("format", "pt")
        fmt_counts[fmt] = fmt_counts.get(fmt, 0) + 1
        c = cluster_counts.setdefault(m["cluster"], {"pt": 0, "gguf": 0, "total": 0})
        c[fmt] = c.get(fmt, 0) + 1
        c["total"] += 1

    os.makedirs(args.out_dir, exist_ok=True)
    manifest = {
        "schema_version": "1.1",
        "dataset_name": "ReGenBench Seed Corpus",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "summary": {"total_models": len(all_models), "formats": fmt_counts,
                    "clusters": cluster_counts},
        "models": all_models,
    }
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")

    # Never delete here: files missing from the manifest may be real downloads
    # from an interrupted run. Report them so they can be re-listed or removed by hand.
    kept_local = {m["local_path"] for m in all_models if m.get("local_path")}
    orphans = orphan_files(args.out_dir, kept_local)
    if orphans:
        log(f"[crawl] {len(orphans)} checkpoint(s) on disk are not in the manifest "
            f"(kept; rerun to backfill them): e.g. {orphans[0]}")

    log(f"\n[crawl] done in {time.time() - t0:.0f}s: {len(new_models)} new, "
        f"{len(all_models)} total (pt={fmt_counts.get('pt', 0)}, gguf={fmt_counts.get('gguf', 0)})")
    log(f"[crawl] manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
