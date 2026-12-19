#!/bin/bash
# ReGenBench — full pipeline runner.
#
# Runs the complete process step by step from a clean checkout, with a verify
# check after every step. The core path is: preconditions -> crawl -> oracle
# validation -> calibration -> campaigns -> T5/T6/T7/T8 measurements ->
# evaluation -> GGUF -> shelf-life rescans -> snapshot + artifact manifest.
#
# Usage:
#   bash scripts/run_full_process.sh
#
# Opt-outs (comma/space separated step keys from the list below):
#   SKIP_STEPS=containers,gguf bash scripts/run_full_process.sh
#
# Optional extras (default off):
#   RUN_ABLATIONS=1   04d/04e/04f — 5x5 fitness ablation + oracle-dominant
#                     validation + parallel ablation (adds hours of campaigns)
#   RUN_DIFFERENTIAL=1 09 — cross-parser disagreement mutation run (RQ1)
#   RUN_DISCLOSURE=1  10 — coordinated-disclosure drafts
#   RUN_CHECKLIST=1   run scripts/pre_submit_checklist.sh as a final gate
#
# Requires: docker with the regenbench images (or SKIP_STEPS=containers when
# they are already built), python3 with PyYAML/huggingface_hub/matplotlib, and
# sqlite3. Estimated wall time on a docker-equipped host: ~5-7 h (core path).

set -euo pipefail

cd "$(dirname "$0")/.."

LOG_FILE="data/full_process.log"
# Fixed master seed for the differential run (the main-tier 10-replicate arms
# use the explicit per-run seeds in config/campaign_config.yaml; the artifact
# manifest records the seeds used).
MASTER_SEED="${MASTER_SEED:-42}"
mkdir -p data
: > "$LOG_FILE"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$LOG_FILE"; }

run_step() {
    local key="$1" label="$2" fn="$3"
    if [[ " ${SKIP_STEPS[*]:-} " == *" $key "* ]]; then
        log "SKIP  [$key] $label"
        return 0
    fi
    log "===== [$key] $label ====="
    "$fn"
    log "OK    [$key] $label"
}

verify() {
    local desc="$1"
    shift
    if ! "$@" > /dev/null 2>&1; then
        log "FAIL  verify: $desc"
        echo "ERROR: verify failed — $desc" >&2
        exit 1
    fi
    log "      verified: $desc"
}

require_opt() {
    if [[ -z "${!1:-}" ]]; then
        echo "ERROR: environment variable $1 must be set" >&2
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# 00 — Preconditions (host deps, unit tests, container images, host gate)
# ---------------------------------------------------------------------------
# Run this script as `uv run bash scripts/run_full_process.sh` so every
# python3 call below resolves to the uv-managed project environment.
step_preconditions() {
    uv sync --extra analysis
    python3 -m pytest tests/ -x -q
    for d in base picklescan modelscan fickling modeltracer dynahug gguf picklesentry; do
        containers/$d/build.sh
    done
    docker images | grep regenbench
    ./scripts/verify_host.sh
}

# ---------------------------------------------------------------------------
# 01 — Crawl real benign models (PT + GGUF; recipe 5 clusters x 25 x 2 formats) + link flat corpus
# ---------------------------------------------------------------------------
step_crawl() {
    python3 scripts/crawl_benign.py \
        --clusters text-generation,text-classification,feature-extraction,token-classification,question-answering \
        --limit-per-cluster 25 --max-size 134217728 --out-dir data/crawled \
        --scan-cap 20000 --workers 16

    mkdir -p real_benign_corpus/all_pt real_benign_corpus/all_gguf
    while IFS= read -r f; do
        repo=$(basename "$(dirname "$f")")
        cluster=$(basename "$(dirname "$(dirname "$f")")")
        ln -f "$f" "real_benign_corpus/all_pt/${cluster}__${repo}.bin" 2>/dev/null
    done < <(find data/crawled -mindepth 3 -maxdepth 3 -name pytorch_model.bin)
    while IFS= read -r f; do
        repo=$(basename "$(dirname "$f")")
        cluster=$(basename "$(dirname "$(dirname "$f")")")
        ln -f "$f" "real_benign_corpus/all_gguf/${cluster}__${repo}.gguf" 2>/dev/null
    done < <(find data/crawled -mindepth 3 -maxdepth 3 -name "*.gguf")
}

verify_crawl() {
    python3 -c "
import json, os
s = json.load(open('data/crawled/seed_manifest.json'))['summary']
fmt = s.get('formats', {})
assert s.get('total_models', 0) > 0, s
for key, d, ext in (('pt', 'real_benign_corpus/all_pt', '.bin'),
                    ('gguf', 'real_benign_corpus/all_gguf', '.gguf')):
    disk = len([n for n in os.listdir(d) if n.endswith(ext)]) if os.path.isdir(d) else 0
    assert disk == fmt.get(key) and disk > 0, (key, disk, fmt.get(key))
print('total_models:', s.get('total_models'))
print('formats:', fmt)
"
    verify "flat PT corpus linked from manifest" test -d real_benign_corpus/all_pt
    verify "flat GGUF corpus linked from manifest" test -d real_benign_corpus/all_gguf
}

# ---------------------------------------------------------------------------
# 02 — Oracle validation, seed views, disjoint train/eval split
# ---------------------------------------------------------------------------
step_oracle() {
    python3 scripts/validate_oracle.py real_benign_corpus/all_pt --sample 100 \
        --out real_benign_corpus/oracle-validation.json --backend docker --format both
    python3 scripts/organize_corpus.py --corpus-pt real_benign_corpus/all_pt \
        --corpus-gguf real_benign_corpus/all_gguf \
        --report real_benign_corpus/oracle-validation.json --out real_benign_corpus
    python3 scripts/check_oracle_disjointness.py --resplit
}

verify_oracle() {
    verify "oracle-split.json exists" test -f real_benign_corpus/oracle-split.json
}

# ---------------------------------------------------------------------------
# 03 — Recalibrate the oracle (traces on train half, fit, FP on eval half)
# ---------------------------------------------------------------------------
step_calibrate() {
    python3 scripts/calibrate_oracle.py real_benign_corpus/all_pt \
        --split-file real_benign_corpus/oracle-split.json --split-role train \
        --out real_benign_corpus/oracle-calibrated/current \
        --sample 50 --backend docker --seed 1337 --traces-only
    python3 scripts/fit_oracle_sweep.py \
        --traces real_benign_corpus/oracle-calibrated/current/traces.json \
        --export --gamma 0.1 --nu 0.01 \
        --export-dir real_benign_corpus/oracle-calibrated/current --backend docker
    python3 scripts/fp_eval_oracle.py --split real_benign_corpus/oracle-split.json \
        --role eval --out real_benign_corpus/oracle-calibrated/current/fp-eval-eval.json \
        --backend docker
}

verify_calibrate() {
    for f in oneclass_svm_model.pkl vectorizer.pkl scaler.pkl syscalls.txt fp-eval-eval.json; do
        verify "calibrated model file $f exists" \
            test -f "real_benign_corpus/oracle-calibrated/current/$f"
    done
}

# ---------------------------------------------------------------------------
# 04 — Baseline + guided/unguided campaigns
# ---------------------------------------------------------------------------
step_campaigns() {
    python3 scripts/build_shadowpickle_fixed.py --check
    python3 scripts/run_shadowpickle_baseline.py --backend docker
    python3 scripts/run_feedback_off_ablation.py --candidates-per-family 20 --backend docker
    # T4 main tier: 10 independent replicates per arm (seeds from
    # config/campaign_config.yaml), 2 rounds x 10 candidates per replicate.
    mapfile -t GUIDED_SEEDS < <(python3 -c "import yaml; c=yaml.safe_load(open('config/campaign_config.yaml')); print('\\n'.join(str(s) for s in c['tiers']['main']['guided_seeds']))")
    mapfile -t UNGUIDED_SEEDS < <(python3 -c "import yaml; c=yaml.safe_load(open('config/campaign_config.yaml')); print('\\n'.join(str(s) for s in c['tiers']['main']['unguided_seeds']))")
    for i in "${!GUIDED_SEEDS[@]}"; do
        rep=$((i + 1))
        seed=${GUIDED_SEEDS[$i]}
        python3 scripts/run_fuzzing_campaign.py --mode guided --rounds 2 \
            --candidates-per-round 10 --replicate "$rep" --db data/regenbench_campaign.db \
            --seed-corpus-dir real_benign_corpus/all_pt --seed-cluster text-generation \
            --attack-families gadget,overwritten,pypi_injected,external,indirect_chain \
            --evasion-mode adaptive --fitness-mode oracle_aware --backend docker --seed "$seed"
    done
    for i in "${!UNGUIDED_SEEDS[@]}"; do
        rep=$((i + 1))
        seed=${UNGUIDED_SEEDS[$i]}
        python3 scripts/run_fuzzing_campaign.py --mode unguided --rounds 2 \
            --candidates-per-round 10 --replicate "$rep" --db data/regenbench_campaign.db \
            --seed-corpus-dir real_benign_corpus/all_pt --seed-cluster text-generation \
            --attack-families gadget,overwritten,pypi_injected,external,indirect_chain \
            --evasion-mode random --fitness-mode current --backend docker --seed "$seed"
    done
}

verify_campaigns() {
    sqlite3 data/regenbench_campaign.db \
        "SELECT run_id, COUNT(*) FROM candidates GROUP BY run_id;" | tee -a "$LOG_FILE"
    verify "main-tier campaign runs present (10 guided + 10 unguided)" bash -c \
        '[ "$(sqlite3 data/regenbench_campaign.db "SELECT COUNT(DISTINCT run_id) FROM candidates;")" -ge 20 ]'
    verify "feedback-off ablation DB populated" bash -c \
        '[ "$(sqlite3 data/regenbench_feedback_off.db "SELECT COUNT(*) FROM candidates;" 2>/dev/null || echo 0)" -gt 0 ]'
    verify "fixed ShadowPickle baseline DB populated" bash -c \
        '[ "$(sqlite3 data/regenbench_shadowpickle_fixed.db "SELECT COUNT(*) FROM candidates;" 2>/dev/null || echo 0)" -eq 3 ]'
}

# ---------------------------------------------------------------------------
# 04b — T5/T6/T7/T8 measurements (one-variable ablation, diagnosis, payload /
# plausibility metadata, held-out independent scanner)
# ---------------------------------------------------------------------------
step_measure() {
    # T5.1: one-variable-at-a-time feedback ablation (paired guided/unguided).
    python3 scripts/run_feedback_onevar_ablation.py \
        --db data/regenbench_feedback_ablation.db \
        --replicates 3 --rounds 5 --candidates-per-round 10 --backend docker
    # T5.2 diversity check: NOVEL_BYPASS campaign (two independent replicates).
    for rep in 1 2; do
        python3 scripts/run_fuzzing_campaign.py --mode guided --fitness-mode novel_bypass \
            --rounds 5 --candidates-per-round 10 --replicate "$rep" \
            --db data/regenbench_novel_bypass.db \
            --seed-corpus-dir real_benign_corpus/all_pt --seed-cluster text-generation \
            --attack-families gadget,overwritten,pypi_injected,external,indirect_chain \
            --evasion-mode adaptive --backend docker --seed $((9000 + rep))
    done
    # T7: measured module-path constraint + backfill of legacy campaign rows.
    python3 scripts/build_module_constraint.py --corpus-dir real_benign_corpus/all_pt
    python3 scripts/backfill_t7_metadata.py --db data/regenbench_campaign.db
    python3 scripts/backfill_t7_metadata.py --db data/regenbench_feedback_off.db
    # T8: independent held-out scanner on all campaign candidates + its FP rate.
    python3 scripts/rescan_independent_scanner.py \
        --db data/regenbench_campaign.db --backend docker
    python3 scripts/measure_scanner_fp.py --scanner picklesentry \
        --corpus-dir real_benign_corpus/all_pt --sample 100 --backend docker
    # T6: diagnosis layer + closed-loop seeded round from the top learned rule.
    python3 scripts/diagnose_scanners.py --db data/regenbench_campaign.db
    python3 scripts/closed_loop_check.py --db data/regenbench_campaign.db --backend docker
}

verify_measure() {
    verify "feedback-only ablation report" test -f docs/feedback-ablation-report.md
    verify "feedback-only ablation DB has 6 paired runs" bash -c \
        '[ "$(sqlite3 data/regenbench_feedback_ablation.db "SELECT COUNT(DISTINCT run_id) FROM candidates;" 2>/dev/null || echo 0)" -ge 6 ]'
    verify "novel-bypass DB populated" bash -c \
        '[ "$(sqlite3 data/regenbench_novel_bypass.db "SELECT COUNT(*) FROM candidates;" 2>/dev/null || echo 0)" -gt 0 ]'
    verify "NOVEL_BYPASS campaign reaches >=3 distinct bypass families" \
        python3 -c "from scripts.generate_evaluation_report import query_bypass_diversity as q; d=q('data/regenbench_novel_bypass.db'); assert d['distinct_families'] >= 3, d"
    verify "T7 plausibility metadata populated" bash -c \
        '[ "$(sqlite3 data/regenbench_campaign.db "SELECT COUNT(*) FROM candidates WHERE plausible IS NOT NULL;")" -gt 0 ]'
    verify "T8 independent scanner rows present" bash -c \
        '[ "$(sqlite3 data/regenbench_campaign.db "SELECT COUNT(*) FROM panel_results WHERE scanner = '\''picklesentry'\'';")" -gt 0 ]'
    verify "diagnosis report" test -f docs/diagnosis-report.md
    verify "closed-loop report" test -f docs/closed-loop-report.md
}

step_ablations() {
    bash run_fitness_ablation_experiment.sh
    python3 scripts/analyze_fitness_ablation.py --db data/regenbench_campaign.db \
        --json results/fitness_ablation_results.json
    bash run_oracle_dominant_validation.sh
    python3 scripts/analyze_fitness_ablation.py --db data/regenbench_campaign.db \
        --json results/oracle_dominant_validation.json
    python3 scripts/run_parallel_ablation.py --max-workers 4 --rounds 5 \
        --candidates-per-round 20 --seeds 1337 1338 1339 1340 1341 \
        --fitness-modes current oracle_aware oracle_dominant --backend docker \
        --seed-corpus-dir real_benign_corpus/all_pt --seed-cluster text-generation \
        --pt-corpus-dir real_benign_corpus/all_pt --gguf-corpus-dir real_benign_corpus/all_gguf \
        --format mixed --format-ratio 0.3 \
        --gguf-families ssti_chat_template,nkv_overflow,ntensors_overflow,string_overflow,path_traversal,negative_dims,version_zero,ssti_obfuscated_1,ssti_obfuscated_2,ssti_obfuscated_3
}

# ---------------------------------------------------------------------------
# 05 — Evaluation & reports
# ---------------------------------------------------------------------------
step_evaluate() {
    # Run the suite first (it writes its own evaluation report), then the
    # consolidated generator so the final docs/evaluation-report.md keeps the
    # bypass-diversity (T5.3), novelty-campaign (T5.2), T7/T8 sections.
    python3 scripts/run_evaluation_suite.py --db data/regenbench_campaign.db \
        --corpus-dir real_benign_corpus/all_pt --fp-sample 100 --defense
    python3 scripts/generate_evaluation_report.py
    python3 scripts/triage_bypasses.py
    python3 scripts/benchmark_perf.py
}

verify_evaluate() {
    verify "evaluation-report.md regenerated" test -f docs/evaluation-report.md
}

# ---------------------------------------------------------------------------
# 07 — GGUF attack surface (format-complexity demo)
# ---------------------------------------------------------------------------
step_gguf() {
    python3 scripts/crawl_benign.py --demo-gguf --out-dir data/gguf_benign_corpus
    python3 scripts/run_task3_demo.py --backend docker
    python3 scripts/demo_task3.py --backend docker
    python3 scripts/insert_gguf_into_campaign.py
}

verify_gguf() {
    verify "task3-demo.md written" test -f docs/task3-demo.md
    local gguf_count
    gguf_count=$(sqlite3 data/regenbench_campaign.db \
        "SELECT COUNT(*) FROM campaign_runs WHERE run_id LIKE '%gguf%';")
    verify "gguf-demo run inserted" test "$gguf_count" -gt 0
}

# ---------------------------------------------------------------------------
# 08 — Shelf-life rescans (H3): historical scanner versions
# ---------------------------------------------------------------------------
step_shelf_life() {
    python3 -c "from pipeline.shelf_life import register_bypasses_from_campaign_db; register_bypasses_from_campaign_db('data/regenbench_campaign.db')"
    for ver in 1.0.4 1.0.3; do python3 scripts/shelf_life_rescan.py \
        --db data/regenbench_campaign.db --image picklescan=regenbench/picklescan:$ver \
        --scanners picklescan --backend docker; done
    for ver in 0.8.7 0.8.6; do python3 scripts/shelf_life_rescan.py \
        --db data/regenbench_campaign.db --image modelscan=regenbench/modelscan:$ver \
        --scanners modelscan --backend docker; done
    for ver in 0.1.11 0.1.10; do python3 scripts/shelf_life_rescan.py \
        --db data/regenbench_campaign.db --image fickling=regenbench/fickling:$ver \
        --scanners fickling --backend docker; done
}

verify_shelf_life() {
    sqlite3 data/shelf_life.db \
        "SELECT new_version, total, retained, printf('%.1f%%', retention_rate*100) FROM (SELECT new_version, COUNT(*) total, SUM(evasion_retained) retained, AVG(evasion_retained) retention_rate FROM rescans GROUP BY new_version);" \
        | tee -a "$LOG_FILE"
    verify "shelf_life.db has rescans" bash -c \
        '[ "$(sqlite3 data/shelf_life.db "SELECT COUNT(*) FROM rescans;")" -gt 0 ]'
}

# ---------------------------------------------------------------------------
# 09 — Differential / cross-parser disagreement (RQ1 optional)
# ---------------------------------------------------------------------------
step_differential() {
    python3 scripts/run_fuzzing_campaign.py --mode guided --rounds 5 \
        --candidates-per-round 20 --replicate 1 --db data/regenbench_campaign.db \
        --seed-corpus-dir real_benign_corpus/all_pt --seed-cluster text-generation \
        --attack-families gadget,overwritten,external,indirect_chain,pypi_injected \
        --evasion-mode adaptive --fitness-mode oracle_aware --backend docker \
        --differential-prob 0.1 --seed "$MASTER_SEED"
}

# ---------------------------------------------------------------------------
# 10 — Disclosure report (coordinated-disclosure drafts)
# ---------------------------------------------------------------------------
step_disclosure() {
    python3 scripts/generate_disclosure_report.py --db data/regenbench_campaign.db \
        --output-dir docs/disclosure --embargo-days 90
}

verify_disclosure() {
    verify "docs/disclosure populated" bash -c '[ -n "$(ls docs/disclosure 2>/dev/null)" ]'
}

# ---------------------------------------------------------------------------
# 11 — Snapshot
# ---------------------------------------------------------------------------
step_snapshot() {
    python3 scripts/save_results.py --db data/regenbench_campaign.db \
        --corpus-dir real_benign_corpus/all_pt
    python3 scripts/write_artifact_manifest.py --out docs/artifact-manifest.md
}

verify_snapshot() {
    verify "results snapshot exists" bash -c '[ -n "$(ls -d results/2*/ 2>/dev/null | head -1)" ]'
    verify "artifact manifest written" test -f docs/artifact-manifest.md
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
main() {
    if ! command -v docker > /dev/null 2>&1; then
        echo "ERROR: docker not found (required by container-backed steps)" >&2
        exit 1
    fi
    if ! command -v sqlite3 > /dev/null 2>&1; then
        echo "ERROR: sqlite3 not found" >&2
        exit 1
    fi

    [[ -n "${SKIP_STEPS:-}" ]] && IFS=', ' read -r -a SKIP_STEPS <<< "$SKIP_STEPS"

    log "ReGenBench full-process run starting (log: $LOG_FILE)"
    log "skipped steps: ${SKIP_STEPS[*]:-none}"

    run_step preconditions "Preconditions (deps, tests, images, host gate)" step_preconditions
    run_step crawl         "Crawl real benign models (PT + GGUF) + link flat corpus" step_crawl
    verify_crawl
    run_step oracle        "Oracle validation, seed views, disjoint split" step_oracle
    verify_oracle
    run_step calibrate     "Recalibrate oracle on this corpus" step_calibrate
    verify_calibrate
    run_step campaigns     "ShadowPickle fixed baseline + feedback-off control + guided/unguided campaigns" step_campaigns
    verify_campaigns
    run_step measure       "T5/T6/T7/T8 measurements (one-variable ablation, diagnosis, payload/plausibility, independent scanner)" step_measure
    verify_measure
    if [[ "${RUN_ABLATIONS:-0}" == "1" ]]; then
        run_step ablations "5x5 fitness ablation + oracle-dominant validation + parallel ablation" step_ablations
    fi
    run_step evaluate      "Evaluation reports (RQ1-RQ4, H1-H3)" step_evaluate
    verify_evaluate
    run_step gguf          "GGUF attack surface (format-complexity demo)" step_gguf
    verify_gguf
    run_step shelf_life    "Shelf-life rescans (H3)" step_shelf_life
    verify_shelf_life
    if [[ "${RUN_DIFFERENTIAL:-0}" == "1" ]]; then
        run_step differential "Differential / cross-parser disagreement (RQ1)" step_differential
    fi
    if [[ "${RUN_DISCLOSURE:-0}" == "1" ]]; then
        run_step disclosure "Disclosure report" step_disclosure
        verify_disclosure
    fi
    run_step snapshot      "Snapshot results" step_snapshot
    verify_snapshot

    if [[ "${RUN_CHECKLIST:-0}" == "1" ]]; then
        log "===== [final] pre-submit checklist ====="
        bash scripts/pre_submit_checklist.sh
        log "OK    [final] pre-submit checklist"
    fi

    log "Full process complete."
    echo
    echo "Summary (see $LOG_FILE for full log):"
    echo "  data/crawled/seed_manifest.json           crawl manifest"
    echo "  real_benign_corpus/all_pt/                hard-linked PT seeds"
    echo "  real_benign_corpus/oracle-split.json      disjoint train/eval halves"
    echo "  real_benign_corpus/oracle-calibrated/current/  calibrated oracle"
    echo "  data/regenbench_feedback_off.db          feedback-off ablation (RQ2 control; NOT ShadowPickle)"
    echo "  data/regenbench_shadowpickle_fixed.db    ShadowPickle fixed-artifact baseline (published evasion: 63%)"
    echo "  data/regenbench_campaign.db               campaign + GGUF runs"
    echo "  data/regenbench_feedback_ablation.db       T5.1 one-variable feedback ablation"
    echo "  data/regenbench_novel_bypass.db            T5.2 NOVEL_BYPASS campaign"
    echo "  data/shelf_life.db                        H3 historical rescans"
    echo "  data/module_plausibility.json              T7 measured module-root constraint"
    echo "  data/picklesentry_fp.json                 T8 independent-scanner FP rate"
    echo "  docs/evaluation-report.md, feedback-ablation-report.md, diagnosis-report.md, closed-loop-report.md, payload-library.md, artifact-manifest.md, reproducibility.md"
    echo "  results/<timestamp>/                      full snapshot"
}

main "$@"
