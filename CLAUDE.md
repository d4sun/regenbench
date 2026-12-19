# RegenBench — AI Assistant Context

RegenBench is a reproducible benchmark for ML-artifact scanner evasion. It generates malicious pickle/PyTorch candidates from benign seeds, fans them out to a static scanner panel + a deterministic execution oracle, and scores them with coverage-guided fuzzing. ~6k LOC Python + a Rust crate (`crates/`) for hot paths (Phase 0 migration; **Python is the source of truth; Rust crate is not currently wired into the Python pipeline**).

## Architecture (one line each direction)

```
CandidateGenerator.generate_candidate_pt()  →  Runner.run() (ThreadPool fan-out to
pipeline/generator.py + mutators/templates/evasion     panel scanners + dynahug via
(produces malicious .pt bytes)                         pipeline/scanners.run_scan)   →  TrackingSink (db.py)
        │                                                       │
        └── ExecutionOracle (ValidityOracle.validate_torch())   └── FeedbackController.update()
            (container-sandboxed torch.load + trigger-sentinel poll)   (weights → next round sampling)
```

**Key change**: ExecutionOracle (deterministic trigger polling) is the primary oracle for bypass confirmation. DynaHug is demoted to a supplementary `decision_score` signal only. `pipeline/payloads.py` selects one of four sandbox-safe payload kinds per candidate (`sentinel_write`, `local_exfil`, `env_read`, `staged_delay`) and records `candidates.payload_kind`; `pipeline/module_plausibility.py` checks referenced module roots against the measured benign-corpus distribution and records `candidates.plausible` / `campaign_fitness.plausible`.

Campaign loop lives in `scripts/run_fuzzing_campaign.py`; per-candidate verdicts, fitness, coverage → SQLite via `pipeline/db.py`; reports → `docs/evaluation-report.md` etc.

## Corpus state (2026-12-19)

- **296 real models** crawled from Hugging Face Hub into `data/crawled/seed_manifest.json`: **162 PT** (`pytorch_model.bin`, linked into `real_benign_corpus/all_pt/`) + **134 GGUF** (linked into `real_benign_corpus/all_gguf/`). Per cluster:
  text-generation 63 (32 PT + 31 GGUF), text-classification 59 (34 + 25),
  feature-extraction 59 (28 + 31), token-classification 43 (32 + 11),
  question-answering 72 (36 + 36). **No synthetic models.**
- Crawl target recipe is 25 models/cluster/format (five clusters, two formats). Cells above 25 were over-collected; token-classification GGUF has 11 because only 12 tagged GGUF repos exist on the Hub. `hectorruiz9/HECTRON` is gated. Manifest size/hash checks pass.
- Crawl **fixes** in `scripts/crawl_benign.py`: resume backfills already-downloaded files into `seed_manifest.json`; the security filter only excludes `danger`/`blocked` artifacts (HF stamps every `pytorch_model.bin` pickle with `caution`).
- Oracle model dir default is `real_benign_corpus/oracle-calibrated/pt` (fresh recalibration on the current corpus with disjoint train/eval split; committed v1–v5 kept as fallback).
- Step-by-step guide: Full reproduction section of `README.md`; fixed seeds/artifact packaging: `docs/reproducibility.md`, `docs/artifact-manifest.md`.

## Hypothesis status (current main run, 2026-12-18, 20-run T4 main tier)

| H | Verdict | Evidence |
|---|---|---|
| **H1** | **Supported** (automation of handcrafted attacks at comparable cost; NOT a claim of beating ShadowPickle) | ReGenBench 26.5% confirmed bypasses (91/344 valid across 10 guided + 10 unguided runs); feedback-off ablation 25.0% (20/80, RQ2 control — ReGenBench generator with feedback off, NOT ShadowPickle); real published ShadowPickle 63% cited explicitly; fixed-artifact reproduction of the 3 published attacks on the same panel 33.3% (1/3). Never present 26.5% as beating 63%. |
| **H2** | **Supported in this run** (execution evidence is what carries precision) | 111 static-panel-only evasions; 91 confirmed bypasses; 20 non-executing panel evasions rejected by the execution oracle. Dynamic validation's value is confirming payload execution, not inventing precision on the old single-family split. |
| **H3** | **Supported** | 99.5% overall retention across the format-native historical versions: picklescan 1.0.4/1.0.3 298/300 (99.3%), modelscan 0.8.7/0.8.6 299/300 (99.7%). Fickling rescans are 100% but vacuous on torch-zip and omitted from the report table. |

**Baseline naming (T3 / WS1)**: the run labelled "ShadowPickle baseline" in older reports was actually ReGenBench's own generator with feedback off; it is now the **feedback-off ablation** (RQ2 control only, `scripts/run_feedback_off_ablation.py`, DB `data/regenbench_feedback_off.db`). The genuine ShadowPickle baseline reproduces the three published attacks (PyPI Injected, External Module, Overwritten Module) as deterministic fixed artifacts under `reference/shadowpickle_fixed/`, scanned on the same panel by `scripts/run_shadowpickle_baseline.py` (DB `data/regenbench_shadowpickle_fixed.db`).

Fresh main run (this host, docker, 296-model corpus, 10 seeds/arm): **396 candidates, 344 valid, 91 confirmed**. Guided per-run yield median **30.8%** (IQR 29.4–36.4, n=10, 57/181 valid) vs unguided **21.8%** (IQR 14.1–26.2, n=10, 34/163); two-sided Mann-Whitney **U=19.5, p=0.0231**. Q_first guided median 5.0 (IQR 3.2–6.5) vs unguided 3.0 (2.0–4.0), p=0.1692. Per-run unit is authoritative; pooled Fisher/z are descriptive only. Full details `docs/evaluation-report.md`.

- **T5.1 feedback-only one-variable ablation** (`data/regenbench_feedback_ablation.db`, 3 paired replicates × 5 rounds × 10 candidates; `docs/feedback-ablation-report.md`): guided median **15.2%** (IQR 13.6–23.5, 25/129 valid) vs unguided **17.9%** (IQR 16.9–21.2, 23/118 valid), two-sided Mann-Whitney **U=3.0, p=0.70** — at n=3 the callable-weight feedback alone shows no measurable gain, so the main-tier guided/unguided difference reflects the bundled adaptive knobs, not feedback weighting in isolation. Honest negative result; report in `docs/feedback-ablation-report.md`.
- **T5.2 NOVEL_BYPASS tandem campaign** (`data/regenbench_novel_bypass.db`, 2 replicates × 5 rounds × 10 candidates; `--fitness-mode novel_bypass`): **39 confirmed bypasses** across **3 distinct families** (`shadowpickle_overwritten` 25, `shadowpickle_external` 11, `shadowpickle_pypi_injected` 3; target >=3 met), **3 distinct callables**, **4 distinct signatures**, bypass-family entropy **0.84 nats** (generation entropy 1.35 nats over 5 families); all four payload kinds represented among confirmed bypasses; 0/39 plausible under the measured module-root constraint.
- **T7**: payload library measured (`docs/payload-library.md`, 4 kinds; new NOVEL_BYPASS campaign records all four; legacy main campaign rows backfilled as `sentinel_write`); measured module-root plausibility: **2/91 confirmed bypasses plausible (2.2%)**, 89 implausible, 0 not assessed (`data/module_plausibility.json`, 162 PT models).
- **T8**: core `.pt` panel is explicitly **2-scanner** PickleScan + ModelScan; independent held-out **PickleSentry** v0.6.0 added to the evasion panel and labelled independent (0/344 confirmed bypasses — it catches the generated dangerous callables; FP 3/100 = 3.0% on benign checkpoints, `data/picklesentry_fp.json`). Fickling excluded from `.pt` (raw-pickle AST gap).
- **T9**: `scripts/run_full_process.sh` (fixed seeds, per-step verify checks, main-tier 10+10 loops), `scripts/write_artifact_manifest.py` → `docs/artifact-manifest.md` (seeds, image IDs/digests, SHA-256s, expected outputs), `docs/reproducibility.md`; CI smoke runs `run_pilot_campaign.py --quick` and asserts fitness rows recorded.

**T5/T7/T8 panel/sampling fixes**: codeop/`types.FunctionType` gadget chains added to `external`/`overwritten` (executes; benign to picklescan/modelscan, caught by picklesentry/fickling) so `novel_bypass` can reach distinct non-`pypi_injected` families. Template-family sinks are sampled from `TEMPLATE_FAMILY_SINKS` (guided weighted by fitness-derived weights via `FeedbackController.get_callable_weights(include_template=True)`; unguided uniform). `Panel_all_benign` excludes independent `picklesentry` rows from the core 2-scanner confirmation gate.

**Earlier peer-review fixes (kept)**: reachable-space coverage + family entropy; per-round family quotas (≤40%, ≥1 per family, entropy target 1.5); payload-level callable diversification; `StraceOracle` standalone (NOT wired into campaign; campaign `strace_verdict` is proxy); GGUF re-scoped as format-complexity demo; repair triage; `pypi_injected` registered in all configs; deterministic parallel candidate generation (`sha256(base_seed:round:index)`); `IndirectChain` dotted-module resolution; docker-only scanner mounts/timeout; historical scanner builds parameterized (`build.sh [VERSION] [SCANNER_COMMIT]`).

## Module map

| Module | Role | Key symbol |
|---|---|---|
| `pipeline/opcodes.py` | 4-category pickle taxonomy + `parse_pickle` (reconstruction invariant) | `parse_pickle`, `OPCODES_BY_NAME` |
| `pipeline/registry.py` | dangerous-callable YAML registry; `NON_ARMABLE` exclusion | `load_registry`, `get_armable_entries` |
| `pipeline/templates.py` | ShadowPickle families + torch injection (`loads`/`splice`) + `TEMPLATE_FAMILY_SINKS` incl. codeop chain | `FAMILY_TEMPLATES`, `inject_payload_into_torch` |
| `pipeline/generator.py` | metadata mutation + payload injection → malicious `.pt` bytes | `CandidateGenerator.generate_candidate_pt` |
| `pipeline/mutators.py` | opcode swap / callable sub / arg fuzz / stacking / encoding | `PickleMutator.mutate` (Rust `crates/` not wired) |
| `pipeline/evasion.py` | 11 static-signature evasion strategies + `apply_pipeline` | `STRATEGIES`, `PIPELINE_ORDER` |
| `pipeline/validity.py` | container-sandboxed load + trigger poll ("did it execute") | `ValidityOracle`, `_trigger_exists` |
| `pipeline/monitor.py` | strace syscall oracle (not wired into campaign) + load-time monitor | `StraceOracle`, `LoadTimeMonitor` |
| `pipeline/pre_filter.py` | static admission gate for the oracle (fail-open on malformed) | `is_admitted` |
| `pipeline/runner.py` | generator→filter→scanner fan-out, Config dataclass | `Runner.run`, `Config` |
| `pipeline/scanners.py` | image registry + container launch primitive; `INDEPENDENT_SCANNERS` | `run_scan`, `SCANNERS` |
| `pipeline/db.py` | SQLite schema + idempotent `ALTER TABLE` migrations (`plausible`, `payload_kind`) | `init_db`, `log_candidate`, `log_fitness` |
| `pipeline/comparator.py` | confirmed-bypass rule (execution oracle + core panel; independent excluded) | `check_bypass`, `panel_all_benign_sql` |
| `pipeline/fitness.py` | fitness modes: current / oracle_aware / oracle_dominant / continuous / coverage_guided / novel_bypass | `compute_fitness_*`, `FitnessMode` |
| `pipeline/feedback.py` | coverage / novelty / combo-weight / template-sink weights / bypass signature tracker | `FeedbackController`, `BypassSignatureTracker` |
| `pipeline/payloads.py` | T7 sandbox-safe payload library | `build_payload_code`, `choose_payload` |
| `pipeline/module_plausibility.py` | T7 measured module-root constraint | `ModulePathConstraint` |
| `pipeline/shelf_life.py` | H3 bypass shelf-life DB + rescan + decay | `ShelfLifeTracker` |
| `pipeline/differential.py` | RQ1 cross-parser disagreement generation | `differential_mutate`, `disagreement` |
| `pipeline/plausibility.py` | deterministic bypass confirmation wrapper | `PlausibilityOracle` |
| `pipeline/diagnosis.py` | T6 interpretable scanner-failure diagnosis (lazy sklearn) | diagnosis helpers |

Containers: `containers/<name>/` build skinned `regenbench/<name>` images (`base, picklescan, modelscan, fickling, modeltracer, dynahug, gguf, picklesentry`); all scanners emit one JSON verdict line on stdout (`{"verdict": "benign"|"malicious"|"error", "decision_score": float, ...}`).

## Critical files

1. `pipeline/feedback.py` — `FeedbackController.update()`, `get_callable_weights(include_template=False)`, `NoveltyTracker.signature`, `CoverageTracker`, `BypassSignatureTracker`.
2. `pipeline/templates.py` — family registry, `TEMPLATE_FAMILY_SINKS`, `_codeop_compile_call` / `_generate_overwritten_codeop_chain`; family ids `gadget, overwritten, external, indirect_chain, pypi_injected`.
3. `scripts/run_fuzzing_campaign.py` — campaign loop; `--ablation feedback_only`, `--fitness-mode novel_bypass`, `_pick_template_callable`, payload/module-plausibility wiring.
4. `pipeline/generator.py` — candidate construction, `_structurally_sane` gate, transport injection.
5. `pipeline/evasion.py` — strategy registry + `PIPELINE_ORDER` (wrap strategies last).
6. `pipeline/db.py` — schema/migrations.
7. `pipeline/validity.py` + `pipeline/plausibility.py` + `pipeline/payloads.py` — execution semantics, trigger polling (fixed 5.0s window), payload library.
8. `pipeline/fitness.py` — 6 fitness modes incl. `NOVEL_BYPASS` (zero credit for already-seen bypass signatures).
9. `scripts/run_feedback_onevar_ablation.py` — T5.1 paired guided/unguided feedback-only ablation (`--report-only` to regenerate report).
10. `scripts/generate_evaluation_report.py` — consolidated report: bypass diversity, T5.2 NOVEL_BYPASS, T7 plausibility/payload, T8 independent scanner/panel scope.
11. `scripts/run_full_process.sh` — T9 fixed-seed one-command regeneration; report order suite → consolidated generator; verify checks for T5/T7/T8.
12. `scripts/write_artifact_manifest.py` — seeds, image digests, hashes, expected outputs → `docs/artifact-manifest.md`.

## Known bugs / open items

- `pre_filter` downgrades non-admitted artifacts to a benign oracle verdict (intended fail-open for malformed bytes; can blunt confirmation for obfuscated candidates — open question).
- `PickleMutator.mutate` can produce structurally invalid pickles via random mutations (campaigns use validation/retry and low mutation probabilities: op_swap=0.05, arg_fuzz=0.05, callable_sub=0.0).
- DynaHug pre-trained OCSVM collapsed to constant -1.3489; recalibrated on disjoint train/eval split with differential baseline subtraction. Recalibrated validation ~74% benign; still not used to gate confirmation. Main report RQ3 DynaHug row is a pre-recalibration note/hardcoded 94% FP; PickleSentry FP is measured from `data/picklesentry_fp.json`.
- Host environment: docker only (no podman), Python 3.13 via uv, analysis extras (scipy/sklearn/matplotlib/PyYAML) available under `uv run`; no host torch (container paths needed for torch loads).
- Main campaign DB predates the payload library: its rows were backfilled (`payload_kind=sentinel_write`, plausibility filled) without re-execution; the new NOVEL_BYPASS campaign exercises all four payload kinds. Keep this distinction in reports.
- T5.2 callable diversity may be lower than family diversity (goal families ≥3; callable target 5 is aspirational).
- Historical notes retained in git history/report; prior unmerged-branch limitations (plausibility, diagnosis, novel_bypass, demo) are now wired into the working tree.

## Reusable patterns

- `_structurally_sane(pkl_bytes)` — rejects fused/multi-STOP streams (resample, don't emit).
- `_trigger_exists(path, wait)` — polls a sentinel so async `Popen` payloads count as executed; fixed 5.0s window documented in `docs/payload-library.md`.
- `NoveltyTracker.signature(parsed_ops, extra)` — `(opcode-name tuple, sorted extra)` dedup for exploration bonus.
- `BypassSignatureTracker.signature(scanner, callable, transport)` — distinct confirmed-bypass signature set (NOVEL_BYPASS zero novelty/oracle credit on repeats).
- `choose_payload(rng, trigger_file)` — deterministic per-candidate payload kind/code.
- `ModulePathConstraint.is_artifact_plausible(bytes)` — referenced pickle GLOBAL roots must appear in measured benign roots (`data/module_plausibility.json`).
- `parse_pickle → reconstruct` invariant — any mutator must `b"".join(op.code+arg …) == input`.
- Idempotent DB migrations via `PRAGMA table_info` + `ALTER TABLE` in `init_db`.
- `ShelfLifeTracker.rescan_bypass` — scoped container run with explicit `--image` overrides.

## Common commands

```bash
# host environment (uv; Python 3.13). Prefix python with `uv run`.
uv sync --extra analysis      # core + analysis (scipy/sklearn/matplotlib/PyYAML)
uv run python -m pytest tests/ -q
# crawl 296 real models (recipe 5 clusters x 25 x 2 formats, resumable)
python scripts/crawl_benign.py --clusters text-generation,text-classification,feature-extraction,token-classification,question-answering --limit-per-cluster 25 --max-size 134217728 --out-dir data/crawled --scan-cap 20000 --workers 8 --format both
# full one-command reproduction (fixed seeds, ~5-7h; supports SKIP_STEPS=...)
uv run bash scripts/run_full_process.sh
# T5.1 feedback-only ablation (3 paired replicates x 5 rounds x 10 candidates)
uv run python scripts/run_feedback_onevar_ablation.py --db data/regenbench_feedback_ablation.db --replicates 3 --rounds 5 --candidates-per-round 10 --backend docker
# T5.2 novel_bypass campaign
uv run python scripts/run_fuzzing_campaign.py --mode guided --fitness-mode novel_bypass --rounds 5 --candidates-per-round 10 --replicate 1 --db data/regenbench_novel_bypass.db --seed-corpus-dir real_benign_corpus/all_pt --seed-cluster text-generation --attack-families gadget,overwritten,pypi_injected,external,indirect_chain --evasion-mode adaptive --backend docker --seed 9001
# T7 plausibility build/backfill
uv run python scripts/build_module_constraint.py --corpus-dir real_benign_corpus/all_pt
uv run python scripts/backfill_t7_metadata.py --db data/regenbench_campaign.db
# T8 independent scanner rescan + FP
uv run python scripts/rescan_independent_scanner.py --db data/regenbench_campaign.db --backend docker
uv run python scripts/measure_scanner_fp.py --scanner picklesentry --corpus-dir real_benign_corpus/all_pt --sample 100 --backend docker
# reports
uv run python scripts/run_evaluation_suite.py --db data/regenbench_campaign.db --corpus-dir real_benign_corpus/all_pt --fp-sample 100 --defense
uv run python scripts/generate_evaluation_report.py --db data/regenbench_campaign.db --novel-bypass-db data/regenbench_novel_bypass.db
uv run python scripts/write_artifact_manifest.py --out docs/artifact-manifest.md
# ShadowPickle fixed baseline / feedback-off control
uv run python scripts/build_shadowpickle_fixed.py --check
uv run python scripts/run_shadowpickle_baseline.py --backend docker
uv run python scripts/run_feedback_off_ablation.py --candidates-per-family 20 --backend docker
# H3 rescans
uv run python scripts/shelf_life_rescan.py --db data/regenbench_campaign.db --register --image picklescan=regenbench/picklescan:1.0.4
# rebuild containers (lab host); historical versions: build.sh [VERSION] [SCANNER_COMMIT]
for d in base picklescan modelscan fickling modeltracer dynahug gguf picklesentry; do containers/$d/build.sh; done
```

## Workflow recipe

1. Edit the code.
2. `uv run python -m pytest tests/ -q` (host-only fast suite).
3. `uv run python scripts/run_pilot_campaign.py --quick` for a small end-to-end check.
4. Follow Full reproduction in `README.md` / `docs/reproducibility.md` for the full pipeline.
5. Regenerate `docs/evaluation-report.md` with `run_evaluation_suite.py` **then** `generate_evaluation_report.py` (the consolidated generator must run last so T5/T7/T8 sections survive); finish with `scripts/write_artifact_manifest.py`.

## Dashboard

The `dashboard/` directory contains a Streamlit-based script runner (`dashboard/app.py`). It replaces the previous Next.js + FastAPI + WebSocket architecture with a single Python file.

```bash
cd dashboard
streamlit run app.py          # opens at http://localhost:8501
# or: ./start.sh
```

The app provides a form-based UI to configure and run any script from `scripts/`, with live output streaming and artifact discovery. No backend server, no database, no WebSocket infrastructure needed.
