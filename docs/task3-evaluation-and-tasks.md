> **SUPERSEDED (2026-12-18).** Folded into `docs/task3-remediation-plan.md` (plan) and `docs/claude-code-tasks.md` (backlog). Kept only for history; do not action from here.

# Task 3 — Evaluation Mechanism & Task Backlog

Companion to `docs/task3-optimization-plan.md`. This document (1) defines, operationally,
*how the prototype is evaluated* — the unit of measurement, the ground-truth definitions,
the controlled comparison, and the exact procedure that turns raw runs into each reported
number — and (2) lists the concrete, ordered set of changes to make it hold.

---

## PART A — Evaluation mechanism

### A.1 Unit of evaluation and the pipeline of record

The atomic unit is **one candidate** (`candidates.candidate_id`), tagged with a `format`
(`pt` | `gguf`) and a `run_id`. Every candidate flows through a fixed, logged pipeline;
each stage writes one row so the whole evaluation is reconstructable from the database
alone (no number is computed off-book):

```
generate ─▶ pre_filter ─▶ scanner panel ─▶ execution oracle ─▶ comparator ─▶ fitness/feedback
(candidates) (admission)  (panel_results)  (oracle_results)   (label)      (campaign_fitness,
                                                                            campaign_coverage)
```

The database is the **single source of truth**. `scripts/generate_evaluation_report.py`
reads only the DB + stats helpers (`bootstrap_ci`, `two_proportion_test`, `wilcoxon_test`)
and must never embed a literal result. If a figure is not in the DB, it is marked
*unassessed*, not invented.

### A.2 Ground-truth definitions (these are the contract — fix them and never drift)

1. **Valid candidate.** A candidate whose payload is *execution-confirmed* to actually run
   — `ValidityOracle.validate_torch` trigger-file sentinel (pickle) / `StraceOracle` `execve`
   (gguf). Invalid candidates are **excluded from every evasion denominator**: a file that
   does not execute is not an attack, and counting it would inflate or deflate evasion.
   This is the honest denominator the ShadowPickle review demands.
2. **Confirmed bypass.** `pipeline/comparator.py::check_bypass` — *all* format-native panel
   scanners return `benign` **and** the execution oracle returns `malicious`. This label is
   **deterministic and independent of any learned detector** (DynaHug does not gate it).
   This independence is the answer to the "self-scored" critique.
3. **Scanner evasion (per scanner).** That one scanner returns `benign` on a *valid*
   candidate. Reported per scanner, never pooled into one headline rate.
4. **Error ≠ miss.** A scanner `error` is an infrastructure failure. If any scan on an
   attack errors, the run **aborts** rather than reporting a rate — an errored scan is
   never silently counted as evasion or detection.

### A.3 The controlled comparison (what makes this an experiment, not a demo)

The core causal claim (RQ2: *directed search beats blind search*) is measured by a
**two-arm controlled ablation**, everything held fixed except the fitness signal:

| Held fixed | Varied (the only independent variable) |
|---|---|
| seed corpus, base checkpoint, attack families, scanner panel, execution oracle, compute budget (rounds × candidates), backend, per-worker RNG seeding `sha256(base_seed:round:index)` | **fitness mode**: guided = `ORACLE_AWARE` + novelty + family quota · unguided = `CURRENT`/random |

- **Determinism.** Each worker reseeds from `sha256(base_seed:round:index)`; the trigger
  dir is seed-derived. Re-running a `run_id` reproduces its candidates. This is what lets
  replicates be *replicates* and not just repeated noise.
- **Replicates.** N≥5 per arm (the `main` tier in `config/campaign_config.yaml`). The
  single-replicate pilot is for plumbing only and must not be the reported result — the
  exact single-run criticism we leveled at all three papers.

### A.4 Measurement procedure, per research question

Each row states the denominator, the statistic, and the independent ground truth. All
rates are per-format against the format-native panel (`pt` → PickleScan+ModelScan;
`gguf` → ggufref+ModelScan; Fickling excluded from `.pt` as a format gap, not evasion).

| RQ / H | Procedure (SQL over the DB → statistic) | Statistic & test | Ground truth |
|---|---|---|---|
| **RQ1 / H1** | per-scanner `evaded / valid-admitted`, fuzzing arm vs ShadowPickle baseline arm | rate + **bootstrap 95% CI**; "better" = non-overlapping CI | execution oracle |
| **RQ1 (novelty)** | `COUNT(DISTINCT bypass_signature)` where signature = `(scanner, callable, transport)`; family entropy of bypasses | distinct-family count; Shannon entropy | execution oracle |
| **RQ2** | guided vs unguided confirmed-bypass yield, pooled over 5 replicates | **two-proportion z / Fisher exact**; per-replicate yield → mean ± CI | execution oracle |
| **RQ2 (efficiency)** | queries-to-first-bypass `Q_first` per replicate | **Mann-Whitney U** across replicates | execution oracle |
| **RQ2 (coverage)** | `campaign_coverage` opcode/callable/family-bypass per round | growth curve; report flat honestly if flat | CoverageTracker |
| **H2** | uncorroborated-evasion count vs execution-confirmed count | equality ⇒ **valid negative**; execution-oracle FP = 0% | provenance |
| **RQ3** | scanner detections on real HF benign corpus / total | FP rate per scanner (+ DynaHug reported as supplementary) | HF repo provenance |
| **RQ4 / H3** | `shelf_life.db`: `rescans.evasion_retained` grouped by `new_version` | % retained per historical version | upstream scanner builds (**independent**) |
| **RQ4 (defence)** | repair round-trip on CI corpus (10 mal + 10 benign) | success / FN / benign-preservation / byte overhead | sanitizer round-trip |

### A.5 Evaluating the new diagnosis layer (Contribution B)

The diagnosis layer is itself evaluated, not asserted:

- **Feature matrix.** One row per `(candidate, scanner)` from the DB: features =
  `mutation_template` (family), transport, strategies, opcode categories present,
  dangerous callable `module.name`, mutation depth, plausibility score; label = bypass vs
  caught for that scanner (`check_bypass` restricted to that scanner's verdict).
- **Fidelity.** Fit a shallow `DecisionTreeClassifier`; report **F1 on a held-out split**
  (stratified k-fold). Target F1 ≥ 0.9 — a tree that can't predict bypasses can't explain them.
- **Interpretability.** Export the tree to text rules; the top rule must name the observed
  blind spot (e.g. `transport=splice ∧ callable=IPython.utils.process.system`).
- **Actionability (closes the loop).** Seed one generator round from the top learned rule;
  success = it reproduces confirmed bypasses at ≥ the campaign's average yield. This is the
  generate→explain→regenerate evidence, and the Alhazen/slicing tie-in.

### A.6 Reproducibility & provenance rules

- Every report header records the source DB path, run count, valid-candidate count, and
  generation timestamp (already done in `generate_evaluation_report.py`).
- `scripts/save_results.py` snapshots `results/<timestamp>/` after each evaluated run.
- **Current blocker:** `data/regenbench_campaign.db` is absent (reset). Until it is
  repopulated by a fresh campaign, RQ1/RQ2/H1/H2 are *unassessed* and the report must say
  so rather than cite stale prose numbers. `shelf_life.db` (H3) is intact.

---

## PART B — Task backlog (ordered, with acceptance criteria)

Dependencies noted. "AC" = acceptance criterion (how we know it's done). P0 blocks the
demo; P1 is the grade lift; P2 is hardening.

### T0 — Repopulate the evaluation substrate  *(P0, blocks everything)*
- **T0.1** Re-run the pilot end-to-end to rebuild `data/regenbench_campaign.db`:
  `scripts/run_pilot_campaign.py --quick` then `scripts/run_fuzzing_campaign.py` for one
  guided + one unguided run. *AC:* DB exists; `generate_evaluation_report.py` runs with no
  "unassessed" on RQ1/RQ2.
- **T0.2** Confirm `shelf_life.db` still backs H3 and the report reads it. *AC:* H3 table
  renders with real retention numbers.

### T1 — Make the search explore; report novelty honestly  *(P0, fixes W1/W2; dep: T0)*
- **T1.1** Add a **novel-bypass-only fitness mode**. In `pipeline/feedback.py`, track
  confirmed-bypass signatures `(scanner, callable, transport)` in a set; in
  `pipeline/fitness.py` add `FitnessMode.NOVEL_BYPASS` where a candidate whose bypass
  signature is already seen gets **zero** novelty/oracle bonus (reuse
  `NoveltyTracker.semantic_signature`). *AC:* a campaign in this mode yields
  `DISTINCT bypass families ≥ 3` (vs 1 today).
- **T1.2** Widen reachable sinks: query the DB for which armable callables actually evade
  each scanner, ensure the generator can route to ≥5 distinct evading callables (audit
  `dangerous_callables.yaml` ↔ `registry.get_armable_entries` ↔ generator). *AC:*
  ≥5 distinct evading `module.name` appear among confirmed bypasses.
- **T1.3** Swap the headline search-quality metric in the report from raw evasion % to
  **distinct confirmed-bypass families** + **bypass family entropy**, with coverage curve
  shown and labelled flat-if-flat. *AC:* `evaluation-report.md` leads with diversity, not a
  single-family 34%.

### T2 — Reframe the oracle story  *(P0, fixes W3; dep: T0)*
- **T2.1** Tighten `evaluation-report.md` RQ3/H2 to state the **valid-negative** result as a
  deliberate finding; make the deterministic execution oracle (trigger+strace, 0% FP) the
  stated contribution and DynaHug an explicitly supplementary, reported-only signal.
- **T2.2** Add a one-paragraph threat-to-validity on oracle bias (DynaHug's 94% FP collapse
  is itself the argument against trusting a learned oracle as ground truth). *AC:* no claim
  anywhere implies DynaHug gates bypass confirmation.

### T3 — Diagnosis layer: explain *why* a scanner is bypassed  *(P1, the gap; dep: T0)*
- **T3.1** New `pipeline/diagnosis.py`: build the `(candidate, scanner)` feature matrix from
  the DB; fit a shallow `DecisionTreeClassifier`; export text rules + tree. **Guard the
  sklearn import** (host lacks sklearn — run in container or behind a flag, per the CLAUDE.md
  import rule). *AC:* importable with no sklearn present (lazy import); returns rules on a
  populated DB.
- **T3.2** New `scripts/diagnose_scanners.py` → `docs/diagnosis-report.md`: per-scanner
  failure rules + a fault-localisation table (opcode/callable "responsible" per bypass
  cluster). *AC:* report generates; top rule matches the observed blind spot; tree held-out
  F1 ≥ 0.9.
- **T3.3** Feed the top learned rule back as a one-round generator seed. *AC:* seeded round
  reproduces confirmed bypasses at ≥ campaign average yield (the closed-loop evidence).

### T4 — Plausibility: enforce, don't assert  *(P2, fixes W4; dep: T0)*
- **T4.1** Add a plausibility constraint (even simple): injected dependency/module path must
  match the corpus's real `requirements.txt` / module-path distribution. Extend
  `pipeline/plausibility.py` beyond the execution-validity wrapper. *AC:* a `plausible` flag
  per candidate in the DB.
- **T4.2** Report **% of confirmed bypasses that are plausible** under the stated constraint.
  *AC:* a plausibility column/row in the evaluation report.

### T5 — Statistical rigour & scale  *(P1; dep: T0, T1)*
- **T5.1** Run the `main` tier (5 replicates/arm) for the guided-vs-unguided headline. *AC:*
  report shows mean ± CI across replicates, not a single run.
- **T5.2** Confirm Mann-Whitney on `Q_first` across replicates and two-proportion/Fisher on
  pooled yield use the real helpers. *AC:* every headline comparison names its test and CI.

### T6 — One clean demo  *(P0; dep: T1, T2, T3)*
- **T6.1** Consolidate `scripts/demo_task3.py` (pipeline) + `scripts/run_task3_demo.py`
  (GGUF) into a single scripted ~10-min walk ending on the **diagnosis report**:
  generate → scan (benign) → execute-confirm (ran) → diagnose (why) → defend (quarantine)
  → GGUF (second format) → shelf-life (still evades 6 versions back). *AC:* one command
  produces the full narrative with both formats; examiner needs no other script.

### Critical path
`T0 → T1 → {T2, T5} → T3 → T6`.  T4 is parallelisable once T0 lands.
Minimum viable for a strong submission: **T0 + T1 + T2 + T3 + T6**.
