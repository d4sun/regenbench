# RegenBench — Remediation & Change Plan (toward a defensible result and a paper)

**Status:** single source of truth for the Task-3 rework. Supersedes the earlier
session planning notes (optimization-plan, evaluation-and-tasks, critical-evaluation),
whose still-relevant content is folded in here. Executable, paste-ready tasks live
in `docs/claude-code-tasks.md`.

## 0. Where we actually are (verified against code + DB, 2026-12-18)

- The campaign **does not complete**: `run_fuzzing_campaign.py` references an
  undefined `base_abs` (lines 982, 1071) → `NameError` on candidate 1. The live
  `data/regenbench_campaign.db` is a 1-row crash stub; `data/shelf_life.db` is
  deleted from the tree.
- **Execution confirmation is vacuous**: `PlausibilityOracle.confirm` returns the
  `validate_torch` *dict* (always truthy), so `is_valid` is always True and a
  "confirmed bypass" is really just "static-panel evasion." H2 ("uncorroborated ==
  confirmed") is therefore a tautology, not a result.
- The advertised **StraceOracle is not wired** into confirmation (a `strace_verdict`
  proxy stands in).
- The **"ShadowPickle baseline" is not ShadowPickle**: it is RegenBench's own
  generator with feedback off (`generate_candidate_pt(..., injection_transport="splice",
  mutate_meta=False)`) over 4 families, one of which (`indirect_chain`) is not a
  ShadowPickle family. The real published number (63%) is absent; our 34% is lower.
- **Statistics are pseudoreplicated**: per-candidate z/Fisher over pooled candidates
  (n=874 vs 401), single replicate per arm. Violates Klees et al., *Evaluating Fuzz
  Testing* (CCS'18): the unit must be the run, with multiple runs and Mann-Whitney.
- The evasion **panel is 2 scanners** (picklescan + modelscan on torch; confirmed in
  DB); payload is a fixed toy trigger; no attacker-plausibility constraint.

Net: RQ1/RQ2/H1/H2 are currently unsupported by the artifact. H3 (shelf-life) is the
one credible design, but its DB is currently missing.

## 1. Findings → required change (traceability)

| ID | Validity class | Finding | Required change | Workstream |
|----|----------------|---------|-----------------|-----------|
| A1 | internal | `is_valid` always true (dict truthiness) | `confirm` returns `verdict=="executed"` | WS0 |
| A2 | internal | `base_abs` undefined → crash | use `log_base`/`base_abs_pt` | WS0 |
| A3 | construct | StraceOracle not wired | wire it, or stop claiming it | WS0 |
| M1 | construct | baseline is a self-made strawman | real ShadowPickle baseline + reframe H1 | WS1 |
| M2 | statistical | pseudoreplication, n=1 run | per-run unit, ≥10 runs, Mann-Whitney | WS2 |
| M3 | external | toy payload, no plausibility | payload library + plausibility gate | WS3 |
| M4 | external | 2-scanner, author-tuned panel | broaden + add held-out scanner | WS4 |
| M5 | internal | guided/unguided confounded | one-variable ablation + novel-bypass fitness | WS5 |
| M6 | construct | bypass diversity hidden | report bypass-family entropy | WS5 |
| M7 | contribution | no explanation of *why* scanners fail | diagnosis (Alhazen-style) layer | WS6 |
| M8 | reproducibility | code ≠ results, DB missing | seed + one-command regen + artifact | WS7 |

## 2. Workstreams (the changes)

### WS0 — Correctness (unblocks everything; ~half a day)
- **A1** `pipeline/plausibility.py`: `confirm` → `return self.validity.validate_torch(cand_bytes, trigger_file)["verdict"] == "executed"`; `confirm_gguf` likewise on `validate_gguf`. Add a regression test asserting a non-executing candidate yields `is_valid is False` and a `bool` type.
- **A2** `scripts/run_fuzzing_campaign.py`: replace bare `base_abs` (982, 1071) with `log_base` (already resolved). Smoke-run one pilot round to prove completion.
- **A3** `pipeline/monitor.py` + campaign: either call `StraceOracle.confirm_execution` and use its verdict in `check_bypass_tier` (replacing the `strace_verdict` proxy), or delete the "StraceOracle gates confirmation / 0% FP" claims from docs. Pick one; don't claim what isn't wired.
- **Acceptance:** `pytest tests/ -x -q` green; a 2-round pilot completes and writes non-null `campaign_fitness`/`candidates` rows with `is_valid` taking both values.

### WS1 — An honest baseline (fixes H1; ~1–2 days)
- Reframe H1 from "higher evasion than ShadowPickle" to **"automation of handcrafted attacks at comparable cost"**, and cite ShadowPickle's real 63% explicitly.
- Rename the current script's output from "ShadowPickle baseline" to **"feedback-off ablation"** (what it actually is), and keep it as the RQ2 control — not as the external SOTA.
- Build a genuine ShadowPickle baseline: reproduce their three published attacks (PyPI Injected, External Module, Overwritten Module) as fixed artifacts, or run their released PickleBench injector if available, and report its evasion on the *same* panel.
- **Acceptance:** report shows three distinct, correctly-labelled numbers — RegenBench, feedback-off ablation, and real ShadowPickle — with the real one not mislabelled.

### WS2 — Statistics per Klees et al. (fixes RQ2; ~1 day + compute)
- Unit of analysis = **run**. Run ≥10 (minimum 5) independent replicates per arm (distinct seeds) via the `main` tier in `config/campaign_config.yaml`.
- Compare per-run confirmed-bypass rate with **Mann-Whitney U**; report median + IQR and a box/violin plot. Drop per-candidate z/Fisher as the headline (keep only as descriptive).
- `Q_first`: Mann-Whitney over per-run values (the paired Wilcoxon currently degenerates).
- **Acceptance:** every guided-vs-unguided claim carries n_runs, median±IQR, and a named per-run test; no pooled-candidate p-value is presented as the result.

### WS3 — Realistic threat model + plausibility (fixes external validity; ~2–3 days)
- Replace the single `open(trigger).write('1')` payload with a small **payload library** of representative, still-safe-to-run-in-sandbox behaviours (sentinel write, simulated exfil to a local sink, staged/delayed trigger, env read) so bypass counts aren't a property of one toy payload.
- Implement a real **plausibility constraint** in `pipeline/plausibility.py`: injected dependency/module path must match the corpus's observed `requirements.txt`/module-path distribution; record a `plausible` flag per candidate.
- Report **% of confirmed bypasses that are plausible**.
- **Acceptance:** DB has a `plausible` column; report states plausibility %; at least one delayed-payload case exercises (and documents) the oracle's fixed-window limit (B2).

### WS4 — Panel breadth + independence (fixes external validity; ~1–2 days)
- State the **2-scanner torch scope** explicitly wherever evasion is reported.
- Add at least one scanner/version **not tuned by us** to the *evasion* panel (not only the H3 shelf-life set) — e.g. an additional released scanner or HF's own if accessible.
- **Acceptance:** evasion table lists every scanner actually routed to the format, and names the independent one.

### WS5 — De-confound + diversify (fixes internal validity + RQ1 novelty; ~2 days)
- One-variable-at-a-time ablation isolating the feedback signal (hold sampling/quota/novelty fixed; toggle only the fitness weighting) so the guided gain is attributable.
- Add `FitnessMode.NOVEL_BYPASS` (`pipeline/fitness.py` + bypass-signature set in `pipeline/feedback.py`): zero novelty/oracle credit for an already-seen `(scanner, callable, transport)` bypass.
- Report **bypass-family Shannon entropy** and distinct-bypass-family count in `generate_evaluation_report.py`, alongside (not instead of) generation entropy.
- **Acceptance:** ablation isolates one variable; a NOVEL_BYPASS campaign reaches ≥3 distinct bypass families; report leads with bypass diversity.

### WS6 — Diagnosis layer: *why* a scanner is bypassed (the paper's novel core; ~3 days)
- `pipeline/diagnosis.py`: build a `(candidate, scanner)` feature matrix from the DB (family, transport, strategies, opcode categories, dangerous callable `module.name`, mutation depth, plausibility); fit a shallow `DecisionTreeClassifier` (bypass vs caught); export human-readable rules. **Guard the sklearn import** (lazy/flagged; host has no sklearn).
- `scripts/diagnose_scanners.py` → `docs/diagnosis-report.md`: per-scanner failure rules + fault-localisation table.
- Closed-loop check: seed one generator round from the top rule; confirm it reproduces bypasses at ≥ campaign average.
- **Acceptance:** report generates; held-out tree F1 ≥ 0.9; top rule names the observed blind spot; module imports with no sklearn present.

### WS7 — Reproducibility + artifact (fixes the artifact-eval gate; ~1 day)
- Restore `data/shelf_life.db` (regenerate via `scripts/shelf_life_rescan.py --register`), or commit its regeneration recipe.
- Fixed master seed + **one-command regeneration** (`scripts/run_full_process.sh`) that rebuilds every reported number from scratch; CI smoke that the pilot completes.
- Package for artifact evaluation (seeds, image digests, expected outputs).
- **Acceptance:** a single command on a clean checkout reproduces the report's numbers; no figure is unassessed; DB present.

## 3. Evaluation mechanism (measurement contract, updated)

- **Unit:** the run (replicate), not the candidate.
- **Valid candidate:** execution-confirmed (trigger sentinel / strace `execve`); invalid candidates excluded from evasion denominators.
- **Confirmed bypass:** `comparator.check_bypass` — all *format-native* panel scanners benign ∧ execution oracle malicious (deterministic, DynaHug-independent).
- **Per-RQ procedure:** RQ1 per-scanner evasion with bootstrap CI + distinct-bypass-family count; RQ2 per-run yield, Mann-Whitney, median±IQR, box plot; RQ3 FP on real HF (provenance ground truth); RQ4/H3 retention across independent historical scanner versions; diagnosis F1 held-out. Every headline comparison names n_runs, interval, and test.
- **Ground-truth independence** is the spine: execution oracle (deterministic), historical scanners (not authored here), HF provenance.

## 4. Paper framing

Lead the contribution on the two things the three papers do **not** do and that we can
measure independently: (1) **benchmark shelf-life** across real historical scanner
versions, and (2) **interpretable diagnosis** of *why* scanners fail. The fuzzer is the
*mechanism* that produces the bypass corpus, not the headline; frame it as *automation*
of handcrafted attacks, never as beating ShadowPickle's evasion rate. Responsible
disclosure (coordinated, bug-bounty-style) precedes any publication — every confirmed
bypass is a working exploit.

## 5. Sequencing

Critical path: **WS0 → WS2 (needs runs) → WS1 → WS5 → WS6 → WS7**; WS3 and WS4
parallelise after WS0. 
- **Workshop/short-paper MVP:** WS0, WS1, WS2, WS6, WS7 (honest numbers + diagnosis + reproducible).
- **Full-paper target:** add WS3, WS4, WS5 and scale WS2 to ≥10 runs.
