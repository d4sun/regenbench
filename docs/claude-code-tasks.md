# RegenBench — Task backlog for Claude Code

Paste one task at a time into Claude Code, in order. Each is self-contained: files,
what to do, and a **Verify** block whose passing = done. Rationale and the full
change design are in `docs/task3-remediation-plan.md` (workstream IDs WS0–WS7 below).

**Current state (2026-12-18):** campaign crashes on candidate 1 (`base_abs` undefined);
execution confirmation is vacuous (`is_valid` always true); `data/regenbench_campaign.db`
is a crash stub; `data/shelf_life.db` is deleted; the "ShadowPickle baseline" is actually
a feedback-off run of our own generator; stats are pseudoreplicated. So RQ1/RQ2/H1/H2 are
currently unsupported. Fix WS0 first, then re-measure everything.

**Status update (2026-12-18, second pass):** the "Current state" paragraph above is
stale. Landed on `main`: A1 bool confirmation and A2 `base_abs` (e5bf37d), WS0 metric contract
(5044b29), honest feedback-off baseline (14d15e4). Done in the working tree, not yet committed:
A3 resolved by retiring the StraceOracle claim (CLAUDE.md corrected; still not wired);
T4 per-run Mann-Whitney stats with median/IQR, method label fixed, `tests/test_per_run_stats.py`
passing. T5 part 2 (NOVEL_BYPASS fitness, `BypassSignatureTracker`, campaign branch, `tests/test_novel_bypass.py`) also in the working tree. T5 parts 1 and 3 (one-variable ablation, bypass-entropy report) still open. Open: T2 (campaign DB and shelf-life regeneration needs docker + images on the lab host),
T5-T9. Test suite: 250 tests, one env-only import failure (`huggingface_hub` missing on the host
Python; run under `uv`).

---

## T1 — WS0: fix the two correctness bugs + wire/retire StraceOracle

```
Three fixes, smallest first.

1. (A1) pipeline/plausibility.py: `confirm` and `confirm_gguf` currently return the
   dict from validate_torch/validate_gguf, which is always truthy, so is_valid is always
   True and "confirmed bypass" collapses to "panel all-benign". Change them to return a
   bool: `return self.validity.validate_torch(cand_bytes, trigger_file)["verdict"] == "executed"`
   (and the gguf analogue). Add a test (tests/test_validity.py or new test_plausibility.py)
   asserting (a) the return type is bool, (b) a non-executing candidate yields False.

2. (A2) scripts/run_fuzzing_campaign.py: `base_abs` is undefined at lines ~982 and ~1071
   (only base_abs_pt/base_abs_gguf/log_base exist) → NameError on the first candidate.
   Replace both bare `base_abs` with `log_base`.

3. (A3) Decide StraceOracle's role. Either wire pipeline/monitor.py
   StraceOracle.confirm_execution into the campaign so check_bypass_tier uses its real
   verdict (replace the `strace_verdict = "malicious" if is_valid else "benign"` proxy),
   OR remove every "StraceOracle gates confirmation / 0% FP" claim from docs. Do not claim
   what isn't wired.
```

**Verify:**
```sh
python -m pytest tests/ -x -q
python3 scripts/run_fuzzing_campaign.py --mode guided --rounds 2 --candidates-per-round 5 \
  --format pt --backend docker --db data/_smoke.db --seed 1
sqlite3 data/_smoke.db "select count(*) from candidates; select is_valid,count(*) from campaign_fitness group by is_valid;"  # completes; is_valid shows BOTH 0 and 1
```

---

## T2 — WS0/WS7: repopulate the campaign DB + restore shelf-life DB

```
With T1 landed, rebuild the evaluation substrate on the lab machine (needs docker +
regenbench/* images). Run the pilot, then one guided and one unguided campaign into
data/regenbench_campaign.db. Restore data/shelf_life.db by bulk-registering confirmed
bypasses and rescanning against the historical scanner versions
(scripts/shelf_life_rescan.py --register ...). Confirm generate_evaluation_report.py runs
with no "unassessed" RQ1/RQ2 rows.
```

**Verify:**
```sh
python3 scripts/generate_evaluation_report.py && ! grep -q "unassessed" docs/evaluation-report.md
sqlite3 data/shelf_life.db "select count(*) from rescans;"   # > 0
```

---

## T3 — WS1: honest baseline + H1 reframe

```
The current "ShadowPickle baseline" is RegenBench's own generator with feedback off — not
ShadowPickle. Fix the framing and the comparison:
1. Rename that run's label/output to "feedback-off ablation" (what it is); keep it as the
   RQ2 control only.
2. Build a real ShadowPickle baseline: reproduce their three published attacks (PyPI
   Injected, External Module, Overwritten Module) as fixed artifacts (or run their released
   PickleBench injector if available) and scan them on the SAME panel.
3. Reframe H1 everywhere from "fuzzing > ShadowPickle evasion" to "automation of
   handcrafted attacks at comparable cost"; cite ShadowPickle's real 63% explicitly and do
   not present 34% as beating it.
```

**Verify:**
```sh
grep -n "feedback-off\|ShadowPickle\|63" docs/evaluation-report.md   # three distinct, correctly-labelled numbers; real 63% cited
```

---

## T4 — WS2: statistics per Klees et al. (per-run unit)

```
Switch the unit of analysis from candidate to run. In config/campaign_config.yaml run the
`main` tier with >=10 (min 5) independent replicates per arm (distinct seeds). In
scripts/run_evaluation_suite.py / generate_evaluation_report.py, compare per-run
confirmed-bypass rate with Mann-Whitney U, report median + IQR, and emit a box/violin plot.
Drop the pooled per-candidate z/Fisher as the headline (keep only as descriptive). For
Q_first, use Mann-Whitney over per-run values. Every guided-vs-unguided claim must state
n_runs, median±IQR, and the test name.
```

**Verify:**
```sh
grep -n "Mann-Whitney\|per-run\|IQR\|n_runs" docs/evaluation-report.md
```

---

## T5 — WS5: de-confound guided/unguided + novel-bypass fitness + diversity reporting

```
1. Run a one-variable-at-a-time ablation isolating the feedback signal (hold sampling,
   quota, and novelty fixed; toggle only the fitness weighting) so the guided gain is
   attributable to directed search, not to the bundle of knobs.
2. Add FitnessMode.NOVEL_BYPASS (pipeline/fitness.py) + a confirmed-bypass-signature set
   (scanner, callable, transport) in pipeline/feedback.py: zero novelty/oracle credit for
   an already-seen bypass signature.
3. In generate_evaluation_report.py, report bypass-family Shannon entropy and distinct
   bypass-family count alongside generation entropy, and lead with bypass diversity.
```

**Verify:**
```sh
python -m pytest tests/ -x -q
# a NOVEL_BYPASS campaign reaches >=3 distinct bypass families; report shows bypass entropy
```

---

## T6 — WS6: diagnosis layer (the paper's novel contribution)

```
Add interpretable diagnosis of WHY a scanner is bypassed.
1. pipeline/diagnosis.py: read data/regenbench_campaign.db; build a (candidate, scanner)
   feature matrix (family, transport, strategies, opcode categories, dangerous callable
   module.name, mutation_depth, plausibility); fit a shallow sklearn DecisionTreeClassifier
   (bypass vs caught); export text rules + tree. GUARD the sklearn import (lazy/flagged;
   host has no sklearn) so the module imports fine without it.
2. scripts/diagnose_scanners.py -> docs/diagnosis-report.md: per-scanner failure rules +
   fault-localisation table (opcode/callable responsible per bypass cluster).
3. Closed-loop: seed one generator round from the top learned rule; confirm it reproduces
   bypasses at >= campaign average yield. Report held-out tree F1 (target >= 0.9).
```

**Verify:**
```sh
python3 -c "import pipeline.diagnosis; print('imports without sklearn OK')"
python3 scripts/diagnose_scanners.py && head -40 docs/diagnosis-report.md
python -m pytest tests/ -x -q
```

---

## T7 — WS3: realistic threat model + plausibility gate

```
1. Replace the single open(trigger).write('1') payload with a small payload library of
   representative, sandbox-safe behaviours (sentinel write, simulated local-sink exfil,
   staged/delayed trigger, env read), selected per candidate, so bypass counts aren't a
   property of one toy payload. The delayed case should exercise and document the oracle's
   fixed 5s window limit.
2. pipeline/plausibility.py: add a real attacker-plausibility constraint (injected
   dependency/module path must match the corpus's observed requirements.txt / module-path
   distribution); record a `plausible` flag per candidate in the DB.
3. Report % of confirmed bypasses that are plausible.
```

**Verify:**
```sh
python -m pytest tests/ -x -q
sqlite3 data/regenbench_campaign.db "select plausible, count(*) from campaign_fitness group by plausible;" 2>/dev/null || echo "add plausible column"
```

---

## T8 — WS4: broaden + independize the evasion panel

```
State the 2-scanner torch scope explicitly wherever evasion is reported. Add at least one
scanner/version NOT tuned by us to the EVASION panel (not only the H3 shelf-life set) and
label it as the independent one. Ensure the evasion table lists every scanner actually
routed to the format.
```

**Verify:**
```sh
grep -n "scanner\|independent\|scope" docs/evaluation-report.md | head
```

---

## T9 — WS7: reproducibility + artifact packaging

```
Fixed master seed + one-command regeneration (scripts/run_full_process.sh) that rebuilds
every reported number on a clean checkout. CI smoke that the pilot completes. Commit
data/shelf_life.db (or its regeneration recipe). Package for artifact evaluation: seeds,
container image digests, expected outputs.
```

**Verify:**
```sh
bash scripts/run_full_process.sh   # (or its documented subset) regenerates reports with no unassessed figures
```

---

### Sequencing
Critical path: **T1 → T2 → T4 → T3 → T5 → T6 → T9**; T7 and T8 parallelise after T1/T2.
Workshop/short-paper MVP: **T1, T2, T3, T4, T6, T9**. Full paper: add T5, T7, T8 and
scale T4 to >=10 runs. See `docs/task3-remediation-plan.md` for rationale.
