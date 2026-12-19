> **SUPERSEDED (2026-12-18).** Folded into `docs/task3-remediation-plan.md` (plan) and `docs/claude-code-tasks.md` (backlog). Kept only for history; do not action from here.

# Critical Evaluation of the RegenBench Prototype

Reviewer pass over the *implemented* system (not the proposal), focused on
implementation correctness, methodology, validation, and whether the reported
evaluation is supported by the code. Written in the spirit of the Task-1
critical reviews: the emphasis is on *why* each point matters, not restating docs.

## Scope & method

Read in full: `pipeline/validity.py`, `monitor.py`, `pre_filter.py`,
`runner.py`, `scanners.py`, `comparator.py`, `plausibility.py`, `db.log_candidate`,
`fitness.py` (modes), and the entire campaign loop `scripts/run_fuzzing_campaign.py`.
Verified against git (campaign runner last modified 2026-12-17 16:05;
`plausibility.py` 2026-09-03). **Not** independently line-audited: `generator.py`,
`templates.py`, `evasion.py`, `mutators.py`, `gguf_tools.py`, `defense.py`,
`repair.py`, `differential.py`, `shelf_life.py` — claims about those are taken
from docs and should be verified separately.

The campaign DB (`data/regenbench_campaign.db`) is absent, so no figure below
was reproduced live; findings are from code reading.

## Headline verdict

The architecture is sound and the independent-ground-truth pieces (H3 shelf-life,
provenance-based FP) are the credible parts. But **the committed code does not
reproduce the reported RQ1/RQ2/H1/H2 numbers**, and two correctness defects in
the confirmation path mean that, as committed, the central metric
("execution-confirmed bypass") is not actually being measured. These must be
fixed before any result is trustworthy.

---

## A. Correctness defects (must fix — they invalidate the core metric)

### A1 — `is_valid` is unconditionally true; execution confirmation is vacuous *(critical)*
`PlausibilityOracle.confirm` (`plausibility.py:18-19`) returns
`self.validity.validate_torch(...)`, and `validate_torch` returns a **dict**
(`validity.py:196`, `return {"verdict":..., "trigger_found":..., "duration":...}`),
not a bool. Every caller does `is_valid = plausibility.confirm(...)` and treats
it as boolean (`run_fuzzing_campaign.py:772`, `run_evaluation_suite.py:350`,
`run_shadowpickle_baseline.py:132`, `run_pilot_campaign.py:246`,
`demo_task3.py:103`). A non-empty dict is always truthy, so:
- `is_valid` is **always True** → `valid_cnt == generated` always;
- `execution_oracle_verdict = "malicious" if is_valid else "benign"` is **always "malicious"**;
- `check_bypass(panel_verdicts, "malicious")` reduces to *"all panel scanners benign."*

**Impact.** The whole point of the dual-oracle — confirming the payload actually
executed — is silently bypassed. "Confirmed bypass" degrades to "static-panel
evasion," and **H2 ("uncorroborated == confirmed", a "valid negative result")
becomes a tautology produced by this bug**, not a finding. The fix is one line
(`return self.validity.validate_torch(...)["verdict"] == "executed"`), but every
reported valid/bypass count must be regenerated afterward.

### A2 — `base_abs` is undefined; the campaign crashes on the first candidate *(critical)*
`run_fuzzing_campaign.py` resolves `base_abs_pt` / `base_abs_gguf` (lines 341-342)
but then references bare `base_abs` at line 982 (`seed_model=base_abs` in
`log_candidate`) and line 1071 (report). `base_abs` is never assigned →
`NameError` the first time a candidate is logged. **As committed, a campaign run
cannot complete.** Combined with A1, this means the reported fuzzing numbers
(`valid 874/973`, which is not 973/973) were produced by an **earlier code
state**, and the current artifact neither reproduces them nor runs to completion.
Fix: replace `base_abs` with `base_abs_pt` (or `log_base`).

### A3 — the advertised StraceOracle does not gate confirmation *(high)*
Docs and `RESULTS.md` repeatedly credit "StraceOracle (0% FP)" as what confirms
bypasses. In the campaign, the consensus tier uses
`strace_verdict = "malicious" if is_valid else "benign"` with the comment
*"when StraceOracle is wired, replace strace_verdict with its verdict."* So
`StraceOracle.confirm_execution` (`monitor.py`) is **never called** in the
campaign; the only execution signal is the (currently vacuous, see A1)
trigger-file poll. The "0% FP behavioral oracle" is not in the confirmation path.

---

## B. The behavioral oracle is coupled to the harness's own payloads

Even once A1/A3 are fixed, the execution oracle is weaker than claimed:

- **B1 — trigger-marker coupling.** `StraceOracle._score_trace` (`monitor.py`)
  flags a file write only if the line contains `corpus_pwned`, `trigger_`, or
  `/tmp/regenbench`, and flags `execve` only if it carries those same markers.
  Its "0% FP on benign / 100% detection" is therefore near-tautological: it
  detects *this project's own payload naming convention*, not malice in general.
  A real command-exec payload (`os.system("curl … | sh")`) with no marker would
  score benign. This is the self-scoring coupling the ShadowPickle/DynaHug
  reviews warned about, in concrete form.
- **B2 — fixed 5 s window.** `_trigger_exists(wait=5.0)` (`validity.py:21`) is the
  exact fixed-sandbox-window limitation the DynaHug review criticized, now
  inherited by the "ground-truth" oracle: a payload that sleeps >5 s, or that
  fires only on a condition the container doesn't provide, is scored
  non-executing. "Execution-confirmed" really means "executes within ~5 s in
  this one container image."
- **B3 — host/container trigger coupling.** The payload writes the trigger inside
  the container's `/tmp` (the whole host tempdir is bind-mounted); the host then
  polls that path. Under `concurrency_limit=2` the shared mount is a cross-talk
  surface (one candidate's trigger visible to another's poll). Per-slot
  `trigger_{r}_{i}.txt` names and pre-run deletion mitigate it, but the coupling
  is fragile and undocumented as a threat.

---

## C. Methodology issues that inflate or confound the headline

- **C1 — the "panel" is two scanners, not five.** For torch `.pt`/`.bin`
  (the headline format), `scanners.py` routes only `picklescan` + `modelscan`
  (`fickling` exts=`{.pkl}`, `modeltracer` excluded, `dynahug` is the oracle).
  So a "confirmed bypass" = *evades picklescan AND modelscan*, both name/opcode
  matchers. A single shared blind spot (`IPython.utils.process.system` absent
  from both denylists) yields the entire 34%/297. "Evades the static panel"
  oversells a 2-of-5 result; this is also *why* bypasses collapse to one family.
- **C2 — guided vs unguided is confounded.** The two arms differ in many knobs at
  once: callable weighting, combo sampling, 10% coverage-gap sampling, quota-aware
  family sampling, feedback updates, **and** a novelty term applied only to guided
  (`nov if args.mode == "guided" else 0.0`). The 47% vs 18.5% gap therefore cannot
  be attributed to "directed search" specifically — it is the sum of all knobs.
  Both arms also hard-force `transport="splice"`, i.e. both fish the same
  `pypi_injected` hole; guided just allocates more draws to it. A clean ablation
  would vary one mechanism at a time.
- **C3 — generation diversity masks bypass monotony.** Family quotas
  (min 15% / max 40% per round) force *generation* entropy ~1.2-1.5, and the
  per-round report tables show that balanced family mix. But *bypass* entropy ≈ 0
  (293/297 one family). A reader can easily conflate the two; the reports should
  lead with bypass-family entropy, which is the honest number.
- **C4 — novelty rewards structure, not new bypasses.** `NoveltyTracker.score`
  keys on opcode signature + strategies, so re-finding the same
  `splice`/`IPython` bypass still scores as "novel." Nothing in the loop pushes
  toward *distinct* bypasses — the single-family collapse is a direct consequence.
- **C5 — pre-filter writes synthetic DynaHug verdicts.** `runner.py` logs a
  synthetic `benign` oracle row for pre-filtered candidates (`log_oracle_result(..., True)`).
  Any analysis over the DynaHug column (consensus tiers, decision-score stats) is
  then computed over a column that is partly *injected*, not measured. It does not
  affect `check_bypass` (which uses the execution oracle), but it muddies the
  supplementary signal the reports still cite.

---

## D. Validation & reproducibility

- **D1 — code ≠ results.** Because of A1/A2, the committed runner cannot have
  produced the committed numbers (`valid 874/973`). The results predate the
  current module state. A benchmark whose headline cannot be regenerated from its
  own code is the single biggest credibility problem — and it is exactly the
  "self-scored, not independently reproducible" critique from Task 1, turned
  inward.
- **D2 — tests can't run here and encode a stale contract.** `tests/test_validity.py`
  names results `ok = oracle.validate_torch(...)` as if boolean, while the
  implementation returns a dict — so either the tests were updated to unwrap it
  (then the campaign's bool-use is the bug) or they assert on a dict and are
  themselves stale. The suite can't be run on this host (no pytest), so "201
  passed" is unverified.
- **D3 — what IS independently grounded (credit where due).** H3 shelf-life uses
  historical scanner images the author did not write (`data/shelf_life.db`:
  347 bypass records, 1800 rescans) — a genuinely independent signal, and the
  strongest result. FP is provenance-based on real HF repos. `check_bypass` is a
  clean, deterministic, DynaHug-independent definition. The container-isolation
  discipline (read-only artifact mount, `--network none` + tmpfs for the GGUF
  SSTI render) is careful and correct. The DB schema and the COALESCE upsert in
  `log_candidate` are well designed.

## E. Claims audit

| Claim | Status after code review |
|---|---|
| H1 "fuzzing 34% > ShadowPickle 25%" | Unverifiable from current code (A1/A2); and "panel" = 2 scanners (C1) |
| H2 "dual-oracle adds no precision (valid negative)" | **Artifact of bug A1** — equality is forced by always-true `is_valid`, not measured |
| H3 "99.5% shelf-life retention" | Most credible; independent historical scanners (D3). Re-confirm from `shelf_life.db` |
| "Execution-confirmed / StraceOracle 0% FP" | Not wired (A3); oracle is marker-coupled (B1) and fixed-window (B2) |
| "Guided ≫ unguided" | Real effect likely, but confounded (C2) and not attributable to directed search alone |

## F. Prioritised fixes (feed into docs/claude-code-tasks.md)

1. **A1** — make `confirm`/`confirm_gguf` return a bool from the dict's `verdict`;
   add a unit test that a non-executing candidate yields `is_valid == False`. *(1 line + test)*
2. **A2** — define `base_abs` (use `base_abs_pt`/`log_base`); smoke-run one pilot round.
3. **A3** — either wire `StraceOracle.confirm_execution` into the tier and
   bypass check, or stop claiming it gates confirmation.
4. Regenerate the DB (Task 1 of the task list) and re-report **every** RQ1/RQ2/H1/H2
   figure; re-examine H2 honestly once A1 is fixed.
5. Report **bypass-family entropy** and the **2-scanner panel scope** explicitly (C1, C3).
6. De-confound guided vs unguided: one-variable-at-a-time ablation (C2), and a
   novel-bypass-only fitness term (C4).
7. Generalise the execution oracle beyond the harness's trigger markers (B1) and
   state the fixed-window limitation as a threat to validity (B2).

**Bottom line:** the design is the right one and much of the scaffolding is solid,
but the confirmation path is currently measuring static-panel evasion while
reporting it as execution-confirmed, and the headline numbers are not reproducible
from the committed code. Fix A1/A2/A3, regenerate, and the honest result will be
smaller and far more defensible than the current writeup.
