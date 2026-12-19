> **SUPERSEDED (2026-12-18).** Folded into `docs/task3-remediation-plan.md` (plan) and `docs/claude-code-tasks.md` (backlog). Kept only for history; do not action from here.

# Task 3 — Optimisation Plan, Methodology, Evaluation & Research Gap

**Course assignment (Soremekun / SUTD).** Task 3 = implement a prototype of the
Task-2 proposed method, wire up a subset of the ShadowPickle dataset (pickle +
GGUF), set up a few scanners/attacks/defences from the papers, run it, and
demo it with a concrete tie-back to Task 2 and existing work.

**Status going in.** RegenBench already implements the *entire* Task-2 pipeline
(generator → scanner panel → execution oracle → feedback loop → shelf-life →
defence/repair) across both formats. So "optimising Task 3" is **not** about
adding features. It is about (1) closing the credibility gaps a testing
researcher will attack on sight, and (2) sharpening the contribution so it
reads as a research result, not a tool dump. This document is the plan,
methodology, evaluation criteria, and research-gap statement for that work.

---

## 1. Honest assessment of the current prototype

What is solid and should be kept as the spine of the demo:

- **Closed loop works end-to-end** on the 304-model real HF corpus, docker backend.
- **Execution-confirmed bypass** is the right oracle: `ValidityOracle` trigger
  poll + `StraceOracle` (0% FP) is deterministic and independent of any ML detector.
- **Independent-ground-truth results are the defensible ones:** H3 shelf-life
  (99.3–99.7% retention over 6 historical scanner versions, built from upstream
  commits the student did not author) and RQ3 FP (provenance-based, 0% on real HF).
- Guided > unguided yield is large and significant (47.1% vs 18.5%, Fisher p≈0).

Four weaknesses that will cost marks unless addressed — each is exactly the
line of attack in our own Task-1 critical reviews:

| # | Weakness | Evidence in repo | Why it matters |
|---|----------|------------------|----------------|
| W1 | **Bypasses collapse to one family.** 293/297 pickle bypasses are `pypi_injected`/`splice`; bypass-family entropy ≈ 0. GGUF: all 3 bypasses are `ssti_obfuscated` (entropy 0.0). | `RESULTS.md` per-family table | Directly undercuts RQ1/H1 ("discover *novel* families"). The search is finding **one scanner blind spot repeatedly**, not exploring the attack space. This is the ShadowPickle-review critique ("3 handcrafted families don't cover the space") reappearing as a search that converges to 1. |
| W2 | **"Coverage-guided" coverage doesn't grow.** guided-r1 opcode 50.0%→50.0%; callable saturates at 100% almost immediately. | `RESULTS.md` coverage table | The professor works on coverage-directed grammar fuzzing (FdLoop). A coverage signal that is flat for the whole campaign is not yet a coverage-guided result. |
| W3 | **The behavioural oracle (DynaHug) failed as proposed.** 94% FP; H2 is a negative result; execution oracle does all the work. | `evaluation-report.md` RQ3, H2 | Proposal RQ3 was "DynaHug confirms a bypass is genuinely dangerous." As-is, that claim is unsupported. Needs reframing, not hiding. |
| W4 | **Plausibility is asserted, not enforced.** `PlausibilityOracle` only wraps execution validity; there is **no** constraint tying generated payloads to real dependency/repo structure. | `pipeline/plausibility.py` | All three reviews flag "unconstrained search → contrived payloads no real attacker ships." We currently have the risk and not the mitigation. |

There is also a structural opportunity, not a weakness:

- **W5 (opportunity): there is no "why" layer.** `triage_bypasses.py` counts
  callables; nothing *learns the circumstances* under which a scanner fails.
  The ShadowPickle review explicitly says the paper "offers limited help in
  explaining why a scanner fails" and points at Alhazen/AVICENNA/slicing. That
  is an open gap we can own — and it is the examiner's own method.

---

## 2. Research gap we will include (the contribution statement)

The Task-2 gap ("automated generation + behavioural verification in a
self-regenerating loop") is correct but, as implemented, its headline number
(34% bypass) is fragile (W1). We sharpen the gap into **two contributions**,
the second of which is new and distinguishes us from all three papers.

**Contribution A — a self-regenerating, execution-confirmed scanner benchmark,
measured by what is actually defensible.** Reframe the headline away from a raw
evasion percentage (author-scored, single-family) toward the two metrics no
single paper reports and that we can measure independently:
1. **Distinct confirmed-bypass families discovered** (novelty), and
2. **Benchmark shelf-life** — retention of confirmed bypasses across real,
   historical scanner versions we did not write.
This is the "benchmark that regenerates instead of ageing" claim from
ShadowPickle's own review, turned into a measured property.

**Contribution B (the research gap we add) — interpretable diagnosis of
*why* a scanner is bypassed.** None of ShadowPickle (shows *that* scanners
fail), PickleFuzzer (finds parser *discrepancies*), or DynaHug (detects, does
not explain) answers: *under what structural circumstances does scanner X
misclassify?* We add an **Alhazen-style decision-tree diagnosis layer** over
the campaign database: features per candidate (attack family, transport,
opcode categories present, dangerous callable `module.name`, evasion
strategies applied, structural plausibility) → label (confirmed-bypass vs
caught), per scanner. The learned tree yields human-readable rules such as
*"picklescan is bypassed when transport=splice AND callable∈{IPython.utils.process.system}"*.
This:
- directly implements theme (b) of the assignment (debug/explain malicious-model behaviour),
- uses the examiner's own technique (Alhazen), and
- turns W1 from an embarrassment into a *finding*: the diagnosis **explains**
  why bypasses concentrate (a specific, nameable vendor blind spot) and
  produces the fault-localised evidence a disclosure report needs.

> One-line gap statement for the slides/report:
> *"Existing work generates attacks (ShadowPickle), finds parser discrepancies
> (PickleFuzzer), or detects behaviour (DynaHug), but none closes the loop with
> an **execution-confirmed, self-regenerating** benchmark, and none **explains
> the circumstances** of a scanner's failure. RegenBench does both, and
> validates shelf-life against scanner versions it did not author."*

---

## 3. Methodology (what we will actually do)

Four work-packages, ordered by marginal value per unit effort. WP1 and WP2 are
mandatory (they fix credibility); WP3 is the differentiator; WP4 is polish.

### WP1 — Make the search explore, and report novelty honestly (fixes W1, W2)
1. **Reward distinct bypasses, not any bypass.** In `pipeline/feedback.py`,
   change the exploration bonus so a candidate whose *confirmed-bypass
   signature* (`(scanner, callable, transport)`) is already in the bypass set
   gets **zero** novelty credit. Today `pypi_injected/splice` keeps winning
   because every repeat still scores as a bypass. Add a "novel-bypass-only"
   fitness mode (extend `pipeline/fitness.py`; it already has 5 modes).
2. **Widen the reachable sink set.** `dangerous_callables.yaml` has 42 entries
   but bypasses use ~1. Audit which armable callables *actually evade* each
   scanner (query the DB) and ensure the generator can route to the evading
   ones other than `IPython.utils.process.system`. Goal: raise
   **distinct bypass families ≥ 3** and **distinct evading callables ≥ 5**.
3. **Report coverage honestly.** If opcode coverage genuinely saturates early,
   say so and switch the headline search-quality metric to *distinct confirmed
   bypasses per 100 valid candidates* and *family entropy of bypasses*. A flat
   coverage curve with rising bypass-diversity is a legitimate, defensible story.

### WP2 — Reframe the oracle story (fixes W3)
1. Keep DynaHug **only** as a reported supplementary signal; state plainly in
   `evaluation-report.md` that H2 is a **valid negative result** and that the
   contribution is the **deterministic execution oracle** (trigger + strace,
   0% FP), not the ML detector. (Mostly already written — tighten it and make
   it a deliberate narrative, not an apology.)
2. Add a one-paragraph **threat-to-validity** on oracle bias (DynaHug's
   collapse is itself evidence for why we do not trust a learned oracle as
   ground truth — the exact point of the DynaHug review).

### WP3 — Add the diagnosis layer (the research gap, W5)
1. New module `pipeline/diagnosis.py`: read `data/regenbench_campaign.db`,
   build a feature matrix per (candidate, scanner), fit a shallow
   `sklearn.tree.DecisionTreeClassifier` (bypass vs caught), export rules as
   text + the tree. Guard the sklearn import (host has no sklearn — run in the
   container or gate behind a flag, mirroring the DynaHug import rule in CLAUDE.md).
2. New script `scripts/diagnose_scanners.py` → writes `docs/diagnosis-report.md`:
   per-scanner failure rules + a fault-localisation table (which opcode/callable
   is "responsible" for each bypass cluster). This is the Alhazen/slicing tie-in.
3. Feed the top learned rule back as a **generator seed** for one round to show
   the loop can act on an explanation (closes generate→explain→regenerate).

### WP4 — Independence, plausibility, statistics, and one clean demo
1. **Plausibility (W4):** implement a real (even if simple) plausibility gate —
   e.g. require the injected dependency to resemble a real `requirements.txt`
   entry / real module path distribution from the corpus — and **measure** the
   plausibility of confirmed bypasses. Reporting "X% of bypasses are plausible
   under constraint C" directly answers the reviews.
2. **Independence:** add at least one scanner/version the student did not tune
   to the panel for a held-out evasion number (the historical versions already
   give this for H3; state it as the independence argument explicitly).
3. **Statistics:** run the `main` tier (5 replicates) for the guided-vs-unguided
   headline and report mean ± CI / variance, not a single replicate. Reviews
   demand this of all three papers; we should not repeat their omission.
4. **One demo:** consolidate `demo_task3.py` (pipeline) + `run_task3_demo.py`
   (GGUF) into a single ~10-min scripted walk: generate → scan → execute-confirm
   → diagnose → defend → shelf-life, ending on the diagnosis report. Keep both
   formats (pickle + GGUF) as the "subset of the dataset" the task asks for.

---

## 4. Evaluation criteria

Tie every number to an RQ/hypothesis and, where possible, to an **independent**
ground truth. Primary metrics in bold are the ones we lead with.

| RQ / H | Metric | Target / success condition | Ground truth |
|--------|--------|----------------------------|--------------|
| RQ1 / H1 | **Distinct confirmed-bypass families** and per-scanner evasion vs ShadowPickle baseline | ≥3 distinct bypass families; evasion ≥ baseline with non-overlapping bootstrap CIs | execution oracle + scanner verdict |
| RQ2 | **Guided vs unguided confirmed-bypass yield** (mean over 5 replicates) | guided > unguided, Fisher/Mann-Whitney p<0.05, reported with CI | execution oracle |
| RQ2 | Coverage *or* bypass-diversity growth per round | monotone growth in at least one; flat coverage reported honestly | `CoverageTracker` |
| RQ3 (proposal) / H2 | Dual-oracle precision gain | reported as **negative result**; execution oracle FP = 0% on benign | provenance (real HF) |
| RQ4 / H3 | **Benchmark shelf-life** = % bypasses retained N versions back | ≥ (static-benchmark baseline); report per version | historical scanner builds (independent) |
| RQ4 | Defence/repair success + benign-preservation + byte overhead | malicious→benign ≥70%, benign preserved 100%, overhead ≈1.0 | sanitizer round-trip |
| **New (Contribution B)** | **Diagnosis fidelity**: decision-tree accuracy/F1 predicting bypass, + rule interpretability | tree F1 ≥ 0.9 on held-out campaign rows; top rules match the observed `splice`/callable blind spot | campaign DB |
| Cross-cutting | **Plausibility** of confirmed bypasses | report %-plausible under an explicit constraint | corpus dependency distribution |
| Cost | Oracle cost per candidate; pre-filter speedup | reported (reviews demand real cost numbers DynaHug/ShadowPickle omitted) | wall-clock |

**Statistical rigour rule (applies throughout):** every headline comparison
reports replicate count, a CI or variance, and a named test. No four-decimal
F1 from a single run — that is the exact DynaHug-review criticism.

**False-positive rule:** every detection number is paired with its FP cost on
the real benign corpus. A scanner that flags benign models is a real cost
(ShadowPickle review, Fickling precision 0.51).

---

## 5. Credibility hardening (pre-empting the reviewer's attacks)

Because we wrote the critical reviews, we know the lines of attack. Each gets a
one-line answer ready for Q&A:

- *"Self-scored, like ShadowPickle/DynaHug."* → H3 and FP use artefacts we did
  not author (upstream scanner versions, public HF repos); diagnosis is learned
  from data, not asserted.
- *"Bypasses are one family."* → That is now a **diagnosed finding** with a
  named blind spot and a fault-localised rule, plus ≥3 families after WP1.
- *"Contrived payloads."* → Plausibility gate + measured plausibility %.
- *"Oracle bias."* → DynaHug demoted on purpose; execution oracle is
  deterministic, 0% FP; stated as a threat to validity.
- *"No stats."* → 5-replicate main tier with CIs.
- *"Responsible disclosure."* → `generate_disclosure_report.py` exists; every
  confirmed bypass is a working exploit, disclosure precedes any publication
  (PickleFuzzer's bug-bounty model).

---

## 6. Prioritised checklist

**P0 (must, before demo):** WP1.1 novel-bypass fitness · WP1.3 honest metric swap ·
WP2 oracle reframe · WP4.4 single consolidated demo.
**P1 (high value):** WP3 diagnosis module + report (the differentiator) ·
WP4.3 5-replicate main-tier run with CIs.
**P2 (if time):** WP1.2 sink widening to ≥3 families · WP4.1 plausibility gate ·
WP4.2 explicit independence paragraph.

**Demo narrative (10 min):** problem (pickle = code) → one generated pickle
bypass, live scan says benign, execution oracle says it ran → the diagnosis
report naming *why* picklescan missed it → defence quarantines it → GGUF
surface (same story, second format) → shelf-life: it still evades 6 versions
back. Close on Contribution B: we don't just find bypasses, we explain them.
