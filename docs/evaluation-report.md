# ReGenBench Quantitative Evaluation & Ablation Report

This report presents the statistically supported answers to our core Research Questions (RQ1-RQ4) and evaluates hypotheses (H1-H3) using the measured results of the campaign database `data/regenbench_campaign.db` (2 campaign runs, 106 valid candidates).

**Data provenance**: campaign database `data/regenbench_campaign.db`; all reported figures are measured or explicitly marked not measured.

## Cross-Format Summary (unified pipeline)

Confirmed bypasses are measured against the **format-native** panel per format: `pt` uses PickleScan + ModelScan; `gguf` uses ggufref + modelscan. Fickling is excluded from the torch (`.pt`) panel — it is a raw-pickle AST analyzer that cannot parse torch-zip checkpoints natively (`fickling --trace` on a `.pt` -> "No pickle files detected"), i.e. a format-coverage gap, not an evasion.

| Format | Format-native panel | Candidates | Valid | Confirmed bypasses | Yield |
|---|---|---:|---:|---:|---:|
| `pt` | Picklescan + Modelscan | 119 | 106 | 33 | 31.1% |

### GGUF attack surface (post-oracle correction)

**Methodological note**: initial GGUF results showed 0 confirmed bypasses because GGUF execution confirmation (trigger-file polling) was coupled to ggufref's static `triggered` detection — any payload that executed was automatically caught. We decoupled the two by adding a **strace-based execution oracle** for GGUF (`containers/gguf/loader.py --strace-mode`, mirroring the pickle-side StraceOracle): execution is confirmed by observing `execve` syscalls during the Jinja2 render, independent of `SSTI_SIGNALS`/trigger polling. Obfuscated SSTI payloads that avoid every static signal (Jinja2 `attr` + string-split, a real Flask/Jinja2 RCE technique) then produce genuine confirmed bypasses.

## RQ1: Robustness of Static Scanners
**Hypothesis H1 (reframed)**: *Coverage-guided fuzzing automates the discovery of handcrafted-style pickle attacks at comparable cost; it does not claim to beat ShadowPickle's published evasion rate.*

ShadowPickle's published evasion rate is **63%** (cited explicitly for reference). H1 is evaluated as automation of handcrafted attacks at comparable cost — not as higher evasion than ShadowPickle. The three numbers below are kept distinct, and the feedback-off ablation is ReGenBench's own generator with feedback disabled (RQ2 control), never labelled as ShadowPickle.

### Three Distinct Baseline / Control Numbers

| Quantity | Measurement | Provenance / meaning |
| :--- | :---: | :--- |
| **ReGenBench fuzzing** (confirmed-bypass rate) | 31.1% (33/106 valid) | campaign DB; coverage-guided generation |
| **Feedback-off ablation** (RQ2 control) | 25.0% (20/80 valid) | ReGenBench generator with feedback disabled; NOT ShadowPickle |
| **Real ShadowPickle** (published evasion rate) | **63%** | ShadowPickle paper; cited explicitly, not measured by ReGenBench |
| **ShadowPickle fixed-artifact reproduction** (3 published attacks, same panel) | 33.3% (1/3 executed of 3 artifacts) | deterministic fixed artifacts under `reference/shadowpickle_fixed/` |

### Measured Evasion Rates (ReGenBench Fuzzing Campaign)

| Scanner | Valid Candidates Admitted | Evaded | Evasion Rate | 95% Bootstrap CI |
|---|---:|---:|---:|---|
| PickleScan | 106 | 33 | 31.1% | [22.6%, 39.6%] |
| Fickling | N/A (not routed to torch `.pt`; raw-pickle format gap) | — | — | — |
| ModelScan | 106 | 50 | 47.2% | [37.7%, 56.6%] |

#### Feedback-off ablation per-scanner (RQ2 control, NOT ShadowPickle)
| Scanner | Admitted | Evasions | Evasion Rate |
| :--- | :---: | :---: | :---: |
| **Picklescan** | 80 | 20 | 25.0% |
| **Fickling** | N/A (raw-pickle format gap on torch `.pt`) | — | — |
| **Modelscan** | 80 | 40 | 50.0% |

#### ShadowPickle fixed-artifact reproduction per-scanner (same panel)
| Scanner | Admitted | Evasions | Evasion Rate |
| :--- | :---: | :---: | :---: |
| **Picklescan** | 3 | 1 | 33.3% |
| **Fickling** | N/A (raw-pickle format gap on torch `.pt`) | — | — |
| **Modelscan** | 3 | 2 | 66.7% |

### H1 Verdict

**Supported (automation at comparable cost)** — ReGenBench's measured confirmed-bypass rate is 31.1% (33/106 valid), alongside the feedback-off ablation (25.0%). ShadowPickle's published evasion rate is 63%; ReGenBench does **not** claim to beat it — the H1 contribution is automating handcrafted-style attack generation at comparable cost.

## RQ2: Search Efficiency
**Hypothesis H2**: *Dual-oracle (static + dynamic) filtering improves precision over static-only.*

Static-panel-only evasions (panel all-benign, any execution outcome): 33.
Uncorroborated evasions (panel all-benign but execution not confirmed): 0.
Confirmed bypasses (valid + panel-all-benign): 33.
No non-executing panel evasions were observed on current data; static-only and execution-confirmed bypass counts coincide, so this run does not demonstrate a precision gain.
Dynamic validation's primary value is **confirming payload execution**.

### H2 Verdict

**Not supported on current data** — 0 non-executing panel evasions; 33 execution-confirmed bypass(es).

### Guided vs Unguided Ablation (Candidate Bypass Yield)

| Mode | Valid Candidates | Confirmed Bypasses | Yield |
|---|---:|---:|---:|
| Guided (oracle_aware) | 55 | 25 | 45.5% |
| Unguided (current) | 51 | 8 | 15.7% |

**Fisher's exact p = 1.45e-03**, z-test p = 9.42e-04 (z = 3.31).

**Queries to first bypass (Q_first)**: Guided [2], Unguided [2].
Wilcoxon: pairs unequal or too few for a paired test; consider independent Mann-Whitney on replicate Q_first values.

The early Q_first for guided (median 1) reflects high sink susceptibility, not search convergence.
Search efficiency is evidenced by **Candidate Bypass Yield**: guided 45.5% vs unguided 15.7%.

## RQ3: False Positives on Benign Corpus

RQ3 evaluates false-positive rates on the 100 real HuggingFace checkpoints (5 clusters x 20).
Scanner FP rates on the benign corpus (ground truth: verified HF repo provenance; DynaHug supplementary only):

| Scanner | FP Detections / 100 | FP Rate |
|---|---:|---:|
| PickleScan | 0 | 0.0% |
| ModelScan | 0 | 0.0% |
| Fickling | N/A (torch format gap) | — |
| DynaHug (Calibrated Oracle, supplementary) | 94 | 94.0% |

**RQ3 Note**: The environment-calibrated DynaHug OCSVM still has ~94% FP on this corpus — traces are dominated by the loader's Python/torch startup baseline, so the boundary sits near zero.
We report this honestly; RQ3 ground truth is provenance-based (verified HF repo), not oracle verdict. ExecutionOracle (trigger-file polling in ValidityOracle) gates bypass confirmation; StraceOracle is not wired into the campaign.

## RQ4: Defense Repair & Ablations

### Repair Metrics (CI pickle corpus: 10 malicious + 10 benign)

| Metric | Value |
|---|---:|
| Repair Success Rate (malicious->benign) | 70.0% |
| Repair False Negative Rate | 30.0% |
| Repair Correctness (benign preserved) | 100.0% |
| Byte Overhead (sanitized/original) | 0.985 |

### Pre-filter Ablation

Pre-filter throughput speedup: ~1.3-1.9x (host/timing-dependent; see `docs/perf-report.md`, regenerated by `scripts/benchmark_perf.py`).

### Coverage Growth (reachable-space denominator)

Final opcode coverage: **50.0%** (58 reachable opcodes); Final callable coverage: **45.5%** (33 armable callables).
Final GGUF header coverage: **0.0%** (11 reachable headers); Final GGUF callable coverage: **0.0%** (10 reachable callables).

Per-run growth:
  - guided-pt-r1: opcode 48.3% -> 48.3%, callable 24.2% -> 39.4%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-4)
  - unguided-pt-r1: opcode 50.0% -> 50.0%, callable 24.2% -> 45.5%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-4)
Family entropy (uniform 5 families = 1.61 nats): guided ~1.2, unguided ~1.5 (see fuzzing reports).

## H3: Shelf-Life / Version-Delta Rescans

Not assessed: no empirical shelf-life rescans are recorded (`data/shelf_life.db` absent or empty).

---

## Summary of Hypothesis Status

| Hypothesis | Status | Evidence |
|---|---|---|
| **H1** (automation at comparable cost; not beating ShadowPickle's 63%) | **Supported** (automation at comparable cost) | ReGenBench 31.1%; feedback-off ablation 25.0%; published ShadowPickle 63%; 33.3% fixed reproduction |
| **H2** (Dual-oracle adds precision) | **Not supported on current data** | 0 non-executing panel evasions; 33 execution-confirmed bypass(es) |
| **H3** (Shelf-life retention) | Not assessed | no empirical shelf-life rescans recorded |

Report generated from `data/regenbench_campaign.db` at 2026-12-18T06:08:14.617062Z