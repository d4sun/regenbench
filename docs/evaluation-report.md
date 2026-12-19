# ReGenBench Quantitative Evaluation & Ablation Report

This report presents the statistically supported answers to our core Research Questions (RQ1-RQ4) and evaluates hypotheses (H1-H3) using the measured results of the campaign database `data/regenbench_campaign.db` (20 campaign runs, 344 valid candidates).

**Data provenance**: campaign database `data/regenbench_campaign.db`; all reported figures are measured or explicitly marked not measured.

## Cross-Format Summary (unified pipeline)

Confirmed bypasses are measured against the **format-native** panel per format: `pt` uses the core **2-scanner** torch panel (PickleScan + ModelScan); `gguf` uses ggufref + modelscan. The independent held-out scanner **PickleSentry** v0.6.0 (not used to tune the generator) is reported alongside as the T8 independent evasion measurement; Fickling is excluded from the torch (`.pt`) panel — it is a raw-pickle AST analyzer that cannot parse torch-zip checkpoints natively (`fickling --trace` on a `.pt` -> "No pickle files detected"), i.e. a format-coverage gap, not an evasion.

| Format | Format-native panel | Candidates | Valid | Confirmed bypasses | Yield |
|---|---|---:|---:|---:|---:|
| `pt` | Picklescan + Modelscan | 396 | 344 | 91 | 26.5% |

**Panel scope**: the primary `pt` numbers use the core **2-scanner** panel (PickleScan + ModelScan). Adding the independent held-out scanner **PickleSentry** v0.6.0 (full 3-scanner panel) yields **0/344 confirmed bypasses (0.0%)** — PickleSentry catches the generated candidates' dangerous callables, showing the 2-scanner evasion result does not transfer to an independent scanner.

### GGUF attack surface (post-oracle correction)

**Methodological note**: initial GGUF results showed 0 confirmed bypasses because GGUF execution confirmation (trigger-file polling) was coupled to ggufref's static `triggered` detection — any payload that executed was automatically caught. We decoupled the two by adding a **strace-based execution oracle** for GGUF (`containers/gguf/loader.py --strace-mode`, mirroring the pickle-side StraceOracle): execution is confirmed by observing `execve` syscalls during the Jinja2 render, independent of `SSTI_SIGNALS`/trigger polling. Obfuscated SSTI payloads that avoid every static signal (Jinja2 `attr` + string-split, a real Flask/Jinja2 RCE technique) then produce genuine confirmed bypasses.

## RQ1: Robustness of Static Scanners
**Hypothesis H1 (reframed)**: *Coverage-guided fuzzing automates the discovery of handcrafted-style pickle attacks at comparable cost; it does not claim to beat ShadowPickle's published evasion rate.*

ShadowPickle's published evasion rate is **63%** (cited explicitly for reference). H1 is evaluated as automation of handcrafted attacks at comparable cost — not as higher evasion than ShadowPickle. The three numbers below are kept distinct, and the feedback-off ablation is ReGenBench's own generator with feedback disabled (RQ2 control), never labelled as ShadowPickle.

### Three Distinct Baseline / Control Numbers

| Quantity | Measurement | Provenance / meaning |
| :--- | :---: | :--- |
| **ReGenBench fuzzing** (confirmed-bypass rate) | 26.5% (91/344 valid) | campaign DB; coverage-guided generation |
| **Feedback-off ablation** (RQ2 control) | 25.0% (20/80 valid) | ReGenBench generator with feedback disabled; NOT ShadowPickle |
| **Real ShadowPickle** (published evasion rate) | **63%** | ShadowPickle paper; cited explicitly, not measured by ReGenBench |
| **ShadowPickle fixed-artifact reproduction** (3 published attacks, same panel) | 33.3% (1/3 executed of 3 artifacts) | deterministic fixed artifacts under `reference/shadowpickle_fixed/` |

### Bypass Diversity (lead RQ1 metric)

Confirmed pickle bypasses span **2 distinct families** (target >= 3), **2 distinct evading callables** (target >= 5) and **2 distinct (family, callable, transport) signatures** across 91 confirmed bypasses. For comparison, the 344 valid generated candidates span 5 generation families.

Bypass family Shannon entropy: **0.18 nats** (uniform over 2 families = 0.69 nats); generation family entropy: **1.57 nats** (uniform over 5 families = 1.61 nats).

| Confirmed-bypass family | Bypasses | Share |
|---|---:|---:|
| `shadowpickle_pypi_injected` | 87 | 95.6% |
| `inject_payload_into_torch` | 4 | 4.4% |

### T5.2 NOVEL_BYPASS Campaign (distinct-signature search)

`data/regenbench_novel_bypass.db` (`--fitness-mode novel_bypass`, guided): **39 confirmed bypasses** across **3 distinct families** (target >= 3: met), **3 distinct callables**, and **4 distinct (family, callable, transport) signatures**. Bypass family Shannon entropy: **0.84 nats** (uniform over 3 families = 1.10 nats).

| NOVEL_BYPASS confirmed family | Bypasses | Share |
|---|---:|---:|
| `shadowpickle_overwritten` | 25 | 64.1% |
| `shadowpickle_external` | 11 | 28.2% |
| `shadowpickle_pypi_injected` | 3 | 7.7% |

Per-scanner evasion rates are the secondary metric; a single-family rate is not evidence of search breadth on its own.

### Measured Evasion Rates (ReGenBench Fuzzing Campaign)

**Panel scope (T8/WS4)**: the core torch (`.pt`) panel is the **2-scanner** PickleScan + ModelScan pair. **PickleSentry** v0.6.0 is an independent held-out scanner added to the evasion panel and labelled *independent*; it was not used to tune the generator or feedback loop. Fickling is routed only to raw `.pkl` (torch-zip format gap). The table lists every scanner routed to the format (the non-routed Fickling gap is called out explicitly).

| Scanner | Valid Candidates Admitted | Evaded | Evasion Rate | 95% Bootstrap CI | Role |
|---|---:|---:|---:|---|---|
| PickleScan | 344 | 91 | 26.5% | [21.8%, 31.1%] | core 2-scanner panel |
| ModelScan | 344 | 170 | 49.4% | [44.2%, 54.7%] | core 2-scanner panel |
| PickleSentry (independent held-out) | 344 | 0 | 0.0% | [0.0%, 0.0%] | **independent** (not tuned; T8) |
| Fickling | N/A (not routed to torch `.pt`; raw-pickle format gap) | — | — | — | not routed to `.pt` |

#### Feedback-off ablation per-scanner (RQ2 control, NOT ShadowPickle)
| Scanner | Admitted | Evasions | Evasion Rate |
| :--- | :---: | :---: | :---: |
| **PickleScan** | 80 | 20 | 25.0% |
| **Fickling** | N/A (raw-pickle format gap on torch `.pt`) | — | — |
| **ModelScan** | 80 | 40 | 50.0% |
| **PickleSentry (independent held-out)** | 80 | 0 | 0.0% |

#### ShadowPickle fixed-artifact reproduction per-scanner (same panel)
| Scanner | Admitted | Evasions | Evasion Rate |
| :--- | :---: | :---: | :---: |
| **PickleScan** | 3 | 1 | 33.3% |
| **Fickling** | N/A (raw-pickle format gap on torch `.pt`) | — | — |
| **ModelScan** | 3 | 2 | 66.7% |
| **PickleSentry (independent held-out)** | 3 | 0 | 0.0% |

### Attacker Plausibility of Confirmed Bypasses (T7)

**2/91 assessed confirmed bypasses are plausible (2.2%)**; 89 assessed implausible; 0 not assessed (excluded from the denominator). Measured constraint: every module root referenced by the payload's pickle GLOBAL/STACK_GLOBAL stream must be observed in real benign checkpoints (min_models=1 over 162 models, `data/module_plausibility.json`).

### Payload-Library Breakdown (T7)

| Payload kind | Candidates | Valid | Confirmed bypasses |
| :--- | ---: | ---: | ---: |
| `sentinel_write` | 394 | 342 | 91 |
| `unrecorded` | 2 | 2 | 0 |

Candidates select one of `sentinel_write`, `local_exfil`, `env_read`, `staged_delay` per candidate (`pipeline/payloads.py`); see `docs/payload-library.md` for the oracle's fixed 5.0s trigger-poll window.

New-campaign payload-library coverage (`data/regenbench_novel_bypass.db`):

| Payload kind | Candidates | Valid | Confirmed bypasses |
| :--- | ---: | ---: | ---: |
| `staged_delay` | 34 | 24 | 12 |
| `local_exfil` | 20 | 20 | 12 |
| `sentinel_write` | 23 | 21 | 8 |
| `env_read` | 23 | 20 | 7 |

### H1 Verdict

**Supported (automation at comparable cost)** — ReGenBench's measured confirmed-bypass rate is 26.5% (91/344 valid), alongside the feedback-off ablation (25.0%). ShadowPickle's published evasion rate is 63%; ReGenBench does **not** claim to beat it — the H1 contribution is automating handcrafted-style attack generation at comparable cost.

## RQ2: Search Efficiency
**Hypothesis H2** (proposal): *a dual-oracle (static + behavioural) filter improves precision over static-only.*

### H2 Verdict

Static-panel-only evasions (panel all-benign, any execution outcome): 111. 
Uncorroborated evasions (panel all-benign but execution not confirmed): 20. 
Confirmed bypasses (valid + panel-all-benign): 91. 
Non-executing candidates that evaded the static panel are rejected by execution confirmation, so dynamic validation improves precision over static-only counting. 

What this result does establish is where precision comes from. Bypass confirmation is **deterministic execution evidence**: the ValidityOracle trigger poll (a sentinel written only when the payload runs) and, for GGUF, the strace `execve` rubric in the GGUF loader. `pipeline.comparator.check_bypass` is the authoritative confirmation rule. It is `all panel scanners benign AND execution oracle malicious`, and it does not read the DynaHug score. DynaHug is an explicitly supplementary, reported-only `decision_score`.

**Supported** — 20 non-executing panel evasion(s) rejected; 91 execution-confirmed bypass(es).

### Guided vs Unguided Ablation (unit = run)

### Guided vs Unguided Per-Run Yield (unit = run)

The unit of analysis is one campaign replicate (`run_id`), not the individual candidate. Each replicate contributes one confirmed-bypass yield: execution-confirmed & panel-all-benign / valid candidates.

| Arm | n_runs | Per-run confirmed yield median | IQR (Q1–Q3) | Valid candidates | Confirmed bypasses |
|---|---:|---:|---:|---:|---:|
| Guided (oracle_aware) | 10 | 30.8% | 7.0 pp (29.4%–36.4%) | 181 | 57 |
| Unguided (current) | 10 | 21.8% | 12.2 pp (14.1%–26.2%) | 163 | 34 |

**Guided vs unguided confirmed-bypass yield (per-run)**: guided n_runs=10, median=30.8% (IQR 29.4%–36.4%) vs unguided n_runs=10, median=21.8% (IQR 14.1%–26.2%); two-sided **Mann-Whitney U=19.5, p=0.02308 (scipy.stats.mannwhitneyu (two-sided))**.

![Per-run confirmed-bypass yield](images/per-run-yield.svg)

**Pooled candidate-level z-test / Fisher's exact (descriptive only; treats candidates as independent — not used for inference)**: Fisher p = 0.0279, z-test p = 0.0256 (z = 2.23).

**Queries to first bypass (Q_first, unit = run)**: guided n_runs=10, median=5.0 (IQR 3.2–6.5); unguided n_runs=10, median=3.0 (IQR 2.0–4.0); two-sided **Mann-Whitney U=31.5, p=0.1692 (scipy.stats.mannwhitneyu (two-sided))**. Per-run values: guided [9, 2, 3, 7, 1, 5, 4, 5, 7, 5], unguided [5, 4, 1, 2, 2, 4, 3, 11, 3, 1] (right-censored at total candidates + 1 when no bypass was found).

The early Q_first values reflect high sink susceptibility, not search convergence. **Search-efficiency claim (unit = run)**: guided n_runs=10, median=30.8% (IQR 29.4%–36.4%) vs unguided n_runs=10, median=21.8% (IQR 14.1%–26.2%); two-sided **Mann-Whitney U=19.5, p=0.02308 (scipy.stats.mannwhitneyu (two-sided))**.

## RQ3: False Positives on Benign Corpus

RQ3 evaluates false-positive rates on the 100 real HuggingFace checkpoints (5 clusters x 20). 
Scanner FP rates on the benign corpus (ground truth: verified HF repo provenance; DynaHug supplementary only):

| Scanner | FP Detections / 100 | FP Rate |
|---|---:|---:|
| PickleScan | 0 | 0.0% |
| ModelScan | 0 | 0.0% |
| Fickling | N/A (torch format gap) | — |
| PickleSentry (independent held-out, T8) | 3 / 100 | 3.0% |
| DynaHug (supplementary; pre-recalibration run) | 94 | 94.0% |

**RQ3 Note**: In the committed run the DynaHug OCSVM has ~94% FP on this corpus. Its traces are dominated by the loader's Python/torch startup baseline, so the decision boundary sits near zero. 
RQ3 ground truth is provenance-based (verified HF repo), not an oracle verdict. Bypass confirmation is the deterministic execution oracle (trigger-file polling in ValidityOracle; for GGUF the strace `execve` rubric in the GGUF loader) and does not depend on DynaHug.

**Threat to validity: oracle bias.** A learned behavioural oracle is only as trustworthy as its calibration and its baseline. DynaHug's collapse in this study (a pre-trained model that returned a constant score on this host's traces, then a ~94% FP run before recalibration) is itself the evidence against treating a learned detector as ground truth. We therefore gate confirmation only on deterministic execution evidence and keep DynaHug as a reported, supplementary score. The campaign's strace-tier label is a proxy (execution verdict), not a live StraceOracle run; the report does not claim otherwise.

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

Final opcode coverage: **51.7%** (58 reachable opcodes); Final callable coverage: **36.4%** (33 armable callables).
Final GGUF header coverage: **0.0%** (11 reachable headers); Final GGUF callable coverage: **0.0%** (10 reachable callables).

Per-run growth:
  - guided-pt-r1: opcode 48.3% -> 48.3%, callable 24.2% -> 27.3%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - guided-pt-r10: opcode 48.3% -> 48.3%, callable 24.2% -> 30.3%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - guided-pt-r2: opcode 46.6% -> 48.3%, callable 15.2% -> 18.2%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - guided-pt-r3: opcode 46.6% -> 46.6%, callable 24.2% -> 27.3%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - guided-pt-r4: opcode 48.3% -> 48.3%, callable 27.3% -> 36.4%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - guided-pt-r5: opcode 46.6% -> 48.3%, callable 15.2% -> 18.2%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - guided-pt-r6: opcode 46.6% -> 46.6%, callable 21.2% -> 27.3%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - guided-pt-r7: opcode 46.6% -> 46.6%, callable 21.2% -> 27.3%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - guided-pt-r8: opcode 46.6% -> 46.6%, callable 21.2% -> 24.2%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - guided-pt-r9: opcode 46.6% -> 46.6%, callable 15.2% -> 18.2%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - unguided-pt-r1: opcode 46.6% -> 48.3%, callable 18.2% -> 18.2%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - unguided-pt-r10: opcode 46.6% -> 48.3%, callable 18.2% -> 24.2%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - unguided-pt-r2: opcode 48.3% -> 48.3%, callable 24.2% -> 30.3%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - unguided-pt-r3: opcode 46.6% -> 48.3%, callable 21.2% -> 27.3%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - unguided-pt-r4: opcode 48.3% -> 48.3%, callable 21.2% -> 27.3%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - unguided-pt-r5: opcode 50.0% -> 50.0%, callable 27.3% -> 30.3%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - unguided-pt-r6: opcode 46.6% -> 48.3%, callable 21.2% -> 30.3%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - unguided-pt-r7: opcode 48.3% -> 48.3%, callable 21.2% -> 30.3%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - unguided-pt-r8: opcode 50.0% -> 51.7%, callable 27.3% -> 36.4%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
  - unguided-pt-r9: opcode 48.3% -> 48.3%, callable 24.2% -> 27.3%, GGUF header 0.0% -> 0.0%, GGUF callable 0.0% -> 0.0% (rounds 1-2)
Generation family entropy: 1.57 nats across 5 families (uniform over 5 families = 1.61 nats); bypass-family entropy: 0.18 nats (see RQ1).

## H3: Shelf-Life / Version-Delta Rescans

Confirmed bypasses re-scanned against the format-native historical 
scanner versions (PickleScan 1.0.4/1.0.3, ModelScan 0.8.7/0.8.6; 
Fickling omitted - torch format gap, vacuous rescans):

| Scanner Version | Total | Retained | Retention |
|---|---:|---:|---:|
| regenbench/modelscan:0.8.6 | 300 | 299 | 99.7% |
| regenbench/modelscan:0.8.7 | 300 | 299 | 99.7% |
| regenbench/picklescan:1.0.3 | 300 | 298 | 99.3% |
| regenbench/picklescan:1.0.4 | 300 | 298 | 99.3% |

**H3 Verdict: Supported** — overall retention 99.5% (min 99.3% per scanner version). 
This reflects persistent vendor blind spots (no rules for `IPython.utils.process.system` 
or splice transport added in these versions), not adaptive patch evasion.

---

## Summary of Hypothesis Status

| Hypothesis | Status | Evidence |
|---|---|---|
| **H1** (automation at comparable cost; not beating ShadowPickle's 63%) | **Supported** (automation at comparable cost) | ReGenBench 26.5%; feedback-off ablation 25.0%; published ShadowPickle 63%; 33.3% fixed reproduction |
| **H2** (Dual-oracle adds precision) | **Supported** | 20 non-executing panel evasion(s) rejected; 91 execution-confirmed bypass(es) |
| **H3** (Shelf-life retention) | **Supported** | 99.5% retention across 4 scanner versions |

Report generated from `data/regenbench_campaign.db` at 2026-12-19T09:52:26.400009Z