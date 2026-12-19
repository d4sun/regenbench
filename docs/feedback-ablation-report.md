# T5.1 — Feedback-Only One-Variable Ablation

Source DB: `data/regenbench_feedback_ablation.db`; generated 2026-12-19T10:52:45.626075+00:00.

Both arms use `--ablation feedback_only`: family/quota sampling, strategy sampling, transport (`splice`), mutation probabilities and novelty scoring are held identical. The only toggled variable is the fitness-derived callable weighting in guided mode (uniform callable draw in unguided mode).

Design: 3 paired replicate(s) x 5 rounds x 10 candidates/round; base seed `7000` shared by each replicate's two arms.

## Per-run results (unit = run/replicate)

| run_id | arm | replicate | total | valid | confirmed bypasses | confirmed yield (of valid) |
|---|---|---:|---:|---:|---:|---:|
| guided-pt-r1 | guided | 1 | 50 | 42 | 5 | 11.9% |
| unguided-pt-r1 | unguided | 1 | 49 | 38 | 6 | 15.8% |
| guided-pt-r2 | guided | 2 | 50 | 46 | 7 | 15.2% |
| unguided-pt-r2 | unguided | 2 | 49 | 41 | 10 | 24.4% |
| guided-pt-r3 | guided | 3 | 49 | 41 | 13 | 31.7% |
| unguided-pt-r3 | unguided | 3 | 50 | 39 | 7 | 17.9% |

## Arm summaries

| Arm | Per-run yield (median, IQR) | Total confirmed / total valid |
|---|---|---|
| guided (fitness weighting ON) | n_runs=3, median=15.2% (IQR 13.6%–23.5%) | 25/129 = 19.4% |
| unguided (uniform callable) | n_runs=3, median=17.9% (IQR 16.9%–21.2%) | 23/118 = 19.5% |

## Test

- Per-run confirmed-bypass yield: Mann-Whitney U=3.0, p=0.7 (scipy.stats.mannwhitneyu (two-sided))
- `u_a` (guided) = 3.0, `u_b` (unguided) = 6.0

The test is descriptive for a small number of paired replicates; no claim is made beyond the measured per-run yields.
