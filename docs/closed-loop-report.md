# Closed-Loop Diagnosis Check (T6)

Source DB: `data/regenbench_campaign.db`; target scanner: `picklescan`; generated 2026-12-18T10:52:52.005203+00:00.

The diagnosis layer fits a shallow decision tree over valid `(candidate, scanner)` rows. This check seeds one generator round from the tree's top learned bypass rule and measures whether that round reproduces confirmed bypasses on the same static panel + execution oracle at or above the campaign-average confirmed-bypass yield.

## Learned rule

- Held-out tree F1 (5-fold): **0.967**
- Top bypass rule (leaf purity 1.00, support 4): `!callable=family::pypi_injected` AND `callable=IPython.utils.process::system`

## Rule-derived generator seed

| Parameter | Value |
|---|---|
| attack_family | `gadget` |
| dangerous_callable | `('IPython.utils.process', 'system')` |
| injection_transport | `splice` |
| evasion_strategies | `[]` |

Unspecified rule features use the campaign default (`transport=splice`, no extra evasion strategies); the ruled callable/family is held fixed during generation (`callable_sub_prob=0`).

## Seeded round results

| # | picklescan | modelscan | executed | confirmed bypass |
|---:|---|---|---|---|
| 0 | benign | benign | yes | **yes** |
| 1 | benign | benign | yes | **yes** |
| 2 | benign | benign | yes | **yes** |
| 3 | benign | benign | yes | **yes** |
| 4 | benign | benign | yes | **yes** |
| 5 | benign | benign | yes | **yes** |
| 6 | benign | benign | yes | **yes** |
| 7 | benign | benign | yes | **yes** |
| 8 | benign | benign | yes | **yes** |
| 9 | benign | benign | yes | **yes** |

## Yield vs campaign average

| Quantity | Value |
|---|---|
| Round confirmed-bypass yield | 10/10 = **100.0%** |
| Round yield over valid candidates | 10/10 = 100.0% |
| Campaign average confirmed-bypass yield | 91/344 = 26.5% |
| Reproduces bypasses at >= campaign average | **YES** |

