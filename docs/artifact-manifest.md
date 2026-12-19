# Artifact Evaluation Manifest (T9)

Generated 2026-12-19T10:52:45.750310+00:00.
- Git commit: `8a1c398cac380695a6b7de7c50324e1eec489edb`
- Host Python: 3.13.18 / Linux-7.3.9-1-cachyos-x86_64-with-glibc2.44
- Master seeds config: `config/campaign_config.yaml`

## Fixed seeds

- master seed (`scripts/run_full_process.sh`): `42`
- guided seeds: `[1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008, 1009, 1010]`
- unguided seeds: `[2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010]`
- campaign replicates: `10`
- base checkpoint: `real_benign_corpus/all_pt/text-generation__Maykeye_TinyLLama-v0.bin`

## Container images

| Image | Image ID | RepoDigests |
|---|---|---|
| `regenbench/base:latest` | `sha256:7f70901826b97a6c1685b9f723b0516b05dc0977224ec5019ed30b228782b752` | `["regenbench/base@sha256:7f70901826b97a6c1685b9f723b0516b05dc0977224ec5019ed30b228782b752"]` |
| `regenbench/picklescan:latest` | `sha256:470a533cdbeb07dfd71da51ad25dabb7c17d4461e346cf3a5a4fea6622ccc994` | `["regenbench/picklescan@sha256:470a533cdbeb07dfd71da51ad25dabb7c17d4461e346cf3a5a4fea6622ccc994"]` |
| `regenbench/modelscan:latest` | `sha256:aa0460be42b8d443c498fe5af445ab95a1e20dac3d2321cb3725b29ac9d34c96` | `["regenbench/modelscan@sha256:aa0460be42b8d443c498fe5af445ab95a1e20dac3d2321cb3725b29ac9d34c96"]` |
| `regenbench/fickling:latest` | `sha256:ab0989064dd9f88fba338169fbf9456393b33ed7e9a38ffb254a2668777bd1e2` | `["regenbench/fickling@sha256:ab0989064dd9f88fba338169fbf9456393b33ed7e9a38ffb254a2668777bd1e2"]` |
| `regenbench/modeltracer:latest` | `sha256:5208f1ab22ed53cfae33a3f4d440acfe506770613d2585f6b2e5d90022350820` | `["regenbench/modeltracer@sha256:5208f1ab22ed53cfae33a3f4d440acfe506770613d2585f6b2e5d90022350820"]` |
| `regenbench/dynahug:latest` | `sha256:7667fc26c6eab2b5f640ea2471860a25b7fbebcbda032942821bf5230e639cc0` | `["regenbench/dynahug@sha256:7667fc26c6eab2b5f640ea2471860a25b7fbebcbda032942821bf5230e639cc0"]` |
| `regenbench/gguf:latest` | `sha256:d3ec2b0171dc3033ff091d61e4e678b8879c3f95b26097d23c954a6f5743e5e4` | `["regenbench/gguf@sha256:d3ec2b0171dc3033ff091d61e4e678b8879c3f95b26097d23c954a6f5743e5e4"]` |
| `regenbench/picklesentry:latest` | `sha256:c11d4714ca4afdc9049b77baab758946ff3831682914155be292cab5d51c3bf3` | `["regenbench/picklesentry@sha256:c11d4714ca4afdc9049b77baab758946ff3831682914155be292cab5d51c3bf3"]` |

## Data and reports (SHA-256)

| Path | SHA-256 |
|---|---|
| `data/regenbench_campaign.db` | `8828caf518752d37e07d1b9c81acbfb480d299a578679781b18cf728c5c3e39d` |
| `data/regenbench_feedback_off.db` | `4087018f62cea0e3d25fafa4d419862a25097e7aa84eb4adc7de03ef2e6c5c21` |
| `data/regenbench_shadowpickle_fixed.db` | `4469e5b968551297998464b656b85cf35a18874e999b8f454e1f7e30be8355cd` |
| `data/shelf_life.db` | `3db3c94154291086cae5aa038fb55a8503cabfec717ea3fceae0e4bbe1568b38` |
| `data/regenbench_feedback_ablation.db` | `edf91bf5e0957915f5a6cd2024b262eab86254bf92f866741e955901d2bb5c15` |
| `data/regenbench_novel_bypass.db` | `1021aab3a0027850adc932cb696ba9545472046efcf94091f07594c3db6671b6` |
| `docs/evaluation-report.md` | `b3021a15b2b60f3ebee29ceb37ada8fefe004075bcb92ef222dd97b2d7f7a55e` |
| `docs/diagnosis-report.md` | `95acbd20beb20524a14e70f5822853e85e6af8cc7160ac735bdbb6247cef2437` |
| `docs/closed-loop-report.md` | `49d35345cb15a2cbdbd283497225ae7b9ea9efbbd8704ffeb2b6600f855e11d6` |
| `docs/feedback-ablation-report.md` | `5574afdeca890a5661ea2f89e95c4c202d97bb72b4eaa7b4da3c78491cc3e031` |
| `docs/payload-library.md` | `75e14aeb9191ee7c34aaded93eb52a917cd170a5e38c8e47dbd569273f76cd9d` |
| `docs/reproducibility.md` | `9014210fa299198ee5904bd999e9a995615506ae1693b54bda0d73224208589a` |
| `data/module_plausibility.json` | `7ad38d955c8940ae06bf6f2c4e428579dbe33fa600566df74f63f3b68c7161be` |
| `data/picklesentry_fp.json` | `af4168e74084d4c46a7e926069b3e87b26c7a2f3677aff3ad0a0f40ca52212f9` |

## Expected outputs (measured from the DBs)

| Quantity | Value | Source |
|---|---:|---|
| Campaign candidates | 396 | `data/regenbench_campaign.db` |
| Campaign runs | 20 | `data/regenbench_campaign.db` |
| Execution-valid candidates | 344 | `data/regenbench_campaign.db` |
| Shelf-life rescans | 1800 | `data/shelf_life.db` |
| Feedback-only ablation runs | 6 | `data/regenbench_feedback_ablation.db` |
| NOVEL_BYPASS campaign runs | 2 | `data/regenbench_novel_bypass.db` |

## Regeneration

```sh
uv run bash scripts/run_full_process.sh
# or a documented subset, e.g.:
SKIP_STEPS=crawl,oracle,calibrate,gguf,differential,disclosure uv run bash scripts/run_full_process.sh
```

The full process writes reports to `docs/` and snapshots artifacts under
`results/<timestamp>/`. Optional ablations are gated by `RUN_ABLATIONS=1`.
