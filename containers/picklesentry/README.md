# PickleSentry independent scanner container

Reproducible container for **PickleSentry** v0.6.0, an independent static-only
pickle scanner that disassembles pickle streams (including PyTorch ZIP
checkpoints) without executing them.

## Pinned version

- PyPI release: `pickle-sentry==0.6.0`
- Upstream: https://github.com/Sun-Wukhan/pickle-sentry / https://pypi.org/project/pickle-sentry/

The container invokes the upstream CLI unchanged in JSON mode with its default
`--fail-on high` threshold. Findings at `high`/`critical` severity yield
`malicious`; otherwise `benign`. Medium findings such as `PICKLE-FILE-PRESENT`
(which fires on every pickle file, including benign models) are reported in
`findings`/`summary` but do not fail the scan.

## Build

```sh
./containers/picklesentry/build.sh
```

Produces `regenbench/picklesentry:0.1.0` and `regenbench/picklesentry:latest`.

## Usage

```sh
docker run --rm -v /abs/path/to/model.pt:/artifact:ro,z \
  regenbench/picklesentry:latest /artifact
```

## Independence

PickleSentry was added after the generator and core two-scanner torch panel
(PickleScan + ModelScan) were frozen. It is used only for held-out evasion
measurement, not for attack selection or feedback tuning.
