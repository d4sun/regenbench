# Scanner-Failure Diagnosis (Contribution B)

Source DB: `data/regenbench_campaign.db`; valid pickle candidates x scanners: 688 rows. Generated 2026-12-18T10:49:41.425068+00:00.

Each scanner gets one shallow decision tree (max depth 3) predicting *bypass* (scanner verdict `benign` on an execution-confirmed candidate) from: attack family, transport, dangerous callable, and evasion strategies. F1 is held-out (stratified 5-fold). Target F1 >= 0.9.

## Per-scanner diagnosis

| Scanner | Rows | Bypasses | Held-out F1 | Meets target |
|---|---:|---:|---:|---|
| picklescan | 344 | 91 | 0.967 | yes |
| fickling | 0 | 0 | n/a | n/a |
| modelscan | 344 | 170 | 0.971 | yes |

### picklescan

**Top bypass rule** (leaf purity 1.00, support 4): `!callable=family::pypi_injected` AND `callable=IPython.utils.process::system`

```text
|--- callable=family::pypi_injected <= 0.50
|   |--- callable=IPython.utils.process::system <= 0.50
|   |   |--- class: 0
|   |--- callable=IPython.utils.process::system >  0.50
|   |   |--- class: 1
|--- callable=family::pypi_injected >  0.50
|   |--- strategy=indirect_chain <= 0.50
|   |   |--- strategy=opcode_reordering <= 0.50
|   |   |   |--- class: 1
|   |   |--- strategy=opcode_reordering >  0.50
|   |   |   |--- class: 0
|   |--- strategy=indirect_chain >  0.50
|   |   |--- class: 0

```

### fickling

**Top bypass rule:** none reached the purity threshold.

```text
(no bypasses for this scanner; nothing to explain)
```

### modelscan

**Top bypass rule** (leaf purity 1.00, support 36): `!callable=family::pypi_injected` AND `callable=family::external` AND `!strategy=none`

```text
|--- callable=family::pypi_injected <= 0.50
|   |--- callable=family::external <= 0.50
|   |   |--- callable=IPython.utils.process::system <= 0.50
|   |   |   |--- class: 0
|   |   |--- callable=IPython.utils.process::system >  0.50
|   |   |   |--- class: 1
|   |--- callable=family::external >  0.50
|   |   |--- strategy=none <= 0.50
|   |   |   |--- class: 1
|   |   |--- strategy=none >  0.50
|   |   |   |--- class: 1
|--- callable=family::pypi_injected >  0.50
|   |--- strategy=indirect_chain <= 0.50
|   |   |--- strategy=opcode_reordering <= 0.50
|   |   |   |--- class: 1
|   |   |--- strategy=opcode_reordering >  0.50
|   |   |   |--- class: 0
|   |--- strategy=indirect_chain >  0.50
|   |   |--- class: 0

```

## Fault localisation

Bypass clusters per scanner (family, callable, transport). A cluster is the blind spot a scanner misses; the rate is bypasses / valid admitted.

| Scanner | Family | Callable | Transport | Bypasses | Admitted | Rate |
|---|---|---|---|---:|---:|---:|
| modelscan | `shadowpickle_pypi_injected` | `family::pypi_injected` | splice | 87 | 95 | 91.6% |
| modelscan | `shadowpickle_external` | `family::external` | splice | 78 | 82 | 95.1% |
| modelscan | `inject_payload_into_torch` | `IPython.utils.process::system` | splice | 4 | 4 | 100.0% |
| modelscan | `inject_payload_into_torch` | `numpy.testing._private.utils::runstring` | splice | 1 | 1 | 100.0% |
| picklescan | `shadowpickle_pypi_injected` | `family::pypi_injected` | splice | 87 | 95 | 91.6% |
| picklescan | `inject_payload_into_torch` | `IPython.utils.process::system` | splice | 4 | 4 | 100.0% |

