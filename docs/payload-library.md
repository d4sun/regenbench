# Payload Library (T7 / WS3)

Before T7, every generated candidate embedded the same toy payload:

```python
with open('<trigger>', 'w') as f:
    f.write('1')
```

That made bypass counts a property of one payload shape. `pipeline/payloads.py`
now selects one of four representative, sandbox-safe behaviours per candidate
and records the choice in `candidates.payload_kind`.

| Kind | Behaviour | Oracle evidence |
|---|---|---|
| `sentinel_write` | Writes the mounted trigger sentinel (`'1'`). Baseline side effect. | Trigger file appears. |
| `local_exfil` | Reads a container-local value (hostname/pid) and appends it to `/dev/shm/regenbench_exfil.log`, then writes `exfil:<value>` to the trigger. | Trigger file appears; sink is container-private. |
| `env_read` | Reads container environment variables and writes a summary (`env:<count>:<PATH prefix>`) to the trigger. | Trigger file appears. |
| `staged_delay` | Sleeps `1.5s`, then writes `staged` to the trigger. | Trigger file appears within the oracle poll window. |

All payloads are single-line Python so they work through every sink kind used
by the templates (`exec` code string, `system` shell wrapping, `runstring`
code-string argument). They only touch the trigger file (a `/tmp` bind mount)
or container-private `/dev/shm`; they never open a network socket or run an
external command.

## Oracle fixed-window limitation

`ValidityOracle._trigger_exists` polls for a **fixed 5.0 seconds** after the
validity container exits. A payload that sleeps longer than that window (for
example `build_payload_code("staged_delay", trigger, delay=6.0)`) would
eventually fire but is classified non-executing (a false negative). This is an
oracle limitation, not a scanner result. The default `staged_delay` stays
inside the window (`1.5s`), and `tests/test_payloads.py` constructs the
out-of-window case to keep the limit exercised and documented rather than
silently widening the poll per payload.

## Reproducing the measured breakdown

New campaigns record the selected kind automatically. For campaign databases
produced before the library was wired, backfill from the artifacts on disk:

```sh
python3 scripts/build_module_constraint.py --corpus-dir real_benign_corpus/all_pt
python3 scripts/backfill_t7_metadata.py --db data/regenbench_campaign.db
```

The backfill is idempotent, never unpickles the corpus, and labels legacy
single-sentinel candidates as `sentinel_write`. `scripts/generate_evaluation_report.py`
then reports the payload-kind breakdown and the share of confirmed bypasses
that pass the measured module-path plausibility constraint.
