#!/usr/bin/env python3
"""T6 closed-loop check: seed a generator round from the top learned rule.

The diagnosis layer (``pipeline.diagnosis``) fits a shallow decision tree per
scanner that explains *why* a scanner is bypassed. This script closes the
loop: it reads the top learned bypass rule from the campaign DB, translates
the rule's literals into generator parameters (attack family, dangerous
callable, transport, evasion strategies), generates one round of candidates
seeded from that configuration, and scans + execution-confirms them on the
same panel/oracle as the campaign. The round reproduces the diagnosis when
its confirmed-bypass yield is at least the campaign average yield.

Requires scikit-learn (for the diagnosis tree) and a container runtime with
the regenbench images (for the panel + validity oracle).

Usage:
    python3 scripts/closed_loop_check.py --db data/regenbench_campaign.db \
        --scanner picklescan --n 10 --backend docker
"""

from __future__ import annotations

import argparse
import hashlib
import os
import random
import sys
import tempfile
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pipeline.comparator import is_confirmed_bypass  # noqa: E402
from pipeline.diagnosis import PT_SCANNERS, SklearnUnavailable, diagnose, load_rows  # noqa: E402
from pipeline.generator import CandidateGenerator
from pipeline.payloads import choose_payload  # noqa: E402
from pipeline.plausibility import PlausibilityOracle  # noqa: E402
from pipeline.runner import Config, Runner  # noqa: E402
from pipeline.validity import ValidityOracle  # noqa: E402
from scripts.run_evaluation_suite import query_campaign_stats  # noqa: E402

DEFAULT_OUT = os.path.join("docs", "closed-loop-report.md")
DEFAULT_BASE = os.path.join("ci", "corpus", "torch", "benign", "benign.pt")
PANEL = ("picklescan", "modelscan")

# mutation_template label -> template family id (pipeline.templates)
TEMPLATE_LABEL_TO_FAMILY = {
    "inject_payload_into_torch": "gadget",
    "shadowpickle_pypi_injected": "pypi_injected",
    "shadowpickle_external": "external",
    "shadowpickle_overwritten": "overwritten",
    "shadowpickle_indirect_chain": "indirect_chain",
}


def parse_rule_literals(rule: list[str]) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Split ``name=value`` / ``!name=value`` literals into present/absent maps."""
    present: dict[str, list[str]] = {}
    absent: dict[str, list[str]] = {}
    for lit in rule:
        negated = lit.startswith("!")
        body = lit[1:] if negated else lit
        if "=" not in body:
            raise ValueError(f"unsupported rule literal (no '='): {lit!r}")
        feat, val = body.split("=", 1)
        bucket = absent if negated else present
        bucket.setdefault(feat, []).append(val)
    return present, absent


def rule_to_seed_config(rule: list[str]) -> dict:
    """Translate a learned top-rule conjunction into candidate generator parameters.

    Supported literals mirror the diagnosis feature vocabulary:
    ``callable=module::name`` (registry sink), ``callable=family::<fam>``
    (template family), ``family=<mutation_template>``, ``transport=<t>``,
    ``strategy=<s>`` and their negations. Unspecified ``transport`` defaults to
    ``splice`` (the campaign's default when evasion is active and the modal
    transport of the recorded bypasses).
    """
    if not rule:
        raise ValueError("empty rule: the diagnosis tree has no positive leaf")
    present, absent = parse_rule_literals(rule)
    cfg: dict = {
        "attack_family": "gadget",
        "dangerous_callable": None,
        "injection_transport": None,
        "evasion_strategies": [],
    }
    for fam in present.get("family", []):
        cfg["attack_family"] = TEMPLATE_LABEL_TO_FAMILY.get(fam, fam)
    for callable_lit in present.get("callable", []):
        if "::" not in callable_lit:
            raise ValueError(f"unsupported callable literal: {callable_lit!r}")
        mod, name = callable_lit.split("::", 1)
        if mod == "family":
            # Template families record callables_used = "family::<family id>".
            family_id = TEMPLATE_LABEL_TO_FAMILY.get(
                f"shadowpickle_{name}", TEMPLATE_LABEL_TO_FAMILY.get(name, name))
            cfg["attack_family"] = family_id
            cfg["dangerous_callable"] = None
        else:
            cfg["dangerous_callable"] = (mod, name)
            if "family" not in present:
                cfg["attack_family"] = "gadget"
    for neg_callable in absent.get("callable", []):
        mod, _, name = neg_callable.partition("::")
        if mod == "family":
            family_id = TEMPLATE_LABEL_TO_FAMILY.get(
                f"shadowpickle_{name}", TEMPLATE_LABEL_TO_FAMILY.get(name, name))
            if cfg["attack_family"] == family_id and family_id != "gadget":
                raise ValueError(f"rule contradicts itself on family {family_id!r}")
    # Only a positive strategy literal constrains generation; absent strategy
    # literals ("!strategy=none") mean non-empty strategies were associated
    # with the bypass leaf, but the rule does not name which one, so none is
    # invented here.
    cfg["evasion_strategies"] = list(present.get("strategy", []))
    if present.get("transport"):
        cfg["injection_transport"] = present["transport"][0]
    else:
        cfg["injection_transport"] = "splice"
    return cfg


def _candidate_seed(base_seed: int, index: int) -> int:
    return int(hashlib.sha256(f"{base_seed}:closed_loop:{index}".encode()).hexdigest(), 16) % (2**32)


def generate_seeded_round(cfg: dict, n: int, seed: int, benign_pt_bytes: bytes,
                          out_dir: str) -> list[dict]:
    """Generate ``n`` candidates deterministically from a rule-derived config."""
    generator = CandidateGenerator()
    os.makedirs(out_dir, exist_ok=True)
    rows = []
    for i in range(n):
        rng_seed = _candidate_seed(seed, i)
        random.seed(rng_seed)
        trigger_file = os.path.join(out_dir, f"trigger_{i}.txt")
        payload_kind, payload = choose_payload(random, trigger_file)
        cand_bytes = generator.generate_candidate_pt(
            benign_pt_bytes=benign_pt_bytes,
            payload_code=payload,
            dangerous_callable=cfg["dangerous_callable"],
            mutate_meta=True,
            mutation_prob=0.15,
            op_swap_prob=0.15,
            callable_sub_prob=0.0,   # keep the seeded callable intact
            arg_fuzz_prob=0.15,
            stack_prob=0.05,
            attack_family=cfg["attack_family"],
            evasion_strategies=cfg["evasion_strategies"],
            injection_transport=cfg["injection_transport"],
        )
        path = os.path.join(out_dir, f"candidate_{i}.pt")
        with open(path, "wb") as f:
            f.write(cand_bytes)
        rows.append({"index": i, "path": path, "bytes": cand_bytes,
                     "trigger_file": trigger_file, "rng_seed": rng_seed})
    return rows


def run_panel_and_oracle(rows: list[dict], backend: str, tag: str, timeout: int) -> None:
    """Scan the round on the static panel and confirm execution via the oracle."""
    config = Config(backend=backend, tag=tag, max_workers=4, timeout=timeout,
                    oracle=False, pre_filter=False)
    runner = Runner(config, scanners=list(PANEL))
    results = runner.run([r["path"] for r in rows], db_path=None)
    by_path: dict[str, dict[str, str]] = {}
    for res in results:
        by_path.setdefault(os.path.abspath(res.artifact), {})[res.scanner] = (
            res.verdict or "error")
    plausibility = PlausibilityOracle(
        ValidityOracle(container_backend=backend, timeout=timeout))
    for r in rows:
        verdicts = by_path.get(os.path.abspath(r["path"]), {})
        r["panel"] = {s: verdicts.get(s, "error") for s in PANEL}
        r["valid"] = plausibility.confirm(r["bytes"], r["trigger_file"])
        r["confirmed"] = is_confirmed_bypass(list(r["panel"].values()), r["valid"])


def write_report(out_path: str, db: str, scanner: str, diagnosis, cfg: dict,
                 rows: list[dict], stats: dict) -> float:
    n = len(rows)
    valid = sum(1 for r in rows if r["valid"])
    confirmed = sum(1 for r in rows if r["confirmed"])
    yield_round = confirmed / n if n else 0.0
    yield_valid = confirmed / valid if valid else 0.0
    avg_valid = stats.get("valid_candidates", 0)
    campaign_avg = (stats.get("confirmed_bypasses", 0) / avg_valid) if avg_valid else 0.0
    reproduced = yield_round >= campaign_avg
    rule_txt = " AND ".join(f"`{lit}`" for lit in diagnosis.top_rule) or "(none)"
    lines = [
        "# Closed-Loop Diagnosis Check (T6)",
        "",
        f"Source DB: `{db}`; target scanner: `{scanner}`; generated "
        f"{datetime.now(timezone.utc).isoformat()}.",
        "",
        "The diagnosis layer fits a shallow decision tree over valid `(candidate, scanner)` "
        "rows. This check seeds one generator round from the tree's top learned bypass "
        "rule and measures whether that round reproduces confirmed bypasses on the same "
        "static panel + execution oracle at or above the campaign-average confirmed-bypass yield.",
        "",
        "## Learned rule",
        "",
        f"- Held-out tree F1 (5-fold): **{diagnosis.f1_cv:.3f}**" if diagnosis.f1_cv is not None
        else "- Held-out tree F1: n/a",
        f"- Top bypass rule (leaf purity {diagnosis.top_rule_purity:.2f}, support "
        f"{diagnosis.top_rule_support}): {rule_txt}",
        "",
        "## Rule-derived generator seed",
        "",
        "| Parameter | Value |",
        "|---|---|",
        f"| attack_family | `{cfg['attack_family']}` |",
        f"| dangerous_callable | `{cfg['dangerous_callable']}` |",
        f"| injection_transport | `{cfg['injection_transport']}` |",
        f"| evasion_strategies | `{cfg['evasion_strategies']}` |",
        "",
        "Unspecified rule features use the campaign default (`transport=splice`, no extra "
        "evasion strategies); the ruled callable/family is held fixed during generation "
        "(`callable_sub_prob=0`).",
        "",
        "## Seeded round results",
        "",
        "| # | picklescan | modelscan | executed | confirmed bypass |",
        "|---:|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['index']} | {r['panel']['picklescan']} | {r['panel']['modelscan']} | "
            f"{'yes' if r['valid'] else 'no'} | {'**yes**' if r['confirmed'] else 'no'} |")
    lines += [
        "",
        "## Yield vs campaign average",
        "",
        "| Quantity | Value |",
        "|---|---|",
        f"| Round confirmed-bypass yield | {confirmed}/{n} = **{yield_round*100:.1f}%** |",
        f"| Round yield over valid candidates | {confirmed}/{valid} = {yield_valid*100:.1f}% |",
        f"| Campaign average confirmed-bypass yield | {stats.get('confirmed_bypasses', 0)}/{avg_valid} = {campaign_avg*100:.1f}% |",
        f"| Reproduces bypasses at >= campaign average | **{'YES' if reproduced else 'NO'}** |",
        "",
    ]
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w") as f:
        f.write("\n".join(lines) + "\n")
    return yield_round


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default="data/regenbench_campaign.db")
    ap.add_argument("--scanner", choices=list(PT_SCANNERS), default="picklescan")
    ap.add_argument("--n", type=int, default=10, help="candidates in the seeded round")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--base-checkpoint", default=DEFAULT_BASE)
    ap.add_argument("--backend", choices=["podman", "docker"], default="docker")
    ap.add_argument("--tag", default=":latest")
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--out", default=DEFAULT_OUT)
    args = ap.parse_args(argv)

    if not os.path.exists(args.db):
        print(f"[closed-loop] error: DB not found: {args.db}")
        return 1
    if not os.path.exists(args.base_checkpoint):
        print(f"[closed-loop] error: base checkpoint not found: {args.base_checkpoint}")
        return 1
    with open(args.base_checkpoint, "rb") as f:
        benign_pt_bytes = f.read()

    rows_in_db = load_rows(args.db, PT_SCANNERS)
    try:
        diag = diagnose(rows_in_db, args.scanner)
    except SklearnUnavailable as e:
        print(f"[closed-loop] {e}")
        return 2
    if not diag.top_rule:
        print(f"[closed-loop] no top rule for {args.scanner} (purity/support threshold not met)")
        return 3
    cfg = rule_to_seed_config(diag.top_rule)
    print(f"[closed-loop] top rule ({args.scanner}): {' AND '.join(diag.top_rule)}")
    print(f"[closed-loop] seed config: {cfg}")

    work_dir = tempfile.mkdtemp(prefix="regenbench_closed_loop_")
    rows = generate_seeded_round(cfg, args.n, args.seed, benign_pt_bytes, work_dir)
    run_panel_and_oracle(rows, args.backend, args.tag, args.timeout)
    stats = query_campaign_stats(args.db)
    y = write_report(args.out, args.db, args.scanner, diag, cfg, rows, stats)
    confirmed = sum(1 for r in rows if r["confirmed"])
    print(f"[closed-loop] wrote {args.out}: {confirmed}/{len(rows)} confirmed "
          f"({y*100:.1f}%)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
