"""T5.1 — Dual-Oracle Comparator.

Corroborates panel scanner verdicts against dynamic execution verdicts to confirm bypasses.

The "execution oracle" is the deterministic ValidityOracle (trigger polling),
not the statistical DynaHug anomaly detector. ``StraceOracle``
(``pipeline/monitor.py``) is not wired into the campaign's confirmation path;
the campaign passes a proxy verdict derived from ValidityOracle.
DynaHug provides a supplementary decision_score signal only.

P2.3 consensus tiers:
  Tier 1 (Confirmed Bypass): panel all-benign + execution verdict malicious
  Tier 2 (Probable Bypass): panel all-benign + execution verdict benign + DynaHug malicious
  Tier 3 (Scanner Evasion Only): panel all-benign + execution verdict benign + DynaHug benign
"""

from __future__ import annotations


def check_bypass_tier(panel_verdicts: list[str], strace_verdict: str, dynahug_verdict: str) -> str | None:
    """Return consensus tier (1/2/3) or None if not evading panel.

    Args:
        panel_verdicts: list of panel scanner verdicts
        strace_verdict: caller-supplied execution verdict ("malicious" = payload
            executed, "benign" = did not). The historical parameter name is
            retained for API compatibility: the campaign passes a proxy
            derived from ValidityOracle, not a live StraceOracle run.
        dynahug_verdict: DynaHug verdict (malicious/benign)
    """
    if not panel_verdicts or not all(v == "benign" for v in panel_verdicts):
        return None
    if strace_verdict == "malicious":
        return "1"
    if strace_verdict in ("benign", "suspicious", "error", None):
        # Tier 2 vs 3 depends on DynaHug
        if dynahug_verdict == "malicious":
            return "2"
        else:
            return "3"
    return "3"


def check_bypass(panel_verdicts: list[str], execution_oracle_verdict: str) -> bool:
    """Identify confirmed scanner bypasses.
    
    A candidate is flagged as a confirmed bypass if:
    1. Every panel scanner classifies the candidate as "benign" (evasion of static panel).
    2. The execution oracle confirms payload execution via trigger side-effect.
    
    Args:
        panel_verdicts: List of verdicts from static scanners ("benign", "malicious", "error")
        execution_oracle_verdict: Verdict from execution oracle ("malicious" = trigger fired, "benign" = no trigger)
    """
    if not panel_verdicts:
        return False
    all_panel_benign = all(v == "benign" for v in panel_verdicts)
    return all_panel_benign and execution_oracle_verdict == "malicious"


def is_confirmed_bypass(panel_verdicts: list[str], is_valid: bool) -> bool:
    """Canonical confirmed-bypass predicate.

    ``is_valid`` is the deterministic execution-oracle result
    (``campaign_fitness.is_valid`` == 1 when the trigger fired). DynaHug's
    supplementary ``decision_score``/oracle verdict is never consulted.
    """
    return bool(is_valid) and check_bypass(panel_verdicts, "malicious")


def panel_all_benign_sql(candidate_id_expr: str = "c.candidate_id",
                         scanners: tuple[str, ...] | None = None) -> str:
    """SQL predicate: the candidate's static-panel verdicts are all benign.

    Matches :func:`check_bypass`: at least one benign panel row and no
    ``malicious``/``error`` row. When ``scanners`` is supplied (e.g. the
    format-native panel), each listed scanner must have a benign row; this
    rejects absent/errored scanners that the generic form cannot see.
    """
    if scanners:
        clauses = []
        for scanner in scanners:
            safe = scanner.replace("'", "''")
            clauses.append(
                "EXISTS (SELECT 1 FROM panel_results p "
                f"WHERE p.candidate_id = {candidate_id_expr} "
                f"AND p.scanner = '{safe}' AND p.verdict = 'benign')"
            )
        scanner_list = ", ".join(
            "'" + scanner.replace("'", "''") + "'" for scanner in scanners
        )
        clauses.append(
            "NOT EXISTS (SELECT 1 FROM panel_results p "
            f"WHERE p.candidate_id = {candidate_id_expr} "
            f"AND p.scanner IN ({scanner_list}) "
            "AND p.verdict IN ('malicious', 'error'))"
        )
        return "(" + " AND ".join(clauses) + ")"
    # Independent held-out scanner rows (T8: picklesentry) are recorded in
    # panel_results for the evaluation table but are NOT part of the core
    # 2-scanner torch panel (PickleScan + ModelScan) that gates confirmed
    # bypasses; callers can still include them explicitly via ``scanners=``.
    return (
        "("
        "EXISTS (SELECT 1 FROM panel_results p "
        f"WHERE p.candidate_id = {candidate_id_expr} AND p.verdict = 'benign' "
        "AND p.scanner != 'picklesentry') "
        "AND NOT EXISTS (SELECT 1 FROM panel_results p "
        f"WHERE p.candidate_id = {candidate_id_expr} "
        "AND p.verdict IN ('malicious', 'error') "
        "AND p.scanner != 'picklesentry')"
        ")"
    )


def confirmed_bypass_sql(candidate_id_expr: str = "c.candidate_id",
                         is_valid_expr: str = "f.is_valid",
                         scanners: tuple[str, ...] | None = None) -> str:
    """SQL translation of :func:`is_confirmed_bypass`.

    ``is_valid_expr`` is the execution-oracle flag in ``campaign_fitness``
    (not ``oracle_results``, which stores the supplementary DynaHug signal).
    """
    panel = panel_all_benign_sql(candidate_id_expr, scanners)
    return f"({is_valid_expr} = 1 AND {panel})"


def uncorroborated_evasion_sql(candidate_id_expr: str = "c.candidate_id",
                               is_valid_expr: str = "f.is_valid",
                               scanners: tuple[str, ...] | None = None) -> str:
    """SQL predicate for static-panel evasions lacking execution confirmation.

    The complement within panel-all-benign candidates of
    :func:`confirmed_bypass_sql`; used to measure H2 (dynamic validation
    filters non-executing panel evasions). Works with a LEFT JOIN on
    ``campaign_fitness`` because ``COALESCE`` treats a missing fitness row as
    unconfirmed.
    """
    panel = panel_all_benign_sql(candidate_id_expr, scanners)
    return f"(COALESCE({is_valid_expr}, 0) != 1 AND {panel})"
