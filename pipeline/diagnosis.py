"""Scanner-failure diagnosis (Contribution B): *why* does a scanner miss a candidate?

For each static scanner in the pickle panel we build one row per valid
(execution-confirmed) candidate, with categorical features drawn from the
campaign DB, and label it ``bypass`` when that scanner returned ``benign``.
A shallow decision tree over those rows yields human-readable rules, e.g.
``transport=splice AND callable=IPython.utils.process.system``.

Import policy: this module imports only the standard library at module load.
scikit-learn is imported lazily inside :func:`fit_tree`, so the module (and its
feature/rule helpers) import cleanly on hosts without sklearn, which is the
default for this repo's host (see CLAUDE.md). Fitting needs sklearn, so run
``scripts/diagnose_scanners.py`` where it is installed (e.g. in the lab image).
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from typing import Any, Iterable

PT_SCANNERS: tuple[str, ...] = ("picklescan", "fickling", "modelscan")
POSITIVE = 1  # class index of "bypass" in the fitted tree


class SklearnUnavailable(RuntimeError):
    """Raised by :func:`fit_tree` when scikit-learn is not installed."""


@dataclass
class ScannerDiagnosis:
    scanner: str
    n_rows: int
    n_bypass: int
    f1_cv: float | None = None
    tree_text: str = ""
    top_rule: list[str] = field(default_factory=list)   # literals, e.g. ["transport=splice", "callable=..."]
    top_rule_purity: float = 0.0
    top_rule_support: int = 0


def load_rows(db_path: str, scanners: Iterable[str] = PT_SCANNERS) -> list[dict[str, Any]]:
    """One dict per (valid candidate, scanner) with the raw categorical features."""
    scanners = tuple(scanners)
    placeholders = ",".join("?" for _ in scanners)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            f"""SELECT c.candidate_id,
                       COALESCE(c.mutation_template, 'unknown') AS family,
                       COALESCE(c.callables_used, '')           AS callable,
                       COALESCE(c.mutation_strategy, 'none')   AS strategies,
                       COALESCE(f.transport, 'loads')           AS transport,
                       p.scanner                                AS scanner,
                       p.verdict                                AS verdict
                FROM candidates c
                JOIN campaign_fitness f ON f.candidate_id = c.candidate_id
                JOIN panel_results p    ON p.candidate_id = c.candidate_id
                WHERE COALESCE(c.format, 'pt') = 'pt'
                  AND f.is_valid = 1
                  AND p.scanner IN ({placeholders})""",
            scanners,
        ).fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        strategies = [s for s in (r["strategies"] or "none").split(",") if s]
        out.append({
            "candidate_id": r["candidate_id"],
            "family": r["family"],
            "callable": r["callable"],
            "transport": r["transport"],
            "strategies": strategies or ["none"],
            "scanner": r["scanner"],
            "bypass": 1 if r["verdict"] == "benign" else 0,
        })
    return out


def feature_names(rows: list[dict[str, Any]]) -> list[str]:
    """Stable one-hot vocabulary (sorted) over all rows, shared by every scanner."""
    names: set[str] = set()
    for r in rows:
        names.add(f"family={r['family']}")
        names.add(f"transport={r['transport']}")
        names.add(f"callable={r['callable']}")
        for s in r["strategies"]:
            names.add(f"strategy={s}")
    return sorted(names)


def build_matrix(rows: list[dict[str, Any]], scanner: str,
                 names: list[str]) -> tuple[list[list[int]], list[int]]:
    """Binary feature matrix X and bypass labels y for one scanner."""
    index = {n: i for i, n in enumerate(names)}
    X: list[list[int]] = []
    y: list[int] = []
    for r in rows:
        if r["scanner"] != scanner:
            continue
        vec = [0] * len(names)
        for lit in [f"family={r['family']}", f"transport={r['transport']}",
                    f"callable={r['callable']}"] + [f"strategy={s}" for s in r["strategies"]]:
            if lit in index:
                vec[index[lit]] = 1
        X.append(vec)
        y.append(r["bypass"])
    return X, y


def best_positive_path(tree: Any, feature_names_: list[str], min_samples: int = 2,
                       min_purity: float = 0.5) -> tuple[list[str], float, int]:
    """Walk a fitted sklearn-style tree and return the best bypass-leaf conjunction.

    ``tree`` only needs sklearn's ``tree_`` arrays (children_left/right, feature,
    value), so this is testable with a plain stub. Literals are returned as
    ``name`` (feature present) or ``!name`` (absent). Ties go to the larger
    support. Returns ([], 0.0, 0) when no leaf reaches ``min_purity``.
    """
    best: tuple[list[str], float, int] = ([], 0.0, 0)
    stack: list[tuple[int, list[str]]] = [(0, [])]
    while stack:
        node, path = stack.pop()
        left, right = tree.children_left[node], tree.children_right[node]
        if left == right:  # leaf (sklearn uses -1 for both)
            counts = [float(c) for c in tree.value[node][0]]
            value_total = sum(counts)
            pos = counts[POSITIVE] if len(counts) > POSITIVE else 0.0
            # sklearn >= 1.3 stores class *proportions* in tree_.value, so the
            # sample count must come from n_node_samples; hand-built stubs may
            # still store raw counts (then sum(counts) is the support).
            n_samples = getattr(tree, "n_node_samples", None)
            support = (int(round(float(n_samples[node]))) if n_samples is not None
                       else int(round(value_total)))
            purity = pos / value_total if value_total > 0 else 0.0
            if support < min_samples or support == 0:
                continue
            if purity >= min_purity and (purity, support) > (best[1], best[2]):
                best = (path, purity, support)
            continue
        name = feature_names_[tree.feature[node]]
        stack.append((left, path + [f"!{name}"]))    # feature <= threshold: absent
        stack.append((right, path + [name]))         # feature > threshold: present
    return best


def cluster_table(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Fault localisation: bypass counts per (scanner, family, callable, transport)."""
    agg: dict[tuple, int] = {}
    totals: dict[tuple, int] = {}
    for r in rows:
        key = (r["scanner"], r["family"], r["callable"], r["transport"])
        totals[key] = totals.get(key, 0) + 1
        agg[key] = agg.get(key, 0) + r["bypass"]
    out = []
    for key, n_bypass in agg.items():
        if n_bypass == 0:
            continue
        scanner, family, callable_name, transport = key
        out.append({"scanner": scanner, "family": family, "callable": callable_name,
                    "transport": transport, "bypasses": n_bypass,
                    "admitted": totals[key], "rate": n_bypass / totals[key]})
    out.sort(key=lambda d: (d["scanner"], -d["bypasses"]))
    return out


def fit_tree(X: list[list[int]], y: list[int], names: list[str], *,
             max_depth: int = 3, folds: int = 5, seed: int = 0) -> tuple[Any, float | None, str]:
    """Fit a shallow DecisionTreeClassifier; return (tree, cv_f1, rules_text).

    sklearn is imported here and only here. Raises :class:`SklearnUnavailable`
    with an actionable message when it is missing.
    """
    try:
        from sklearn.metrics import f1_score
        from sklearn.model_selection import StratifiedKFold
        from sklearn.tree import DecisionTreeClassifier, export_text
    except ImportError as e:  # pragma: no cover - exercised on hosts without sklearn
        raise SklearnUnavailable(
            "scikit-learn is required to fit the diagnosis tree; run "
            "scripts/diagnose_scanners.py in the lab container/venv with sklearn installed"
        ) from e

    n_pos = sum(y)
    n_neg = len(y) - n_pos
    cv_f1: float | None = None
    if n_pos >= 2 and n_neg >= 2:
        k = min(folds, n_pos, n_neg)
        skf = StratifiedKFold(n_splits=k, shuffle=True, random_state=seed)
        preds = [0] * len(y)
        for train, test in skf.split(X, y):
            clf = DecisionTreeClassifier(max_depth=max_depth, random_state=seed)
            clf.fit([X[i] for i in train], [y[i] for i in train])
            for i, p in zip(test, clf.predict([X[i] for i in test])):
                preds[i] = int(p)
        cv_f1 = float(f1_score(y, preds, pos_label=POSITIVE, zero_division=0))

    tree = DecisionTreeClassifier(max_depth=max_depth, random_state=seed).fit(X, y)
    rules = export_text(tree, feature_names=names)
    return tree, cv_f1, rules


def diagnose(rows: list[dict[str, Any]], scanner: str, *, max_depth: int = 3,
             folds: int = 5, seed: int = 0) -> ScannerDiagnosis:
    names = feature_names(rows)
    X, y = build_matrix(rows, scanner, names)
    result = ScannerDiagnosis(scanner=scanner, n_rows=len(y), n_bypass=sum(y))
    if not y or sum(y) == 0:
        result.tree_text = "(no bypasses for this scanner; nothing to explain)"
        return result
    tree, cv_f1, rules = fit_tree(X, y, names, max_depth=max_depth, folds=folds, seed=seed)
    path, purity, support = best_positive_path(tree.tree_, names)
    result.f1_cv = cv_f1
    result.tree_text = rules
    result.top_rule = path
    result.top_rule_purity = purity
    result.top_rule_support = support
    return result
