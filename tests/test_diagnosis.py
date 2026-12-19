"""Diagnosis layer: import policy, feature matrix, rule walker, fault table.

These tests use only the standard library (plus a stub tree), so they run on
hosts without scikit-learn. Fitting is exercised only when sklearn is present.
"""

import importlib
import sys

from pipeline import diagnosis as dg


def test_module_imports_without_sklearn():
    saved = {k: v for k, v in sys.modules.items() if k.startswith("sklearn")}
    for k in list(saved):
        del sys.modules[k]
    sys.modules["sklearn"] = None  # any import of sklearn now raises ImportError
    try:
        mod = importlib.reload(dg)
        assert mod.PT_SCANNERS
    finally:
        del sys.modules["sklearn"]
        sys.modules.update(saved)
        importlib.reload(dg)


def _rows():
    return [
        {"scanner": "picklescan", "family": "pypi_injected", "callable": "a.b",
         "transport": "splice", "strategies": ["none"], "bypass": 1},
        {"scanner": "picklescan", "family": "gadget", "callable": "os.system",
         "transport": "loads", "strategies": ["stack_global_encoding"], "bypass": 0},
        {"scanner": "modelscan", "family": "gadget", "callable": "os.system",
         "transport": "loads", "strategies": ["stack_global_encoding"], "bypass": 1},
    ]


def test_feature_matrix_is_one_hot_over_shared_vocabulary():
    rows = _rows()
    names = dg.feature_names(rows)
    X, y = dg.build_matrix(rows, "picklescan", names)
    assert len(X) == 2 and y == [1, 0]
    assert sum(X[0]) == 4  # family, transport, callable, strategy=none
    assert X[1][names.index("strategy=stack_global_encoding")] == 1


class _Stub:
    """Minimal stand-in for sklearn's tree_ arrays. Node 0 splits on feature 0."""

    def __init__(self):
        # node 0: feature 0 (transport=splice). left(1) absent, right(2) present.
        # node 1 leaf: 0 bypass / 4 caught.  node 2 leaf: 5 bypass / 0 caught.
        self.children_left = [1, -1, -1]
        self.children_right = [2, -1, -1]
        self.feature = [0, -2, -2]
        self.value = [[[5, 5]], [[4, 0]], [[0, 5]]]


def test_best_positive_path_picks_the_bypass_leaf():
    names = ["transport=splice", "callable=a.b"]
    path, purity, support = dg.best_positive_path(_Stub(), names)
    assert path == ["transport=splice"]
    assert purity == 1.0 and support == 5


def test_no_positive_leaf_returns_empty_rule():
    stub = _Stub()
    stub.value = [[[5, 5]], [[4, 0]], [[4, 1]]]  # no leaf reaches 0.5 purity
    path, purity, support = dg.best_positive_path(stub, ["transport=splice", "x"])
    assert path == [] and purity == 0.0 and support == 0


def test_cluster_table_reports_only_clusters_with_bypasses():
    table = dg.cluster_table(_rows())
    assert {(c["scanner"], c["family"]) for c in table} == {
        ("picklescan", "pypi_injected"), ("modelscan", "gadget")}
    top = table[0]
    assert top["bypasses"] == 1 and top["admitted"] == 1 and top["rate"] == 1.0


def test_best_positive_path_handles_sklearn_normalized_value():
    """Regression: sklearn tree_.value stores proportions, not sample counts.

    With counts assumed from tree_.value, every leaf looked like 1 sample and
    was skipped as support < min_samples, so no top rule was ever reported.
    """
    import pytest

    pytest.importorskip("sklearn")
    from sklearn.tree import DecisionTreeClassifier

    X = [[1, 0], [1, 0], [1, 0], [1, 0], [0, 0], [0, 0]]
    y = [1, 1, 1, 1, 0, 0]
    clf = DecisionTreeClassifier(max_depth=1, random_state=0).fit(X, y)
    path, purity, support = dg.best_positive_path(
        clf.tree_, ["transport=splice", "callable=a.b"])
    assert path == ["transport=splice"]
    assert purity == 1.0 and support == 4
