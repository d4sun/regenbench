"""Module-path plausibility constraint (Task 7). Stdlib only; never unpickles."""

import os
import pickle
import sys
import tempfile

from pipeline import module_plausibility as mp


def _pkl(obj) -> bytes:
    return pickle.dumps(obj, protocol=2)


def test_global_module_is_extracted_without_execution():
    import collections
    assert "collections" in mp.extract_global_modules(_pkl(collections.OrderedDict(a=1)))


def test_os_callable_is_recorded_under_its_pickled_module():
    import os as _os
    mods = mp.extract_global_modules(_pkl(_os.system))
    assert mods and mp.module_root(next(iter(mods))) in {"posix", "nt", "os"}


def test_plain_dict_has_no_globals():
    assert mp.extract_global_modules(_pkl({"a": 1})) == set()


def test_constraint_admits_corpus_roots_and_rejects_others():
    c = mp.constraint_from_modules([{"collections.OrderedDict"}, {"torch._utils"}], min_models=1)
    assert c.is_plausible(("collections", "x")) is True
    assert c.is_plausible(("IPython.utils.process", "system")) is False
    assert c.is_plausible(None) is None  # family-only: not assessed


def test_min_models_threshold():
    per = [{"torch.nn"}, {"torch.nn"}, {"IPython.core"}]
    assert mp.constraint_from_modules(per, min_models=2).roots == frozenset({"torch"})


def test_json_roundtrip_and_build_from_directory():
    c = mp.constraint_from_modules([{"collections.a"}], min_models=1)
    assert mp.ModulePathConstraint.from_json(c.to_json()).roots == c.roots
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "m.pkl"), "wb") as f:
            f.write(_pkl(__import__("collections").OrderedDict(a=1)))
        built = mp.build_constraint(d, min_models=1)
        assert built.n_models == 1 and "collections" in built.roots


def test_artifact_assessment_uses_actual_stream_globals():
    import pickle as _pickle
    import tempfile as _tf
    blob = _pickle.dumps(__import__("collections").OrderedDict(a=1), protocol=2)
    c = mp.constraint_from_modules([{"collections.OrderedDict"}], min_models=1)
    assert c.is_artifact_plausible(blob) is True
    c2 = mp.constraint_from_modules([{"torch.nn"}], min_models=1)
    assert c2.is_artifact_plausible(blob) is False
    plain = _pickle.dumps({"a": 1}, protocol=2)
    assert c.is_artifact_plausible(plain) is None
    with _tf.NamedTemporaryFile(suffix=".pkl") as f:
        f.write(blob)
        f.flush()
        assert mp.checkpoint_module_roots(f.name) == {"collections"}
