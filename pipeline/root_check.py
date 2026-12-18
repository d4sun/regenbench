"""Static check that a candidate pickle's root object is a dict.

The generator's documented constraint is that a candidate must parse to a
dict-like state when torch.load'ed (see ``pipeline/generator.py``). This
module checks it WITHOUT executing the candidate: the unpickler replaces every
GLOBAL with an inert sentinel type, every persistent id with a sentinel, and
every REDUCE/NEWOBJ result with a sentinel instance. Nothing from the payload
runs, and nothing is imported from the host.

The one root that cannot be decided statically is the result of
``_pickle.loads`` (the ``loads`` transport). Those roots are kept, not
rejected: the validity oracle still rejects them if the inner object is not a
dict.
"""
from __future__ import annotations

import io
import pickle
import zipfile

_OPAQUE_LOADS = "_pickle.loads"


class _Sentinel:
    def __init__(self, *args, **kwargs):
        pass

    def __setstate__(self, state):
        pass

    def __setitem__(self, key, value):
        pass

    def __setattr__(self, name, value):
        object.__setattr__(self, name, value)


class _OpaqueLoads(_Sentinel):
    """Result of an unevaluated ``_pickle.loads`` call at the root."""


class _StaticUnpickler(pickle.Unpickler):
    _types: dict[tuple[str, str], type] = {}

    def persistent_load(self, pid):
        return _Sentinel()

    def find_class(self, module, name):
        key = (module, name)
        if key == ("_pickle", "loads"):
            return _OpaqueLoads
        cls = self._types.get(key)
        if cls is None:
            cls = type(f"{module}.{name}", (_Sentinel,), {})
            self._types[key] = cls
        return cls


def root_is_dict(pkl_bytes: bytes) -> bool:
    """True iff the root object is a dict, or is an opaque ``loads`` result.

    Returns False when the stream cannot be parsed statically, since such a
    candidate cannot load either.
    """
    try:
        obj = _StaticUnpickler(io.BytesIO(pkl_bytes)).load()
    except Exception:
        return False
    return isinstance(obj, (dict, _OpaqueLoads))


def pickle_from_pt(pt_bytes: bytes) -> bytes | None:
    """Extract ``data.pkl`` from a torch zip checkpoint, or None if absent."""
    try:
        with zipfile.ZipFile(io.BytesIO(pt_bytes)) as zf:
            names = [n for n in zf.namelist() if n.endswith("data.pkl")]
            if not names:
                return None
            return zf.read(names[0])
    except (zipfile.BadZipFile, KeyError, OSError):
        return None
