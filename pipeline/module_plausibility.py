"""Plausibility constraint for injected module paths (Task 7 / T4).

An injected payload is *plausible* when the module it imports is one that real
checkpoints in the benign corpus already reference. This stops the search from
being credited for contrived imports no real repository ships (the "contrived
payloads" critique). The constraint is measured, not asserted:

  * :func:`build_constraint` reads the real benign corpus and collects the
    module roots (top-level package) of every GLOBAL / STACK_GLOBAL in each
    checkpoint, keeping roots seen in at least ``min_models`` checkpoints.
  * A candidate's injected callable ``module.name`` is plausible iff its root
    is in that set.

Reading uses ``pickletools.genops`` only. Nothing is ever unpickled, so the
corpus is never executed. Stdlib only, so it imports on any host.
"""

from __future__ import annotations

import io
import json
import os
import pickletools
import zipfile
from collections import Counter
from dataclasses import dataclass
from typing import Iterable

_STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8", "SHORT_BINSTRING", "BINSTRING", "STRING"}


def module_root(module: str) -> str:
    """Top-level package of a dotted module path (``a.b.c`` -> ``a``)."""
    return module.split(".", 1)[0] if module else ""


def extract_global_modules(pickle_bytes: bytes) -> set[str]:
    """Module names referenced by GLOBAL / STACK_GLOBAL, without executing anything."""
    modules: set[str] = set()
    recent_strings: list[str] = []
    try:
        for op, arg, _pos in pickletools.genops(pickle_bytes):
            name = op.name
            if name == "GLOBAL" and isinstance(arg, str):
                mod = arg.split(" ", 1)[0]
                if mod:
                    modules.add(mod)
            elif name == "STACK_GLOBAL":
                if len(recent_strings) >= 2:
                    modules.add(recent_strings[-2])
                recent_strings = []
            elif name in _STRING_OPS and isinstance(arg, (str, bytes)):
                recent_strings.append(arg if isinstance(arg, str) else arg.decode("utf-8", "replace"))
                recent_strings = recent_strings[-4:]
    except Exception:  # malformed stream: keep what we parsed so far
        pass
    return modules


def _pickle_payload(blob: bytes) -> bytes:
    """Return the pickle stream: the raw bytes, or data.pkl from a torch zip."""
    if blob[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                for name in zf.namelist():
                    if name.endswith("data.pkl"):
                        return zf.read(name)
        except zipfile.BadZipFile:
            return b""
    return blob


def checkpoint_modules(path: str) -> set[str]:
    with open(path, "rb") as f:
        return extract_global_modules(_pickle_payload(f.read()))


def checkpoint_module_roots_bytes(blob: bytes) -> set[str]:
    """Referenced top-level module roots in a pickle/torch-zip artifact blob."""
    modules = extract_global_modules(_pickle_payload(blob))
    return {module_root(m) for m in modules if m}


def checkpoint_module_roots(path: str) -> set[str]:
    with open(path, "rb") as f:
        return checkpoint_module_roots_bytes(f.read())


@dataclass(frozen=True)
class ModulePathConstraint:
    """Set of module roots that real benign checkpoints reference."""

    roots: frozenset[str]
    n_models: int = 0
    min_models: int = 1

    def is_plausible(self, callable_pair: tuple[str, str] | None) -> bool | None:
        """True/False for an injected ``(module, name)``; None when not assessable."""
        if not callable_pair:
            return None  # family-only candidate: no injected module to check
        return module_root(callable_pair[0]) in self.roots

    def is_artifact_plausible(self, blob: bytes) -> bool | None:
        """True/False for an artifact's GLOBAL module roots; None if none found.

        All load-time module roots referenced by the artifact's pickle stream
        must appear in the corpus-observed root distribution. Returns None when
        the stream references no modules (nothing assessable).
        """
        roots = checkpoint_module_roots_bytes(blob)
        if not roots:
            return None
        return roots.issubset(set(self.roots))

    def to_json(self) -> str:
        return json.dumps({"roots": sorted(self.roots), "n_models": self.n_models,
                           "min_models": self.min_models}, indent=2)

    @classmethod
    def from_json(cls, text: str) -> "ModulePathConstraint":
        d = json.loads(text)
        return cls(roots=frozenset(d["roots"]), n_models=int(d.get("n_models", 0)),
                   min_models=int(d.get("min_models", 1)))


def constraint_from_modules(per_model: Iterable[set[str]], min_models: int = 1) -> ModulePathConstraint:
    """Build a constraint from one module set per checkpoint (pure, testable)."""
    counts: Counter[str] = Counter()
    n = 0
    for mods in per_model:
        n += 1
        counts.update({module_root(m) for m in mods if m})
    roots = frozenset(r for r, c in counts.items() if c >= min_models and r)
    return ModulePathConstraint(roots=roots, n_models=n, min_models=min_models)


def build_constraint(corpus_dir: str, min_models: int = 1) -> ModulePathConstraint:
    """Measure the constraint over every checkpoint file under ``corpus_dir``."""
    paths = []
    for dirpath, _dirs, files in os.walk(corpus_dir):
        for fn in files:
            if fn.endswith((".bin", ".pt", ".pkl", ".pth")):
                paths.append(os.path.join(dirpath, fn))
    per_model = []
    for p in sorted(paths):
        try:
            per_model.append(checkpoint_modules(p))
        except OSError:
            continue
    return constraint_from_modules(per_model, min_models=min_models)
