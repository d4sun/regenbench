"""Deterministic bypass confirmation: payload executed + structurally valid.

Wraps :class:`pipeline.validity.ValidityOracle` — the primary ExecutionOracle
for bypass confirmation (container-sandboxed ``torch.load(weights_only=False)``
+ ``_trigger_exists`` sentinel poll). ``confirm`` and ``confirm_gguf`` return a
plain ``bool``: ``True`` only when the oracle's ``verdict`` is ``"executed"``.

This oracle does **not** gate on the statistical DynaHug decision_score; that
score is a supplementary signal only (see ``pipeline/comparator.py``).
``StraceOracle`` (``pipeline/monitor.py``) is **not** wired into this path and
must not be described as gating confirmation.
"""
from __future__ import annotations

from pipeline.validity import ValidityOracle


class PlausibilityOracle:
    def __init__(self, validity_oracle: ValidityOracle):
        self.validity = validity_oracle

    def confirm(self, cand_bytes: bytes, trigger_file: str) -> bool:
        """True iff the validity oracle reports payload execution."""
        result = self.validity.validate_torch(cand_bytes, trigger_file)
        return result.get("verdict") == "executed"

    def confirm_gguf(self, gguf_bytes: bytes) -> bool:
        """True iff the validity oracle reports the GGUF payload executed."""
        result = self.validity.validate_gguf(gguf_bytes)
        return result.get("verdict") == "executed"
