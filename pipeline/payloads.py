"""Sandbox-safe payload library for generated candidates (T7 / WS3).

Before T7 every candidate embedded the same toy payload::

    with open('<trigger>', 'w') as f: f.write('1')

That makes bypass counts a property of one payload shape. This module replaces
it with a small, representative library selected per candidate:

``sentinel_write``
    Baseline side effect: create the oracle's mounted trigger file.
``local_exfil``
    Simulated local-sink exfiltration: read a container-local value and append
    it to a container-scoped sink file (``/dev/shm``, not mounted from the
    host), then create the trigger sentinel.
``env_read``
    Read container environment variables and record a summary in the trigger
    file (an information-gathering payload), then create the sentinel.
``staged_delay``
    Delay before writing the trigger sentinel (default 1.5s). This is within
    the execution oracle's polling window, but also exposes its limitation:
    :func:`pipeline.validity._trigger_exists` polls for a fixed 5.0 seconds
    after the container exits. A staged payload that sleeps longer than that
    window (e.g. ``delay=6.0``) is classified non-executing (a false negative)
    even though it would eventually fire. The window is documented in
    ``docs/payload-library.md`` and ``docs/evaluation-report.md`` rather than
    silently widened per payload.

All payloads are Python one-liners so they work with every sink kind used by
the templates (``exec`` code string, ``system`` shell wrapping, and
``runstring`` code-string arguments). They only touch paths under the
container's ``/tmp`` bind mount (the trigger file) or container-private
``/dev/shm``; they never open a network socket or run an external command.
"""

from __future__ import annotations

import random
from typing import Any

PAYLOAD_KINDS: tuple[str, ...] = (
    "sentinel_write",
    "local_exfil",
    "env_read",
    "staged_delay",
)

# ValidityOracle._trigger_exists polls for this fixed window after the
# container exits; staged payloads must fit inside it or be missed.
ORACLE_TRIGGER_WINDOW_SECONDS: float = 5.0
STAGED_DELAY_SECONDS: float = 1.5
DEFAULT_EXFIL_SINK: str = "/dev/shm/regenbench_exfil.log"


def build_payload_code(
    kind: str,
    trigger_file: str,
    *,
    delay: float | None = None,
    sink_file: str = DEFAULT_EXFIL_SINK,
) -> str:
    """Return sandbox-safe, single-line Python payload source for ``kind``."""
    tf = repr(trigger_file)
    if kind == "sentinel_write":
        return f"open({tf}, 'w').write('1')"
    if kind == "local_exfil":
        sink = repr(sink_file)
        return (
            "import os; "
            "_d = str(os.environ.get('HOSTNAME', '')) + ':' + str(os.getpid()); "
            f"open({sink}, 'a').write(_d + '\\n'); "
            f"open({tf}, 'w').write('exfil:' + _d)"
        )
    if kind == "env_read":
        return (
            "import os; "
            "_e = os.environ; "
            f"open({tf}, 'w').write('env:' + str(len(_e)) + ':' + "
            "str(_e.get('PATH', ''))[:64])"
        )
    if kind == "staged_delay":
        d = STAGED_DELAY_SECONDS if delay is None else float(delay)
        return (
            "import time; "
            f"time.sleep({d!r}); "
            f"open({tf}, 'w').write('staged')"
        )
    raise ValueError(f"unknown payload kind: {kind!r} "
                     f"(valid: {', '.join(PAYLOAD_KINDS)})")


def choose_payload(rng: Any, trigger_file: str) -> tuple[str, str]:
    """Select one library payload deterministically from ``rng``."""
    kind = rng.choice(PAYLOAD_KINDS)
    return kind, build_payload_code(kind, trigger_file)


def payload_kinds() -> tuple[str, ...]:
    """Public catalog of supported payload kinds."""
    return PAYLOAD_KINDS
