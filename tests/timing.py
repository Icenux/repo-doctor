"""Time budget for linearity tests that does not depend on machine speed.

The tests guard that a check does not grow quadratically on generated input. The difference
between linear and quadratic behaviour is orders of magnitude, so the budget can be generous –
but a fixed limit in seconds sometimes was not enough even for correct code on a slow or busy
machine (shared CI runners). So the budget is multiplied by how many times slower the machine
is right now than the reference one.
"""

from __future__ import annotations

import re
import time

# CPU time of the reference workload on a typical developer machine
_REFERENCE_S = 0.02
# headroom for fluctuation (other processes, garbage collection)
_SLACK = 3.0
_WORD = re.compile(r"[a-z]+\d")


def _workload() -> float:
    start = time.process_time()
    text = "abc1 de2 " * 2000
    total = 0
    for _ in range(12):
        total += len(_WORD.findall(text))
        total += sum(1 for ch in text if ch == "a")
    assert total
    return time.process_time() - start


def cpu_budget(seconds: float) -> float:
    """How much CPU time a test may use when `seconds` would be enough on the reference machine."""
    slowdown = max(1.0, min(_workload() for _ in range(3)) / _REFERENCE_S)
    return seconds * _SLACK * slowdown
