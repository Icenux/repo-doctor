"""Časový rozpočet testů linearity nezávislý na rychlosti stroje.

Testy hlídají, že kontrola na vyrobeném vstupu neroste kvadraticky. Rozdíl mezi lineárním
a kvadratickým chováním je o řády, takže rozpočet může být štědrý – pevná hranice v sekundách
ale na pomalém nebo vytíženém stroji (sdílené běžce CI) občas nestačila ani správnému kódu.
Rozpočet se proto násobí tím, kolikrát je stroj právě teď pomalejší než referenční.
"""

from __future__ import annotations

import re
import time

# CPU čas referenční zátěže na běžném vývojářském stroji
_REFERENCE_S = 0.02
# rezerva na kolísání (jiné procesy, úklid paměti)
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
    """Kolik CPU času smí test spotřebovat, když by na referenčním stroji stačilo `seconds`."""
    slowdown = max(1.0, min(_workload() for _ in range(3)) / _REFERENCE_S)
    return seconds * _SLACK * slowdown
