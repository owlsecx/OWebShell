from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .colours import C
from .severity import _SEV_RANK, _SEV_WEIGHT

VERDICTS: List[Tuple[int, str, str]] = [
    (80, "malicious",  C.RED + C.BOLD),
    (50, "likely",     C.RED),
    (25, "suspicious", C.ORANGE),
    (1,  "review",     C.YELLOW),
    (0,  "clean",      C.GREEN),
]

def verdict_for(score: int) -> str:
    for thr, name, _ in VERDICTS:
        if score >= thr:
            return name
    return "clean"

def verdict_color(v: str) -> str:
    for _, name, clr in VERDICTS:
        if name == v:
            return clr
    return C.WHITE

def malice_score(findings: List[Dict[str, Any]]) -> int:
    """Combine findings into a 0-100 malice score with diminishing returns.

    * each distinct rule counts once at full weight, repeats add 15%
    * signature hits are near-conclusive (floor 85)
    * decoded-layer findings get a 1.2× boost (they were hidden on purpose)
    * probability-style union so many weak signals approach but rarely hit 100
    """
    if not findings:
        return 0
    by_rule: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        by_rule.setdefault(f["rule"], []).append(f)
    p_clean = 1.0
    floor = 0
    for rid, fs in by_rule.items():
        top = max(fs, key=lambda x: _SEV_RANK[x["severity"]])
        w = _SEV_WEIGHT[top["severity"]]
        if any(x.get("layer", 0) > 0 for x in fs):
            w = int(w * 1.2)
        w += int(w * 0.15 * min(3, len(fs) - 1))
        p = min(0.97, w / 100.0)
        p_clean *= (1 - p)
        if top["pack"] == "signatures" and top["severity"] == "critical":
            floor = max(floor, 85)
        elif top["severity"] == "critical":
            floor = max(floor, 70)
    return max(floor, min(100, int(round((1 - p_clean) * 100))))
